"""
interface_resolver.py — Ingress/Egress Interface + ACL Resolver
================================================================
Given a firewall hop and src/dst IPs, determines:
  - Which interface is the ingress (traffic enters from src side)
  - Which interface is the egress (traffic exits toward dst side)
  - Which ACL/policy name handles traffic in each direction

Per-vendor logic:
  ASA:       nameif + access-group in/out
  FortiGate: config system interface + policies filtered by srcintf/dstintf
  IOS:       ip address + ip access-group in/out (VRF-aware)
  Azure:     subnet → NSG association (inbound/outbound rules)
"""

import sys
import re
import ipaddress
from pathlib import Path
from typing import Optional


# =============================================================================
# UTILITY
# =============================================================================

def _add_vendor_path():
    acl_dir = str(Path(__file__).parent)
    if acl_dir not in sys.path:
        sys.path.insert(0, acl_dir)


def ip_in_prefix(ip: str, prefix: str) -> bool:
    """
    Return True if ip (host or subnet) is contained in prefix.
    Handles CIDR input like '198.19.7.0/24' by using the network address.
    """
    try:
        prefix_net = ipaddress.ip_network(prefix, strict=False)
        if '/' in str(ip):
            test_net = ipaddress.ip_network(ip, strict=False)
            return test_net.subnet_of(prefix_net)
        else:
            test_ip = ipaddress.ip_address(ip)
            return test_ip in prefix_net
    except (ValueError, TypeError):
        return False


def _egress_from_routing(dst_ip: str, routing_state_text: str) -> Optional[str]:
    """
    Parse FortiGate 'get router info routing-table all' output and return
    the egress interface for dst_ip via Longest Prefix Match.

    Handles these route formats:
      C   10.0.0.0/24 is directly connected, port1
      O   198.19.0.0/24 [110/2] via 198.19.16.2, port1, 11w3d, [1/0]
      S*  0.0.0.0/0 [10/0] via 198.19.16.65, port2, [1/0]

    VPN tunnel routes ("via TUNNEL_NAME tunnel PEER") are intentionally
    skipped — they represent ingress, not egress.
    """
    best_iface = None
    best_plen  = -1

    try:
        if '/' in str(dst_ip):
            dst_net   = ipaddress.ip_network(dst_ip, strict=False)
            is_subnet = True
        else:
            dst_addr  = ipaddress.ip_address(dst_ip)
            dst_net   = None
            is_subnet = False
    except ValueError:
        return None

    for line in routing_state_text.splitlines():
        # Extract a prefix from the line
        m_pfx = re.search(r'(\d+\.\d+\.\d+\.\d+/\d+)', line)
        if not m_pfx:
            continue
        prefix_str = m_pfx.group(1)
        try:
            route_net = ipaddress.ip_network(prefix_str, strict=False)
        except ValueError:
            continue

        # Check if the destination is contained in this route
        try:
            if is_subnet:
                in_route = dst_net.subnet_of(route_net)
            else:
                in_route = dst_addr in route_net
        except (TypeError, AttributeError):
            continue
        if not in_route:
            continue

        # Extract egress interface — prefer longer prefix matches
        iface = None
        # Directly connected: "is directly connected, PORT"
        m_direct = re.search(r'is directly connected,\s*(\S+)', line)
        if m_direct:
            iface = m_direct.group(1).rstrip(',')
        else:
            # Via numeric next-hop: "via 198.19.13.4, PORT,"  (not tunnel routes)
            m_via = re.search(r'via\s+\d+\.\d+\.\d+\.\d+,\s*(\S+)', line)
            if m_via:
                iface = m_via.group(1).rstrip(',')
            # else: skip tunnel/named-peer routes (they are ingress, not egress)

        if iface and route_net.prefixlen > best_plen:
            best_plen  = route_net.prefixlen
            best_iface = iface

    return best_iface


def _egress_from_routing_ios(dst_ip: str, routing_state_text: str) -> Optional[str]:
    """
    Parse a Cisco IOS 'show ip route' output and return the egress interface
    for dst_ip using ONLY directly-connected (C) routes via LPM.

    Why only C routes?
    - C routes are unambiguous: this device is directly attached to the subnet.
    - Static/BGP/OSPF routes (S/B/O) have a next-hop IP but no explicit egress
      interface on the line; resolving them would require recursive lookup and
      risks acting on stale BGP advertisements.
    - Fallback to find_interface_for_ip() handles the non-connected case.

    IOS connected-route format:
      C  198.19.17.0/24 is directly connected, GigabitEthernet0/0/0.615

    Returns the interface name for the longest-matching C route, or None.
    """
    best_iface = None
    best_plen  = -1

    try:
        if '/' in str(dst_ip):
            dst_net   = ipaddress.ip_network(dst_ip, strict=False)
            is_subnet = True
        else:
            dst_addr  = ipaddress.ip_address(dst_ip)
            dst_net   = None
            is_subnet = False
    except ValueError:
        return None

    # Match ONLY 'C' (connected) lines — ignore L, S, B, O, etc.
    connected_re = re.compile(
        r'^\s*C\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+is directly connected,\s*(\S+)',
        re.MULTILINE
    )
    for m in connected_re.finditer(routing_state_text):
        prefix_str = m.group(1)
        iface      = m.group(2).rstrip(',')
        try:
            route_net = ipaddress.ip_network(prefix_str, strict=False)
        except ValueError:
            continue

        try:
            in_route = dst_net.subnet_of(route_net) if is_subnet else dst_addr in route_net
        except (TypeError, AttributeError):
            continue

        if in_route and route_net.prefixlen > best_plen:
            best_plen  = route_net.prefixlen
            best_iface = iface

    return best_iface


def find_interface_for_ip(ip: str, iface_map: dict) -> Optional[str]:
    """
    Given a parsed interface map {nameif: {prefix, ...}},
    find which interface's subnet contains ip (longest prefix match).
    Returns interface name or None.
    """
    best_prefix_len = -1
    best_iface      = None
    for iface_name, data in iface_map.items():
        prefix = data.get("prefix", "")
        if not prefix:
            continue
        try:
            net = ipaddress.ip_network(prefix, strict=False)
            if ip_in_prefix(ip, prefix) and net.prefixlen > best_prefix_len:
                best_prefix_len = net.prefixlen
                best_iface      = iface_name
        except ValueError:
            continue
    return best_iface


# =============================================================================
# ASA: RESOLVE INTERFACES + ACCESS-GROUPS
# =============================================================================

def resolve_asa(src_ip: str, dst_ip: str, running_config: str,
                ingress_hint: str = None, egress_hint: str = None) -> dict:
    """
    Resolve ingress/egress interfaces and bound ACL names for a Cisco ASA.

    Returns:
        {
          "ingress_interface": "outside",
          "egress_interface":  "dmz",
          "ingress_acl":       "BORDER_OUTSIDE_IN",
          "egress_acl":        "BORDER_DMZ_OUT",
          "ingress_direction": "in",
          "egress_direction":  "out",
          "iface_map":         { "outside": {ip, prefix, ...}, ... },
          "acl_map":           { "outside": {in: ..., out: ...}, ... }
        }
    """
    _add_vendor_path()
    import vendors.asa_parser as asa_p

    iface_map = asa_p.parse_interfaces(running_config)
    acl_map   = asa_p.parse_access_groups(running_config)

    ingress_iface = ingress_hint or find_interface_for_ip(src_ip, iface_map)
    egress_iface  = egress_hint  or find_interface_for_ip(dst_ip, iface_map)

    # Ensure interface names are lowercased for lookup if they exist
    in_key = ingress_iface.lower() if ingress_iface else ""
    out_key = egress_iface.lower() if egress_iface else ""

    ingress_acl   = acl_map.get(in_key, {}).get("in")
    egress_acl    = acl_map.get(out_key, {}).get("out")

    # On ASA, 'access-group <acl> global' applies to ALL interfaces inbound,
    # Interface rules precede global rules in the inbound lookup.
    global_acl = acl_map.get("global", {}).get("in")

    notes = []
    if not ingress_iface:
        notes.append(f"⚠ Could not match {src_ip} to any ASA interface — interface map may be incomplete")
    if not egress_iface:
        notes.append(f"⚠ Could not match {dst_ip} to any ASA interface — may be routed out via default route")
        # Try to get egress from routing table (via route already stored on hop)
        egress_iface = None   # Will be filled by caller from route data

    return {
        "ingress_interface": ingress_iface,
        "egress_interface":  egress_iface,
        "ingress_acl":       ingress_acl,
        "global_acl":        global_acl,
        "egress_acl":        egress_acl,
        "ingress_direction": "in",
        "egress_direction":  "out",
        "ingress_sec_level": iface_map.get(ingress_iface, {}).get("security_level", 0) if ingress_iface else 0,
        "egress_sec_level":  iface_map.get(egress_iface, {}).get("security_level", 0) if egress_iface else 0,
        "same_security_inter": bool("same-security-traffic permit inter-interface" in running_config),
        "same_security_intra": bool("same-security-traffic permit intra-interface" in running_config),
        "iface_map":         iface_map,
        "acl_map":           acl_map,
        "notes":             notes
    }


# =============================================================================
# FORTIGATE: RESOLVE INTERFACES + MATCHING POLICIES
# =============================================================================

def resolve_fortigate(src_ip: str, dst_ip: str, running_config: str,
                      ingress_hint: str = None, egress_hint: str = None,
                      routing_state_text: str = None) -> dict:
    """
    Resolve srcintf/dstintf and the matching policy list for FortiGate.
    FortiGate has no separate 'access-group' — policies ARE the ACL.

    Parameters:
        routing_state_text  — Optional FortiGate routing table output
                              ('get router info routing-table all').
                              When provided, LPM over real routes is used to
                              determine egress_iface instead of interface-subnet
                              matching, which is critical for routed destinations
                              that are not directly connected on this device.

    Returns:
        {
          "ingress_interface":  "inside",
          "egress_interface":   "dmz",
          "ingress_acl":        None,      ← FortiGate: no separate ACL concept
          "egress_acl":         None,
          "candidate_policies": [...],     ← Policies matching srcintf+dstintf
          "vip_translation":    None,      ← If dst_ip was pre-translated from VIP
          "iface_map":          {...},
          "notes":              [...]
        }
    """
    _add_vendor_path()
    import vendors.fortigate_parser as fgt_p

    iface_map = fgt_p.parse_interfaces(running_config)
    all_vips  = fgt_p.parse_vips(running_config)

    # VIP pre-translation: check if dst_ip is an external VIP address
    vip_translation  = None
    real_dst_ip      = dst_ip
    for vip in all_vips:
        extip = vip.get('extip', '')
        if '/' not in extip:
            extip = extip + '/32'
        if vip["extip"] == dst_ip or ip_in_prefix(dst_ip, extip):
            vip_translation = vip
            real_dst_ip     = vip["mappedip"]
            break

    ingress_iface = ingress_hint or find_interface_for_ip(src_ip, iface_map)

    # Determine egress interface — routing table takes priority over interface-subnet
    # matching.  Interface-subnet matching is unreliable for routed destinations:
    # e.g. dst 198.19.0.0/24 routes via port1 on lab-device-047, but port10's wider
    # subnet also contains that prefix, so find_interface_for_ip wrongly returns
    # port10, excluding all policies with dstintf=port1 from the candidate set.
    if egress_hint:
        egress_iface = egress_hint
    elif routing_state_text:
        egress_iface = (_egress_from_routing(real_dst_ip, routing_state_text)
                        or find_interface_for_ip(real_dst_ip, iface_map))
    else:
        egress_iface = find_interface_for_ip(real_dst_ip, iface_map)

    # FortiGate SSL VPN policies typically use 'ssl.root' as the ingress interface.
    # If the ingress_iface is a VPN pool (e.g. 'pool_SSL VPN Client Pool'), override it for policy matching.
    if ingress_iface and ingress_iface.startswith("pool_"):
        ingress_iface = "ssl.root"

    if vip_translation and vip_translation["extintf"] != "any":
        ingress_iface = ingress_iface or vip_translation["extintf"]

    # Filter policies to those with matching srcintf + dstintf
    all_policies       = fgt_p.parse_policies(running_config)
    zones              = fgt_p.parse_zones(running_config)
    
    # Pre-expand zones in policies
    for policy in all_policies:
        srcintf = policy.get('srcintf', [])
        if isinstance(srcintf, str):
            srcintf = [srcintf]
        expanded_src = list(srcintf)
        for intf in srcintf:
            if intf in zones:
                expanded_src.extend(zones[intf])
        policy["srcintf_expanded"] = expanded_src

        dstintf = policy.get('dstintf', [])
        if isinstance(dstintf, str):
            dstintf = [dstintf]
        expanded_dst = list(dstintf)
        for intf in dstintf:
            if intf in zones:
                expanded_dst.extend(zones[intf])
        policy["dstintf_expanded"] = expanded_dst

    candidate_policies = []
    for policy in all_policies:
        src_match = (
            not ingress_iface or
            ingress_iface in policy["srcintf_expanded"] or
            "any" in policy["srcintf_expanded"]
        )
        dst_match = (
            not egress_iface or
            egress_iface in policy["dstintf_expanded"] or
            "any" in policy["dstintf_expanded"]
        )
        if src_match and dst_match:
            candidate_policies.append(policy)

    notes = []
    
    if not ingress_iface or not egress_iface or not all_policies or re.search(r"(?m)^\s*config vdom\s*$", running_config):
        notes.append("Policy evidence needs resolved interfaces and a parsed, single-context policy table.")
        candidate_policies = None

    if not ingress_iface:
        notes.append(f"⚠ Could not match {src_ip} to any FortiGate interface")
    if not egress_iface:
        notes.append(f"⚠ Could not match {real_dst_ip} to any FortiGate interface")
    if vip_translation:
        notes.append(
            f"ℹ VIP pre-translation: {dst_ip} → {real_dst_ip} "
            f"(VIP: {vip_translation['name']})"
        )
    if not candidate_policies:
        notes.append(
            f"⚠ No policies found with srcintf={ingress_iface} dstintf={egress_iface}"
        )

    return {
        "ingress_interface":  ingress_iface,
        "egress_interface":   egress_iface,
        "ingress_acl":        None,
        "egress_acl":         None,
        "candidate_policies": candidate_policies,
        "vip_translation":    vip_translation,
        "iface_map":          iface_map,
        "notes":              notes
    }


# =============================================================================
# IOS ROUTER: RESOLVE INTERFACES + ACCESS-GROUPS (VRF-AWARE)
# =============================================================================

def resolve_ios(src_ip: str, dst_ip: str, running_config: str,
                ingress_hint: str = None, egress_hint: str = None,
                routing_state_text: str = None) -> dict:
    """
    Resolve IOS router interfaces and ip access-group bindings.
    VRF-aware: the matched interface's VRF context is returned for
    routing table scoping in path_resolver.

    Parameters:
        routing_state_text  -- Optional 'show ip route' output.
                               When provided, directly-connected (C) routes are
                               used for egress interface resolution before
                               falling back to interface-subnet matching.
                               Only C routes are used (not BGP/OSPF/static) to
                               avoid acting on potentially stale learned routes.

    Returns:
        {
          "ingress_interface": "GigabitEthernet0/1.100",
          "egress_interface":  "GigabitEthernet0/0",
          "ingress_acl":       "RTR_VRF_IN",
          "egress_acl":        None,
          "ingress_vrf":       "lab_services",
          "egress_vrf":        None,
          "iface_map":         {...},
          "acl_type":          "named",    <- "named" = can insert lines; "numbered" = rewrite
          "notes":             [...]
        }
    """
    _add_vendor_path()
    import vendors.ios_parser as ios_p

    iface_map     = ios_p.parse_interfaces(running_config)
    ingress_iface = ingress_hint or find_interface_for_ip(src_ip, iface_map)

    # Egress: prefer routing_state C-routes, fall back to interface-subnet match.
    # Only directly-connected routes are used — see _egress_from_routing_ios().
    if egress_hint:
        egress_iface = egress_hint
    elif routing_state_text:
        egress_iface = (_egress_from_routing_ios(dst_ip, routing_state_text)
                        or find_interface_for_ip(dst_ip, iface_map))
    else:
        egress_iface = find_interface_for_ip(dst_ip, iface_map)

    ingress_acl = iface_map.get(ingress_iface or "", {}).get("acl_in")
    egress_acl  = iface_map.get(egress_iface  or "", {}).get("acl_out")
    ingress_vrf = iface_map.get(ingress_iface or "", {}).get("vrf")
    egress_vrf  = iface_map.get(egress_iface  or "", {}).get("vrf")

    # Determine ACL type for implementation guidance
    acl_type = "unknown"
    if ingress_acl:
        try:
            int(ingress_acl)
            acl_type = "numbered"   # Cannot insert lines — full rewrite needed
        except ValueError:
            acl_type = "named"      # Supports sequence number insertion

    notes = []
    if not ingress_iface:
        notes.append(f"⚠ Could not match {src_ip} to any IOS interface")
    if not egress_iface:
        notes.append(f"⚠ Could not match {dst_ip} to any IOS interface — may route via default")
    if acl_type == "numbered" and ingress_acl:
        notes.append(
            f"⚠ ACL {ingress_acl} is a numbered ACL — "
            f"adding rules requires full rewrite. Consider converting to named ACL."
        )
    if ingress_vrf:
        notes.append(f"ℹ Interface is in VRF: {ingress_vrf}")

    return {
        "ingress_interface": ingress_iface,
        "egress_interface":  egress_iface,
        "ingress_acl":       ingress_acl,
        "egress_acl":        egress_acl,
        "ingress_vrf":       ingress_vrf,
        "egress_vrf":        egress_vrf,
        "iface_map":         iface_map,
        "acl_type":          acl_type,
        "notes":             notes
    }


# =============================================================================
# AZURE: RESOLVE NSG + ROUTE TABLE
# =============================================================================

def resolve_azure(dst_ip: str, routing_cache: str, nsg_cache: str) -> dict:
    """
    Resolve Azure path: route table → Azure Firewall or VnetLocal,
    then identify NSG rules at subnet + NIC level.

    Returns:
        {
          "next_hop_type":  "VirtualAppliance",
          "next_hop_ip":    "198.19.10.4",         ← Azure Firewall IP
          "goes_thru_fw":   True,
          "nsg_inbound":    [...],               ← Inbound NSG rules for dst subnet
          "nsg_name":       "nsg-dmz-subnet",
          "notes":          [...]
        }
    """
    _add_vendor_path()
    import vendors.azure_parser as az_p

    routes   = az_p.parse_route_table(routing_cache) if routing_cache else []
    nsg_data = az_p.parse_nsg_rules(nsg_cache)       if nsg_cache     else {}

    # LPM for dst_ip in route table
    from path_resolver import lpm, ip_in_prefix
    matched_route = lpm(dst_ip, routes)

    goes_thru_fw = False
    next_hop_type = "VnetLocal"
    next_hop_ip   = None

    if matched_route:
        next_hop_type = matched_route["next_hop_type"]
        next_hop_ip   = matched_route["next_hop_ip"]
        goes_thru_fw  = next_hop_type == "VirtualAppliance"

    notes = []
    if goes_thru_fw:
        notes.append(f"ℹ Traffic routed through Azure Firewall ({next_hop_ip}) before reaching dst")
    if nsg_data.get("_parse_error"):
        notes.append(f"⚠ NSG parse issue: {nsg_data['_parse_error']}")

    return {
        "next_hop_type": next_hop_type,
        "next_hop_ip":   next_hop_ip,
        "goes_thru_fw":  goes_thru_fw,
        "nsg_inbound":   nsg_data.get("inbound", []),
        "nsg_outbound":  nsg_data.get("outbound", []),
        "nsg_name":      nsg_data.get("name", ""),
        "notes":         notes
    }


# =============================================================================
# MAIN DISPATCHER
# =============================================================================

def resolve(vendor: str, src_ip: str, dst_ip: str, running_config: str,
            routing_cache: str = "", nsg_cache: str = "") -> dict:
    """
    Dispatch to the correct vendor resolver.
    Returns a unified resolution dict that acl_walker.py consumes.
    """
    if vendor == "asa":
        return resolve_asa(src_ip, dst_ip, running_config)
    elif vendor == "fortigate":
        return resolve_fortigate(src_ip, dst_ip, running_config)
    elif vendor == "ios":
        return resolve_ios(src_ip, dst_ip, running_config)
    elif vendor == "azure":
        return resolve_azure(dst_ip, routing_cache, nsg_cache)
    else:
        return {"error": f"Unknown vendor: {vendor}", "notes": []}
