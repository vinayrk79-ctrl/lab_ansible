"""
fortigate_parser.py — FortiGate Config Block → JSON Parsers
============================================================
Parses raw FortiGate running config text into structured JSON dicts.
Input:  plaintext strings (already vault-decrypted by acl_engine.py)
Output: Python dicts (JSON-serializable)

Covers:
  - Interfaces (config system interface)
  - Firewall policies (config firewall policy)
  - Address objects + groups (config firewall address / addrgrp)
  - Service objects + groups (config firewall service custom / group)
  - Interface groups (config firewall interface-policy)
  - VIPs / Virtual IPs (config firewall vip) — for DNAT pre-resolution
  - IP Pools (config firewall ippool) — for SNAT awareness
  - Routing table (config router static + show router info routing-table)
"""

import re
import ipaddress
from typing import Optional


# =============================================================================
# GENERIC CONFIG BLOCK EXTRACTOR
# =============================================================================

def _extract_blocks(config_text: str, section_header: str) -> list:
    """
    Extract all 'edit X ... next' blocks from a FortiGate config section.

    Returns list of (edit_id, block_lines) tuples.
    """
    # Allow leading whitespace for VDOMs. 
    # Use finditer to catch blocks across multiple VDOMs.
    # The (?:.|\n) is a robust DOTALL equivalent that doesn't care about carriage returns.
    pattern = re.compile(
        r'^[ \t]*' + re.escape(section_header) + r'\s*\n(.*?)(?:^[ \t]*end\b|\Z)',
        re.MULTILINE | re.DOTALL
    )
    blocks = []
    
    for m in pattern.finditer(config_text):
        section_body = m.group(1)
        current_id   = None
        current_lines = []
        for line in section_body.splitlines():
            em = re.match(r'^\s*edit\s+(.+)', line)
            if em:
                if current_id is not None:
                    blocks.append((current_id, current_lines))
                current_id    = em.group(1).strip().strip('"')
                current_lines = []
            elif re.match(r'^\s*next\s*$', line):
                if current_id is not None:
                    blocks.append((current_id, current_lines))
                current_id    = None
                current_lines = []
            elif current_id is not None:
                current_lines.append(line)

        if current_id is not None:
            blocks.append((current_id, current_lines))

    return blocks


def _flat_section_lines(config_text: str, section_header: str) -> list:
    """Lines of every 'config <x>' section that has no edit/next entries (e.g. 'config vpn ssl settings')."""
    pattern = re.compile(
        r'^[ \t]*' + re.escape(section_header) + r'\s*\n(.*?)^[ \t]*end\b',
        re.MULTILINE | re.DOTALL)
    return [ln for m in pattern.finditer(config_text) for ln in m.group(1).splitlines()]


def _get_set(lines: list, key: str) -> Optional[str]:
    """Get the value of 'set <key> <value>' from a block's lines."""
    for line in lines:
        m = re.match(r'^\s*set\s+' + re.escape(key) + r'\s+(.*)', line)
        if m:
            return m.group(1).strip()
    return None


def _get_set_list(lines: list, key: str) -> list:
    """Get 'set <key> val1 val2 ...' as a list, stripping quotes."""
    val = _get_set(lines, key)
    if not val:
        return []
    import shlex
    try:
        return shlex.split(val)
    except Exception:
        return [v.strip('"\'') for v in val.split()]


# =============================================================================
# INTERFACE PARSER
# =============================================================================

def parse_interfaces(running_config: str) -> dict:
    """
    Parse 'config system interface' stanzas, including secondary IPs.
    Handles nested blocks correctly by tracking depth.
    Returns: { "port1": {"ip": "...", "mask": "...", "prefix": "..."}, "port1_sec_1": {...} }
    """
    result = {}
    
    in_sys_iface = False
    depth = 0
    
    current_iface = None
    current_vdom = "root"
    current_type = "physical"
    current_alias = ""
    in_secondary = False
    sec_idx = 0
    
    for line in running_config.splitlines():
        line = line.strip()
        if not line:
            continue
            
        if line.startswith("config "):
            if line == "config system interface":
                in_sys_iface = True
                depth = 1
            elif in_sys_iface:
                depth += 1
                if line == "config secondaryip":
                    in_secondary = True
                    
        elif line == "end":
            if in_sys_iface:
                depth -= 1
                if depth == 0:
                    in_sys_iface = False
                elif depth == 1 and in_secondary:
                    in_secondary = False

        elif in_sys_iface:
            if line.startswith("edit ") and depth == 1:
                current_iface = line.replace("edit ", "").strip('"\'')
                current_vdom = "root"
                current_type = "physical"
                current_alias = ""
                sec_idx = 0
                
            elif line.startswith("edit ") and depth == 2 and in_secondary:
                sec_idx += 1
                
            elif depth == 1 or (depth == 2 and in_secondary):
                if line.startswith("set vdom "):
                    current_vdom = line.replace("set vdom ", "").strip('"\'')
                elif line.startswith("set type "):
                    current_type = line.replace("set type ", "").strip('"\'')
                elif line.startswith("set alias "):
                    current_alias = line.replace("set alias ", "").strip('"\'')
                    
                elif line.startswith("set ip "):
                    ip_raw = line.replace("set ip ", "").strip()
                    if ip_raw and ip_raw != "0.0.0.0 0.0.0.0":
                        parts = ip_raw.split()
                        if len(parts) >= 2:
                            ip = parts[0]
                            mask = parts[1]
                            try:
                                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                                prefix = str(net)
                            except ValueError:
                                prefix = f"{ip}/{mask}"
                                
                            if in_secondary and depth == 2:
                                if "secondary_prefixes" not in result[current_iface]:
                                    result[current_iface]["secondary_prefixes"] = []
                                result[current_iface]["secondary_prefixes"].append(prefix)
                            else:
                                result[current_iface] = {
                                    "ip": ip,
                                    "mask": mask,
                                    "prefix": prefix,
                                    "vdom": current_vdom,
                                    "type": current_type,
                                    "alias": current_alias,
                                    "secondary_prefixes": []
                                }

    return result


# =============================================================================
# ZONE PARSER
# =============================================================================

def parse_zones(running_config: str) -> dict:
    """
    Parse 'config system zone' stanzas.

    Returns:
        {
          "WAN_ZONE": ["port1", "port2"],
          "LAN_ZONE": ["port3"]
        }
    """
    result = {}
    blocks = _extract_blocks(running_config, "config system zone")
    for zone_name, lines in blocks:
        interfaces = _get_set_list(lines, "interface")
        result[zone_name] = interfaces
    return result


# =============================================================================
# FIREWALL POLICY PARSER
# =============================================================================

def parse_policies(running_config: str) -> list:
    """
    Parse 'config firewall policy' stanzas into ordered list.

    Returns list of policy dicts ordered by edit-id (ascending):
        [
          { "id": 10, "srcintf": ["inside"], "dstintf": ["dmz"],
            "srcaddr": ["all"], "dstaddr": ["SERVER_GROUP"],
            "service": ["HTTPS"], "action": "accept",
            "nat": False, "logtraffic": "all", "status": "enable" },
          ...
        ]
    """
    result = []
    blocks = _extract_blocks(running_config, "config firewall policy")
    for policy_id, lines in blocks:
        try:
            pid = int(policy_id)
        except ValueError:
            pid = 0

        status = _get_set(lines, "status") or "enable"
        if status == "disable":
            continue  # Skip disabled policies

        result.append({
            "id":         pid,
            "name":       _get_set(lines, "name") or "",
            "srcintf":    _get_set_list(lines, "srcintf"),
            "dstintf":    _get_set_list(lines, "dstintf"),
            "srcaddr":    _get_set_list(lines, "srcaddr"),
            "dstaddr":    _get_set_list(lines, "dstaddr"),
            "service":    _get_set_list(lines, "service"),
            "action":     (_get_set(lines, "action") or "deny").lower(),
            "nat":        (_get_set(lines, "nat") or "disable") == "enable",
            "logtraffic": _get_set(lines, "logtraffic") or "disable",
            "status":     status,
            "srcaddr-negate": (_get_set(lines, "srcaddr-negate") or "disable") == "enable",
            "dstaddr-negate": (_get_set(lines, "dstaddr-negate") or "disable") == "enable",
            "comments":   _get_set(lines, "comments") or ""
        })

    return result


def parse_vpn_pools(running_config: str) -> list:
    """
    Parse 'config vpn ssl settings' and 'config vpn ipsec phase1-interface'
    for VPN pool names.
    Returns list of address object names that are used as VPN pools.
    """
    pools = []
    ssl_blocks = [("settings", _flat_section_lines(running_config, "config vpn ssl settings"))]
    ssl_blocks += _extract_blocks(running_config, "config vpn ssl settings")
    for _, lines in ssl_blocks:
        pool_str = _get_set(lines, "tunnel-ip-pools")
        if pool_str:
            import shlex
            try:
                for p in shlex.split(pool_str):
                    pools.append(p)
            except Exception:
                pools.extend([p.strip('"\'') for p in pool_str.split()])

    blocks = _extract_blocks(running_config, "config vpn ssl web portal")
    for _, lines in blocks:
        pool_str = _get_set(lines, "ip-pools")
        if pool_str:
            import shlex
            try:
                for p in shlex.split(pool_str):
                    pools.append(p)
            except Exception:
                pools.extend([p.strip('"\'') for p in pool_str.split()])

    # IPsec mode-cfg: a named address object (ipv4-name) is a catalog pool;
    # start/end IPs are returned by parse_ipsec_modecfg_pools() instead.
    blocks = _extract_blocks(running_config, "config vpn ipsec phase1-interface")
    for _, lines in blocks:
        pool_str = _get_set(lines, "ipv4-name")
        if pool_str:
            pools.append(pool_str.strip('"\''))

    return list(set(pools))


def parse_ipsec_modecfg_pools(running_config: str) -> dict:
    """
    IPsec dial-up mode-cfg address ranges from 'config vpn ipsec phase1-interface'.
    Returns { "PHASE1_NAME": {"start": ip, "end": ip, "interface": name} }.
    """
    out = {}
    blocks = _extract_blocks(running_config, "config vpn ipsec phase1-interface")
    for name, lines in blocks:
        start = _get_set(lines, "ipv4-start-ip")
        if not start:
            continue
        end = _get_set(lines, "ipv4-end-ip") or start
        out[name] = {"start": start.strip('"\''), "end": end.strip('"\''),
                     "interface": (_get_set(lines, "interface") or "").strip('"\'')}
    return out


def parse_vip_groups(running_config: str) -> dict:
    """
    Parse 'config firewall vipgrp'.
    Returns { "GROUP_NAME": ["VIP1", "VIP2"] }
    """
    result = {}
    blocks = _extract_blocks(running_config, "config firewall vipgrp")
    for grp_name, lines in blocks:
        members = _get_set_list(lines, "member")
        if members:
            result[grp_name] = members
    return result


# =============================================================================
# ADDRESS OBJECT + GROUP PARSER
# =============================================================================

def parse_address_catalog(running_config: str) -> dict:
    """
    Parse address objects and address groups.

    Returns:
        {
          "objects": {
            "OBJ_SERVER":    { "type": "ipmask",  "subnet": "198.19.6.100/32" },
            "OBJ_NET":       { "type": "ipmask",  "subnet": "198.19.25.0/24"   },
            "OBJ_RANGE":     { "type": "iprange", "start": "10.x", "end": "10.x" },
            "OBJ_FQDN":      { "type": "fqdn",    "fqdn": "server.example.com" },
          },
          "groups": {
            "SERVERS": { "members": ["OBJ_SERVER", "OBJ_NET"] }
          }
        }
    """
    objects = {
        "all": {"type": "ipmask", "subnet": "0.0.0.0/0"}
    }
    groups  = {}

    # Address objects
    for name, lines in _extract_blocks(running_config, "config firewall address"):
        addr_type = (_get_set(lines, "type") or "ipmask").lower()
        entry = {"type": addr_type}

        if addr_type == "ipmask":
            subnet_raw = _get_set(lines, "subnet") or ""
            subnet_raw = subnet_raw.strip('"\'')
            parts = subnet_raw.split()
            if len(parts) == 2:
                try:
                    net = ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)
                    entry["subnet"] = str(net)
                except ValueError:
                    entry["subnet"] = subnet_raw
            else:
                entry["subnet"] = subnet_raw

        elif addr_type == "iprange":
            entry["start"] = _get_set(lines, "start-ip") or ""
            entry["end"]   = _get_set(lines, "end-ip")   or ""

        elif addr_type == "fqdn":
            entry["fqdn"] = _get_set(lines, "fqdn") or ""

        elif addr_type in ("wildcard", "wildcard-fqdn"):
            entry["wildcard"] = _get_set(lines, "wildcard-fqdn") or _get_set(lines, "wildcard") or ""
            entry["type"] = "wildcard"
            
        elif addr_type == "geography":
            entry["country"] = _get_set(lines, "country") or ""
            
        elif addr_type == "mac":
            entry["mac"] = _get_set(lines, "macaddr") or ""

        elif addr_type == "dynamic":
            entry["sdn"] = _get_set(lines, "sdn") or ""
            
        elif addr_type == "interface-subnet":
            entry["interface"] = _get_set(lines, "interface") or ""

        objects[name] = entry

    # VIP objects (used in dstaddr for Policy NAT)
    for name, lines in _extract_blocks(running_config, "config firewall vip"):
        mappedip = _get_set(lines, "mappedip") or ""
        if "-" in mappedip:
            mappedip = mappedip.split("-")[0]
        # Add to objects catalog so acl_walker can match it against the internal IP
        if mappedip:
            objects[name] = {"type": "ipmask", "subnet": f"{mappedip}/32" if "/" not in mappedip else mappedip}

    # Address groups
    for name, lines in _extract_blocks(running_config, "config firewall addrgrp"):
        members = _get_set_list(lines, "member")
        groups[name] = {"members": members}

    # VIP groups
    for name, lines in _extract_blocks(running_config, "config firewall vipgrp"):
        members = _get_set_list(lines, "member")
        groups[name] = {"members": members}

    return {"objects": objects, "groups": groups}


# =============================================================================
# SERVICE OBJECT + GROUP PARSER
# =============================================================================

def parse_service_catalog(running_config: str) -> dict:
    """
    Parse service objects and service groups.
    """
    objects = {
        "ALL": {"proto": "ALL", "tcp_ports": [], "udp_ports": [], "sctp_ports": [], "icmp_type": None}
    }
    groups  = {}

    for name, lines in _extract_blocks(running_config, "config firewall service custom"):
        proto_raw = _get_set(lines, "protocol") or "TCP/UDP/SCTP"
        proto = proto_raw.upper()
        
        tcp_ports = _parse_fgt_portrange(_get_set(lines, "tcp-portrange") or "")
        udp_ports = _parse_fgt_portrange(_get_set(lines, "udp-portrange") or "")
        sctp_ports = _parse_fgt_portrange(_get_set(lines, "sctp-portrange") or "")
        
        entry = {
            "proto":     proto,
            "tcp_ports": tcp_ports,
            "udp_ports": udp_ports,
            "sctp_ports": sctp_ports,
            "icmp_type": None
        }
        
        if proto in ("ICMP", "ICMP6"):
            entry["icmp_type"] = _get_set(lines, "icmptype")
            entry["icmp_code"] = _get_set(lines, "icmpcode")
            
        elif proto == "IP":
            entry["protocol_number"] = _get_set(lines, "protocol-number")
            
        objects[name] = entry

    for name, lines in _extract_blocks(running_config, "config firewall service group"):
        members = _get_set_list(lines, "member")
        groups[name] = {"members": members}

    return {"objects": objects, "groups": groups}


def _parse_fgt_portrange(portrange_str: str) -> list:
    """
    Parse FortiGate port range string like '443 80 8080-8090' into list.
    Returns: ['443', '80', '8080-8090']
    """
    if not portrange_str.strip():
        return []
    ports = []
    for token in portrange_str.split():
        token = token.strip()
        if token:
            ports.append(token)
    return ports


# =============================================================================
# VIP PARSER (DNAT pre-translation)
# =============================================================================

def parse_vips(running_config: str) -> list:
    """
    Parse 'config firewall vip' for DNAT mappings.
    Used to pre-translate a destination IP before policy matching.
    """
    result = []
    for name, lines in _extract_blocks(running_config, "config firewall vip"):
        extip      = _get_set(lines, "extip")      or ""
        mappedip   = _get_set(lines, "mappedip")   or ""
        mappedaddr = _get_set(lines, "mapped-addr") or ""
        extport    = _get_set(lines, "extport")    or ""
        mappedport = _get_set(lines, "mappedport") or ""
        vip_type   = _get_set(lines, "type")       or "static-nat"
        
        # mappedip may be a range like "198.19.6.100-198.19.6.100"
        if "-" in mappedip:
            mappedip = mappedip.split("-")[0]
            
        result.append({
            "name":        name,
            "extip":       extip,
            "mappedip":    mappedip,
            "mappedaddr":  mappedaddr,
            "extport":     extport,
            "mappedport":  mappedport,
            "type":        vip_type,
            "extintf":     _get_set(lines, "extintf") or "any",
            "portforward": (_get_set(lines, "portforward") or "disable") == "enable"
        })
    return result

# =============================================================================
# CENTRAL DNAT PARSER
# =============================================================================

def parse_central_dnat(running_config: str) -> list:
    """
    Parse 'config firewall central-dnat'.
    Returns list of central DNAT policies.
    """
    result = []
    for pid, lines in _extract_blocks(running_config, "config firewall central-dnat"):
        try:
            policy_id = int(pid)
        except ValueError:
            policy_id = 0
            
        status = _get_set(lines, "status") or "enable"
        if status == "disable":
            continue
            
        result.append({
            "id":       policy_id,
            "srcintf":  _get_set_list(lines, "srcintf"),
            "dstintf":  _get_set_list(lines, "dstintf"),
            "srcaddr":  _get_set_list(lines, "srcaddr"),
            "dstaddr":  _get_set_list(lines, "dstaddr"),
            "service":  _get_set_list(lines, "service"),
            "status":   status
        })
    return result

# =============================================================================
# IP POOL PARSER (SNAT)
# =============================================================================

def parse_ippools(running_config: str) -> dict:
    """
    Parse 'config firewall ippool'.
    Returns dict mapping pool names to their configurations.
    """
    result = {}
    for name, lines in _extract_blocks(running_config, "config firewall ippool"):
        pool_type = _get_set(lines, "type") or "overload"
        start_ip  = _get_set(lines, "startip") or ""
        end_ip    = _get_set(lines, "endip") or ""
        result[name] = {
            "type": pool_type,
            "startip": start_ip,
            "endip": end_ip
        }
    return result

# =============================================================================
# POLICY ROUTING (PBR) PARSER
# =============================================================================

def parse_pbr(running_config: str) -> list:
    """
    Parse 'config router policy'.
    Returns list of PBR rules ordered by sequence number (edit id).
    """
    result = []
    for seq_num, lines in _extract_blocks(running_config, "config router policy"):
        try:
            seq = int(seq_num)
        except ValueError:
            seq = 0
            
        status = _get_set(lines, "status") or "enable"
        if status == "disable":
            continue
            
        result.append({
            "seq_num":   seq,
            "input_dev": _get_set_list(lines, "input-device"),
            "srcaddr":   _get_set_list(lines, "srcaddr") or _get_set_list(lines, "src"),
            "dstaddr":   _get_set_list(lines, "dstaddr") or _get_set_list(lines, "dst"),
            "protocol":  _get_set(lines, "protocol") or "0",
            "start_port": _get_set(lines, "start-port") or "0",
            "end_port":   _get_set(lines, "end-port") or "65535",
            "gateway":   _get_set(lines, "gateway") or "",
            "output_dev": _get_set(lines, "output-device") or ""
        })
    return result

# =============================================================================
# SD-WAN PARSER
# =============================================================================

def parse_sdwan(running_config: str) -> dict:
    """
    Parse 'config system sdwan' or 'config system virtual-wan-link' (older OS).
    Returns sdwan members and service rules.
    """
    sdwan = {"members": {}, "services": []}
    
    # Try sdwan first, fallback to virtual-wan-link
    blocks = _extract_blocks(running_config, "config system sdwan")
    if not blocks:
        blocks = _extract_blocks(running_config, "config system virtual-wan-link")
        
    for _, lines in blocks:
        # We need to extract sub-blocks for 'config members' and 'config service'
        # Since _extract_blocks only works on root text, we can join lines and run it again.
        block_text = "\n".join(lines)
        
        member_blocks = _extract_blocks(block_text, "config members")
        for mid, mlines in member_blocks:
            interface = _get_set(mlines, "interface")
            if interface:
                sdwan["members"][mid] = {
                    "interface": interface,
                    "gateway": _get_set(mlines, "gateway") or ""
                }
                
        service_blocks = _extract_blocks(block_text, "config service")
        for sid, slines in service_blocks:
            status = _get_set(slines, "status") or "enable"
            if status == "disable":
                continue
                
            sdwan["services"].append({
                "id": sid,
                "name": _get_set(slines, "name") or "",
                "src": _get_set_list(slines, "src"),
                "dst": _get_set_list(slines, "dst"),
                "priority_members": _get_set_list(slines, "priority-members"),
                "gateway": _get_set(slines, "gateway") == "enable"
            })
            
    return sdwan


# =============================================================================
# ROUTING TABLE PARSER
# =============================================================================

def parse_routing_table(routing_state_text: str) -> list:
    """
    Parse FortiGate routing table from 'get router info routing-table all' or
    'show router info routing-table' output.

    Returns sorted list (longest prefix first):
        [
          { "prefix": "198.19.6.0/24", "next_hop": "directly_connected",
            "interface": "dmz", "proto": "C", "prefix_len": 24 },
          ...
        ]
    """
    routes = []
    # FortiGate routing table line formats:
    # C       198.19.6.0/24 is directly connected, dmz
    # S       0.0.0.0/0 [10/0] via 198.19.24.254, outside
    # O       198.19.28.0/16 [110/2] via 198.19.8.254, inside

    connected_pat = re.compile(
        r'^([A-Z0-9*\s]+?)\s+([\d./]+)\s+is\s+directly\s+connected,\s+([^,\s]+)',
        re.IGNORECASE
    )
    via_pat = re.compile(
        r'^([A-Z0-9*\s]+?)\s+([\d./]+)\s+\[\d+/(\d+)\]\s+via\s+([\d.]+),\s+([^,\s]+)',
        re.IGNORECASE
    )

    continuation = re.compile(r'^\s+(?:\[(\d+)/(\d+)\]\s+)?via\s+([\d.]+),\s+([^,\s]+)', re.I)
    previous = None
    for raw in routing_state_text.splitlines():
        extra = continuation.match(raw)
        if extra and previous:
            _, metric, nh, iface = extra.groups()
            routes.append({**previous, "next_hop": nh, "interface": iface,
                           "metric": int(metric) if metric else previous["metric"]})
            continue
        previous = None
        line = raw.strip()
        m = connected_pat.match(line)
        if m:
            proto, prefix, iface = m.groups()
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                routes.append({
                    "prefix":     str(net),
                    "next_hop":   "directly_connected",
                    "interface":  iface,
                    "proto":      proto.strip('*').strip(),
                    "prefix_len": net.prefixlen,
                    "metric":     0
                })
            except ValueError:
                pass
            continue

        m = via_pat.match(line)
        if m:
            proto, prefix, metric_str, nh, iface = m.groups()
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                routes.append({
                    "prefix":     str(net),
                    "next_hop":   nh,
                    "interface":  iface.rstrip(','),
                    "proto":      proto.strip('*').strip(),
                    "prefix_len": net.prefixlen,
                    "metric":     int(metric_str)
                })
                previous = routes[-1]
            except ValueError:
                pass

    routes.sort(key=lambda r: r["prefix_len"], reverse=True)
    return routes
