"""
inbound_resolver.py — Inbound Traffic Path Resolver
====================================================
Traces the path of externally-originated traffic into the managed network.

This is the inbound counterpart to path_resolver.resolve_path().

Algorithm:
  1. Determine if traffic arrives via IPsec tunnel or internet
     - Check all managed firewalls for crypto ACL/VPN selector matching dst_ip
     - If match: entry is via IPsec (identify the terminating firewall)
     - If no match: entry is via internet (find DC gateway for the public IP space)
  2. On the entry firewall:
     - Resolve DNAT: does the public dst_ip have a static NAT / VIP?
     - Check inbound ACL/policy (src=external, dst=public_ip)
     - Check outbound ACL/policy toward internal (src=external, dst=internal_ip)
  3. Internal path trace:
     - If DNAT applied: use internal_ip as new destination
     - Run path_resolver.resolve_path() from entry firewall to internal destination
     - Walk ACLs at each subsequent internal hop
  4. Compile full InboundPathResult

No live device reads — operates 100% from warehouse cache files.
"""

import sys
import os
from pathlib import Path
from copy import deepcopy
from dataclasses import dataclass, field, replace
from typing import Optional
from nat_resolver import NATResult

# Ensure option_8_acl_automation is on the path for sibling imports
_HERE = Path(__file__).parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import ipaddress


# =============================================================================
# RESULT STRUCTURES
# =============================================================================

@dataclass
class InboundPathResult:
    src_ip:            str
    dst_ip_public:     str           # The IP the external traffic was targeting
    dst_ip_internal:   Optional[str] = None  # After DNAT (may equal dst_ip_public if no NAT)
    entry_method:      str           = "unknown"  # "ipsec_tunnel" | "internet" | "unknown"
    entry_device:      Optional[str] = None   # Hostname of the entry-point firewall
    entry_iface:       Optional[str] = None   # Interface on entry_device the traffic arrives on
    tunnel_name:       Optional[str] = None   # IPsec tunnel name (if entry_method=ipsec_tunnel)
    tunnel_seq:        Optional[str] = None
    tunnel_acl:        Optional[str] = None
    tunnel_peer:       Optional[str] = None   # Peer IP of the IPsec tunnel
    nat_applied:       bool           = False
    nat_detail:        Optional[object] = None  # NATEntry object
    hops:              list           = field(default_factory=list)   # FirewallHop objects
    acl_results:       list           = field(default_factory=list)   # HopCheckResult per hop
    alternatives:       list           = field(default_factory=list)
    loop:               bool           = False
    complete:          bool           = True
    error:             Optional[str]  = None
    notes:             list           = field(default_factory=list)


# =============================================================================
# MAIN INBOUND RESOLVER
# =============================================================================

class InboundResolver:
    """
    Resolves the full inbound path for externally-originated traffic.

    Usage:
        resolver = InboundResolver(device_map, vault_reader, warehouse_dir, nat_resolver)
        result = resolver.resolve(src_ip="198.19.12.8", dst_ip_public="203.0.113.50",
                                  proto="tcp", dst_port=443)
    """

    def __init__(self, device_map: dict, vault_reader, warehouse_dir: Path,
                 nat_resolver=None):
        self.device_map    = device_map
        self.vault_reader  = vault_reader
        self.warehouse_dir = Path(warehouse_dir)
        self.nat_resolver  = nat_resolver  # NATResolver instance (optional)

    # ──────────────────────────────────────────────────────────────────────
    # PUBLIC ENTRY POINT
    # ──────────────────────────────────────────────────────────────────────

    def resolve(self, src_ip: str, dst_ip_public: str,
                proto: str = "tcp", dst_port: Optional[int] = None,
                src_port: Optional[int] = None, destination_owner: Optional[str] = None) -> InboundPathResult:
        """
        Resolve the full inbound path.

        Parameters:
            src_ip         — External source IP (internet host or VPN peer)
            dst_ip_public  — The destination IP in the packet (public IP or tunnel endpoint)
            proto          — Protocol: tcp, udp, icmp, ip
            dst_port       — Destination port (None = any)
            src_port       — Source port (None = any)
            destination_owner — Preferred attachment when several cached links tie

        Returns:
            InboundPathResult
        """
        result = InboundPathResult(
            src_ip        = src_ip,
            dst_ip_public = dst_ip_public
        )

        # ── Step 1: Pre-resolve DNAT Globally ─────────────────────────────
        # We resolve DNAT first because the entry device might only own the VIP,
        # and IPsec VPNs often use the internal IP in their selectors.
        internal_dst = dst_ip_public
        global_entry_device = None
        dnat_result_obj = None

        if self.nat_resolver:
            nat_r = self.nat_resolver.resolve_dnat(dst_ip_public)
            if nat_r and nat_r.matched:
                internal_dst = nat_r.translated_ip
                global_entry_device = nat_r.nat_entry.device
                dnat_result_obj = nat_r
            else:
                # Fallback: User might have entered the internal IP directly.
                # Check if this IP has a static SNAT mapping to a public IP for the given external source.
                snat_r = self.nat_resolver.resolve_snat(dst_ip_public, dst_ip=src_ip)
                if snat_r and snat_r.matched and snat_r.nat_entry.nat_type in ("snat_static", "dnat_static"):
                    public_ip = snat_r.translated_ip
                    # Swap public and internal
                    internal_dst = dst_ip_public
                    result.dst_ip_public = public_ip
                    dst_ip_public = public_ip
                    global_entry_device = snat_r.nat_entry.device
                    dnat_result_obj = snat_r
                    dnat_result_obj.notes.append(
                        f"ℹ User entered private IP {internal_dst}. Auto-detected public IP {public_ip} from static NAT."
                    )
                else:
                    # Try to find a global static NAT (without cond_dst) by iterating the NAT table directly
                    # since resolve_snat might have returned an exempt rule.
                    for entry in self.nat_resolver._nat_table:
                        if entry.nat_type in ("snat_static", "dnat_static") and not getattr(entry, "cond_dst", None):
                            if self.nat_resolver._ip_matches_nat_entry(internal_dst, entry.intip, entry.is_range):
                                public_ip = entry.extip
                                result.dst_ip_public = public_ip
                                dst_ip_public = public_ip
                                global_entry_device = entry.device
                                dnat_result_obj = NATResult(matched=True, original_ip=public_ip, translated_ip=internal_dst, nat_entry=entry)
                                dnat_result_obj.notes.append(
                                    f"ℹ User entered private IP {internal_dst}. Auto-detected public IP {public_ip} from static NAT rule '{getattr(entry, 'name', '')}'."
                                )
                                break

        # ── Step 2: Determine entry method ────────────────────────────────
        # First try the internal IP (most common for modern VPNs)
        ipsec_info = self._detect_ipsec_entry(src_ip, internal_dst, proto, dst_port)
        if not ipsec_info and internal_dst != dst_ip_public:
            # Fall back to checking the public IP (e.g. for legacy crypto maps)
            ipsec_info = self._detect_ipsec_entry(src_ip, dst_ip_public, proto, dst_port)

        entries = {}
        routed_entry = False
        if ipsec_info:
            result.entry_method = ipsec_info.get("entry_method", "ipsec_tunnel")
            result.entry_device = ipsec_info["device"]
            result.entry_iface  = ipsec_info.get("entry_iface")  # VTI nameif or pool name
            result.tunnel_name  = ipsec_info.get("tunnel_name")
            result.tunnel_seq   = ipsec_info.get("seq")
            result.tunnel_acl   = ipsec_info.get("acl")
            result.tunnel_peer  = ipsec_info.get("peer")
            result.notes.append(
                f"Traffic arrives via {result.entry_method} '{result.tunnel_name}' "
                f"on {result.entry_device} (peer: {result.tunnel_peer}, iface: {result.entry_iface})"
            )
        else:
            if global_entry_device:
                entries = dict.fromkeys((global_entry_device, iface)
                                        for iface in self._ingress_candidates(global_entry_device, src_ip))
                result.notes.append("Ingress inferred from the configured NAT device and its cached routes to the source.")
            else:
                routed_entry = True
                entries, gaps = self._external_entries(src_ip, dst_ip_public, destination_owner)
                result.notes.extend(gaps)

            if entries:
                result.entry_method = "external/mpls/internet"
                result.entry_device, result.entry_iface = next(iter(entries))
                if routed_entry:
                    result.notes.append("Ingress follows the destination-side return route in the cache. "
                                        "Asymmetric inbound routing is possible.")
            else:
                result.entry_method = "unknown"
                result.complete     = False
                result.error = f"No ingress path to {dst_ip_public} could be inferred from cached destination-side routes."
                return result

        # ── Step 3: Populate DNAT/Exempt result info ──────────────────────
        if dnat_result_obj:
            result.nat_applied    = True
            result.nat_detail     = dnat_result_obj.nat_entry
            result.dst_ip_internal = internal_dst
            result.notes.append(
                f"DNAT applied: {dst_ip_public} → {internal_dst} "
                f"via rule '{dnat_result_obj.nat_entry.name}' on {dnat_result_obj.nat_entry.device}"
            )
        else:
            result.dst_ip_internal = dst_ip_public
            
            # Check for NAT Exempt explicitly since the user requested it for VPNs
            if result.entry_method == "ipsec_tunnel" and self.nat_resolver:
                exempt_check = self.nat_resolver.resolve_snat(
                    private_ip=dst_ip_public,
                    dst_ip=src_ip,
                    egress_device=result.entry_device
                )
                if exempt_check and exempt_check.matched and getattr(exempt_check.nat_entry, "nat_type", "") == "exempt":
                    result.notes.append(
                        f"NAT Exempt (Identity NAT) applied on {result.entry_device}: "
                        f"({exempt_check.nat_entry.description})"
                    )
            
            result.notes.append(
                f"No cached DNAT mapping for {dst_ip_public}. The routed check uses that address."
            )

        # Resolve the route before evaluating interface-specific ACLs at entry.
        try:
            from path_resolver import resolve_path
        except ImportError:
            result.notes.append(
                "Warning: Could not import path_resolver or acl_walker — "
                "internal path trace skipped."
            )
            result.complete = False
            return result

        if result.entry_device and internal_dst:
            # We start the internal trace FROM the entry firewall device
            # using the entry device as the starting hop
            candidates = []
            for (entry, iface), evidence in (entries or {(result.entry_device, result.entry_iface): None}).items():
                paths = resolve_path(src_ip, internal_dst, self.device_map,
                                     vault_reader=self.vault_reader, warehouse_dir=self.warehouse_dir,
                                     nat_resolver=self.nat_resolver, start_device=entry, ingress_iface=iface,
                                     strict_adjacency=routed_entry)
                candidates.extend((entry, iface, evidence, path) for path in paths)
            from acl_engine import check_single_hop_acl
            branches = []
            for entry, iface, evidence, path in candidates:
                branch = replace(result, entry_device=entry, entry_iface=iface,
                                 hops=deepcopy(path.hops), complete=path.complete,
                                 loop=path.loop, error=path.error, notes=list(result.notes),
                                 acl_results=[], alternatives=[])
                if evidence:
                    branch.notes.extend(evidence)
                flow_src, flow_dst = src_ip, internal_dst
                for i, hop in enumerate(branch.hops):
                    if i == 0:
                        branch.acl_results.extend(self._check_entry_acl(
                            entry, flow_src, dst_ip_public, flow_dst, proto,
                            dst_port, src_port, iface, result.entry_method,
                            egress_iface=hop.egress_interface))
                    else:
                        check = check_single_hop_acl(
                            hop, flow_src, hop.translated_dst_ip or flow_dst, proto,
                            dst_port, src_port, self.vault_reader, self.warehouse_dir)
                        if check:
                            branch.acl_results.append(check)
                    flow_src = hop.translated_src_ip or flow_src
                    flow_dst = hop.translated_dst_ip or flow_dst
                branches.append(branch)
            if branches:
                first = branches[0]
                first.alternatives = branches[1:]
                return first
            result.complete = False
            result.error = "Internal route unavailable"

        return result

    # ──────────────────────────────────────────────────────────────────────
    # IPSEC ENTRY DETECTION
    # ──────────────────────────────────────────────────────────────────────

    def _detect_ipsec_entry(self, src_ip: str, dst_ip: str,
                             proto: str, dst_port: Optional[int]) -> Optional[dict]:
        """
        Check if this traffic arrives via an IPsec tunnel or VPN pool
        on any managed firewall.

        Looks for:
          - ASA: crypto ACL selectors, VTI routes, or VPN pool ranges
          - FortiGate: VPN phase2 selectors, VTI routes

        Returns dict with {device, tunnel_name, peer, entry_iface, entry_method} or None.
        """
        # ── Guard: If the source IP belongs to a managed EDGE/transit router,
        #    this is MPLS backbone transit traffic, NOT VPN traffic.
        #    Skip IPsec detection entirely to prevent false VTI route matches.
        from path_resolver import find_device_for_ip
        src_owner = find_device_for_ip(src_ip, self.device_map)
        if src_owner and "[EDGE]" in src_owner:
            return None  # Source is on a managed transit router — MPLS, not VPN

        # Check VPN pool ranges across all devices FIRST
        # Pool matches are more specific than VTI routing matches
        pool_match = self._check_vpn_pool(src_ip)
        if pool_match:
            return pool_match

        for hostname, info in self.device_map.items():
            vendor = info.get("vendor", "asa")
            raw_cfg = self._load_config(hostname, vendor)
            if not raw_cfg:
                continue

            try:
                if vendor == "asa":
                    match = self._check_asa_vpn(hostname, raw_cfg, src_ip, dst_ip, info)
                elif vendor == "fortigate":
                    match = self._check_fortigate_vpn(hostname, raw_cfg, src_ip, dst_ip, info)
                else:
                    match = None

                if match:
                    return match
            except Exception:
                continue

        return None

    def _check_vpn_pool(self, src_ip: str) -> Optional[dict]:
        """Check if src_ip falls within any VPN pool range on any device."""
        for hostname, info in self.device_map.items():
            vendor = info.get("vendor", "asa")
            for iface_name, data in info.get("interfaces", {}).items():
                if not iface_name.startswith("pool_"):
                    continue
                if not isinstance(data, dict) or not (data.get("prefix") or data.get("pool_start_ip")):
                    continue
                try:
                    from path_resolver import pool_contains
                    if pool_contains(src_ip, data):
                        pool_display = data.get("raw_name", iface_name)
                        
                        # Fix FortiGate Equivalent Flows: Map pool_ to ssl.root
                        entry_iface = iface_name
                        if vendor == "fortigate":
                            # SSL-VPN pools enter on ssl.root; IPsec mode-cfg pools on their phase1 interface
                            entry_iface = data.get("phase1") or "ssl.root"
                            
                        return {
                            "device":       hostname,
                            "entry_method": "vpn_pool",
                            "entry_iface":  entry_iface,
                            "tunnel_name":  pool_display,
                            "peer":         src_ip,
                            "vpn_filter":   None  # Will be resolved later from tunnel-group config
                        }
                except Exception:
                    continue
        return None

    def _check_asa_vpn(self, hostname: str, raw_cfg: str,
                       src_ip: str, dst_ip: str,
                       info: dict) -> Optional[dict]:
        """Use lab_asa_vpn_parser to check for VPN match."""
        try:
            parent_dir = str(Path(__file__).parent.parent)
            if parent_dir not in sys.path:
                sys.path.insert(0, parent_dir)
            import lab_asa_vpn_parser as asa_vpn
            # Check if src_ip (external peer) matches any VPN tunnel peer
            # For crypto maps, the ACL source is the local network (dst_ip of inbound packet)
            # and the ACL destination is the remote network (src_ip of inbound packet).
            parser = asa_vpn.ASAVPNParser(raw_cfg, target_ip=src_ip, source_ip=dst_ip)
            
            # Inject pre-parsed routes from device_map since text regex might fail on JSON state
            import ipaddress as _ipaddress
            for r in info.get("routes", []):
                try:
                    if r.get("prefix"):
                        net = _ipaddress.IPv4Network(r["prefix"], strict=False)
                        parser.routes.append({
                            "nameif": r.get("interface", ""),
                            "subnet": str(net.network_address),
                            "mask": str(net.netmask)
                        })
                except Exception:
                    pass
                    
            matches = parser.find_vpn_matches()
            
            for m in matches:
                if (m.get("peer") or "VTI" in m.get("type", "")) and "SA" not in m.get("type", ""):
                    # Validate that dst_ip is actually covered by this tunnel's matched subnet
                    matched_sub = m.get("matched_subnet", "")
                    
                    # Because matched_subnet represents the REMOTE encryption domain (covering src_ip),
                    # we do not validate dst_ip against it.
                    is_protected = True
                    
                    if not is_protected:
                        continue
                    
                    # Determine the tunnel's ingress interface (nameif)
                    entry_iface = m.get("interface")  # VTI nameif or crypto map interface
                    
                    return {
                        "device":       hostname,
                        "entry_method": "ipsec_tunnel",
                        "entry_iface":  entry_iface,
                        "tunnel_name":  m.get("map_name") or entry_iface,
                        "seq":          m.get("seq"),
                        "acl":          m.get("acl"),
                        "peer":         m.get("peer"),
                        "vpn_filter":   m.get("vpn_filter")
                    }
        except Exception:
            pass
        return None

    def _check_fortigate_vpn(self, hostname: str, raw_cfg: str,
                              src_ip: str, dst_ip: str,
                              info: dict) -> Optional[dict]:
        """Use lab_fortinet_vpn_parser_v2 to check for VPN match.
        
        Handles two cases for inbound traffic detection:
        1. src_ip == peer IP (the remote VPN gateway is the source)
        2. src_ip is IN the Phase2 dst-subnet (src_ip is a host BEHIND the remote peer,
           and the tunnel's remote encryption domain covers it). This is the inbound case
           where traffic originates from a host in the remote VPN network and arrives at
           this firewall via the IPsec tunnel.
        """
        if "config vpn ipsec phase1-interface" not in raw_cfg:
            return None
        
        try:
            import lab_fortinet_vpn_parser_v2 as fgt_vpn
            from path_resolver import ip_in_prefix
            import ipaddress as _ip
            import re as _re
            
            # Search using src_ip as target — the parser will check if src_ip
            # falls within any phase2 dst-subnet (remote encryption domain)
            parser = fgt_vpn.FortinetVPNParser(raw_cfg, src_ip)
            matches = parser.find_vpn_matches()
            
            # Sort Phase2 (Selectors) matches by dst-subnet specificity (longer prefix = more specific)
            # so AMOS LAB_B (198.19.15.0/26) beats MTI-core-admin (0.0.0.0/0)
            def _specificity(m):
                if "Phase2 (Selectors)" not in m.get("type", ""):
                    return 0  # VTI Phase1 matches stay in original order
                sub = m.get("matched_subnet", "0.0.0.0/0")
                try:
                    return _ip.IPv4Network(sub, strict=False).prefixlen
                except Exception:
                    return 0
            matches = sorted(matches, key=_specificity, reverse=True)
            
            for m in matches:
                if m.get("peer") and m["peer"] != "Unknown":
                    src_valid = False
                    is_vti = "VTI" in m.get("type", "")
                    match_type = m.get("type", "")
                    
                    # If Phase2 has 0.0.0.0/0 as source and destination, route-based tunnel.
                    src_subs = m.get("raw_src_subnet", m.get("src_subnet", []))
                    if not isinstance(src_subs, list): src_subs = [str(src_subs)]
                    matched_sub = m.get("matched_subnet", "")
                    if "0.0.0.0/0" in src_subs and matched_sub == "0.0.0.0/0":
                        is_vti = True

                    entry_iface = m.get("phase1_name") or m.get("interface") or m.get("map_name")

                    if src_ip == m["peer"]:
                        # Case 1: source IS the VPN peer (gateway-to-gateway, peer sending traffic)
                        src_valid = True
                    elif "Phase2 (Selectors)" in match_type:
                        # Case 2 — INBOUND TRAFFIC VIA POLICY-BASED VPN:
                        # The parser found that src_ip falls within this tunnel's dst-subnet
                        # (the remote encryption domain). This means src_ip is a host in the
                        # remote network protected by this tunnel — it sends traffic inbound
                        # through this tunnel. The dst-subnet match IS the src validation.
                        matched_sub_val = m.get("matched_subnet", "")
                        if matched_sub_val and matched_sub_val not in ("Route-Based Tunnel Interface", "0.0.0.0/0"):
                            try:
                                if ip_in_prefix(src_ip, matched_sub_val):
                                    src_valid = True
                            except Exception:
                                pass
                        if not src_valid:
                            # Fallback: parse dst-subnet from raw block
                            # NOTE: skip 0.0.0.0/0 (wildcard tunnels match everything and are ambiguous)
                            raw_block = m.get("raw_block", "")
                            m_ds = _re.search(r"set dst-subnet\s+([0-9\.]+)\s+([0-9\.]+)", raw_block)
                            if m_ds:
                                try:
                                    net = _ip.IPv4Network(f"{m_ds.group(1)}/{m_ds.group(2)}", strict=False)
                                    # Skip 0.0.0.0/0 wildcard — too broad to be authoritative
                                    if net.prefixlen > 0 and _ip.ip_address(src_ip) in net:
                                        src_valid = True
                                except Exception:
                                    pass
                    elif is_vti:
                        # VTI/Route-based: check if there's a route for src_ip through this tunnel
                        routes = info.get("routes", [])
                        best_route = None
                        best_plen = -1
                        for r in routes:
                            if ip_in_prefix(src_ip, r["prefix"]):
                                if r["prefix_len"] > best_plen:
                                    best_route = r
                                    best_plen = r["prefix_len"]
                        if best_route and best_route["interface"] == entry_iface:
                            src_valid = True
                    else:
                        # Policy-based VPN: check if src_ip is in src-subnet
                        src_subs_check = m.get("src_subnet", [])
                        if not src_subs_check and m.get("raw_src_subnet"):
                            src_subs_check = m["raw_src_subnet"]
                        if src_subs_check:
                            if isinstance(src_subs_check, list):
                                src_valid = any(ip_in_prefix(src_ip, s) for s in src_subs_check)
                            else:
                                src_valid = ip_in_prefix(src_ip, str(src_subs_check))
                        else:
                            src_valid = True  # fail open if no src-subnet found
                            
                    if not src_valid:
                        continue
                    
                    # For inbound Phase2 matches: the tunnel's dst-subnet IS the source network;
                    # we don't validate dst_ip against it (dst is the local destination)
                    # For VTI matches: dst validation is not required by phase2 selectors
                    is_protected = True
                    if not is_vti and "Phase2 (Selectors)" not in match_type:
                        # Standard outbound policy-based check: dst must be in dst-subnet
                        matched_sub = m.get("matched_subnet", "")
                        if matched_sub and matched_sub not in ("Route-Based Tunnel Interface",):
                            if not any(kw in str(matched_sub) for kw in ["Peer", "Tunnel", "Gateway", "SA"]):
                                try:
                                    if isinstance(matched_sub, list):
                                        is_protected = any(ip_in_prefix(dst_ip, s) for s in matched_sub)
                                    else:
                                        is_protected = ip_in_prefix(dst_ip, str(matched_sub))
                                except Exception:
                                    is_protected = True
                                
                    if not is_protected:
                        continue
                    
                    # The phase1-interface name is the srcintf for FortiGate policies
                    return {
                        "device":       hostname,
                        "entry_method": "ipsec_tunnel",
                        "entry_iface":  entry_iface,
                        "tunnel_name":  entry_iface,
                        "peer":         m["peer"]
                    }
        except Exception:
            pass
        return None

    # ──────────────────────────────────────────────────────────────────────
    # INTERNET ENTRY DETECTION
    # ──────────────────────────────────────────────────────────────────────

    def _find_ingress_interface(self, device: str, src_ip: str) -> Optional[str]:
        best_iface = None
        is_default_route = False
        info = self.device_map.get(device, {})
        
        # 1. Check if src_ip is directly connected on an interface
        from network_utils import ip_in_prefix, normalize_to_ip
        test_src = normalize_to_ip(src_ip)
        for iface_name, data in info.get("interfaces", {}).items():
            if not isinstance(data, dict):
                continue
            if iface_name.startswith("pool_"):
                continue  # Skip VPN pools — not physical interfaces
            prefixes = []
            if data.get("prefix"): prefixes.append(data.get("prefix"))
            if data.get("secondary_prefixes"): prefixes.extend(data.get("secondary_prefixes"))
            for pfx in prefixes:
                if pfx and ip_in_prefix(test_src, pfx):
                    best_iface = iface_name
                    break
            if best_iface:
                break
                
        # 2. Check routing table for src_ip (specific routes first)
        if not best_iface:
            from path_resolver import lpm
            routes = info.get("routes", [])
            best_routes = lpm(test_src, routes)
            if best_routes:
                matched_prefix = best_routes[0].get("prefix", "")
                best_iface = best_routes[0].get("interface")
                if matched_prefix == "0.0.0.0/0":
                    is_default_route = True

        # 3. If the RPF only matched a default route, check EDGE routers
        if is_default_route:
            edge_iface = self._rpf_via_edge_routers(test_src, device, info)
            if edge_iface:
                best_iface = edge_iface

        return best_iface

    def _ingress_candidates(self, device, source):
        from path_resolver import lpm
        routes = lpm(source, self.device_map[device].get("routes", []))
        interfaces = list(dict.fromkeys(r.get("interface") for r in routes if r.get("interface")))
        if len(interfaces) > 1:
            return interfaces
        return [self._find_ingress_interface(device, source)]

    def _destination_links(self, destination, owner):
        from path_resolver import exact_next_hop_interfaces, interface_networks, lpm, normalize_to_ip
        destination = normalize_to_ip(destination)
        exact = exact_next_hop_interfaces(destination, self.device_map)
        if exact:
            return exact
        matches = set()
        address = ipaddress.ip_address(destination)
        for device, info in self.device_map.items():
            for iface, data in info.get("interfaces", {}).items():
                if isinstance(data, dict) and not iface.startswith(("pool_", "vip_")):
                    matches.update((net.prefixlen, device, data.get("parent_interface", iface)) for net in interface_networks(data)
                                   if address in net)
            for route in lpm(destination, info.get("routes", [])):
                iface = route.get("interface")
                if (route.get("next_hop") == "directly_connected" and route["prefix_len"] and iface
                        and route.get("proto") in (None, "C", "L", "connected", "local")
                        and iface.casefold() not in {"null", "null0", "blackhole", "discard", "reject"}):
                    matches.add((route["prefix_len"], device, iface))
        if not matches:
            return []
        best = max(length for length, _, _ in matches)
        return sorted(((host, iface) for length, host, iface in matches if length == best),
                      key=lambda link: (link[0] != owner, link))

    def _external_entries(self, source, destination, owner=None):
        """Trace return routes from the closest cached destination attachment."""
        from collections import deque
        from path_resolver import exact_next_hop_interfaces, route_link_interface, scoped_route_matches

        anchors = self._destination_links(destination, owner)
        if not anchors:
            return {}, [f"No cached interface or connected route establishes an attachment for {destination}."]
        pending = deque((host, iface, (), (f"Destination attachment: {host} / {iface}.",))
                        for host, iface in anchors)
        entries, visited, gaps = {}, set(), set()
        while pending:
            device, destination_iface, trail, evidence = pending.popleft()
            link = device, destination_iface
            if device in trail:
                gaps.add((*evidence, f"Return route towards {source} loops back to {device}."))
                continue
            if link in visited:
                continue
            visited.add(link)
            info = self.device_map[device]
            age = info.get("cache_age")
            files = [path for path in info.get("source_files", ())
                     if Path(path).name in {"routing_state.txt", "route_rib.txt", "ip_routes.txt"}]
            capture = f" (routing cache {age:g}h old)" if age is not None else ""
            if files:
                capture += f" [{', '.join(map(str, files))}]"
            routes = scoped_route_matches(source, info, destination_iface)
            if not routes:
                gaps.add((*evidence, f"{device} / {destination_iface} has no cached return route covering {source}.{capture}"))
            for route in routes:
                next_hop = route.get("next_hop")
                iface = route_link_interface(route, info)
                if not iface:
                    gaps.add((*evidence, f"{device} has no verified link for cached return route {route['prefix']} via {next_hop}.{capture}"))
                    continue
                step = f"Return route on {device}: {route['prefix']} via {next_hop} on {iface}{capture}"
                steps = (*evidence, step)
                peers = exact_next_hop_interfaces(next_hop, self.device_map)
                if peers:
                    pending.extend((host, peer_iface, (*trail, device), steps) for host, peer_iface in peers)
                else:
                    if next_hop != "directly_connected":
                        steps = (*steps, f"Gateway {next_hop} has no exact match in the managed cache. "
                                 f"Ingress is inferred at {device} / {iface}.")
                    entries.setdefault((device, iface), steps)
        if entries:
            return entries, sorted({steps[-1] for steps in gaps})
        return entries, list(dict.fromkeys(step for steps in sorted(gaps) for step in steps))

    def _rpf_via_edge_routers(self, src_ip: str, fw_hostname: str, fw_info: dict) -> str:
        """
        When the firewall's RPF only returns a default route, consult EDGE/transit routers
        that are directly connected to this firewall. If any EDGE router has a specific
        BGP route for the source IP, find the shared subnet between that EDGE router
        and the firewall to determine the correct ingress interface.
        
        This implements the user's key insight:
          "To find inbound flow, check reverse flow using routing data.
           If the firewall would route TO the source via an EDGE router on servicenet,
           then the inbound traffic FROM the source enters via servicenet."
        
        Returns the correct firewall interface name, or None if no EDGE path found.
        """
        from path_resolver import lpm
        from network_utils import ip_in_prefix

        # Build a map of firewall interfaces keyed by their subnet prefix
        fw_prefix_to_iface = {}
        for iface_name, idata in fw_info.get("interfaces", {}).items():
            if not isinstance(idata, dict) or not idata.get("prefix"):
                continue
            if iface_name.startswith("pool_"):
                continue  # Skip VPN pools
            fw_prefix_to_iface[idata["prefix"]] = iface_name

        # Check all EDGE/transit routers for specific routes to the source IP
        for hostname, dev_info in self.device_map.items():
            if "[EDGE]" not in hostname:
                continue  # Only check EDGE routers (they have full BGP tables)

            edge_routes = dev_info.get("routes", [])
            if not edge_routes:
                continue

            best_routes = lpm(src_ip, edge_routes)
            if not best_routes:
                continue

            matched_prefix = best_routes[0].get("prefix", "")
            if matched_prefix == "0.0.0.0/0":
                continue  # EDGE router also only has a default — skip

            # This EDGE router has a specific route for the source IP!
            # Now find: does this EDGE router share a subnet with our firewall?
            for edge_iname, edge_idata in dev_info.get("interfaces", {}).items():
                if not isinstance(edge_idata, dict) or not edge_idata.get("prefix"):
                    continue
                edge_prefix = edge_idata["prefix"]

                # Check if this EDGE interface subnet matches any firewall interface subnet
                if edge_prefix in fw_prefix_to_iface:
                    fw_iface = fw_prefix_to_iface[edge_prefix]
                    return fw_iface

                # Also check if the EDGE router's IP falls within a firewall interface prefix
                edge_ip = edge_idata.get("ip", "")
                if edge_ip:
                    for fw_pfx, fw_iface_name in fw_prefix_to_iface.items():
                        if ip_in_prefix(edge_ip, fw_pfx):
                            return fw_iface_name

        return None

    # ──────────────────────────────────────────────────────────────────────
    # ENTRY FIREWALL ACL CHECK
    # ──────────────────────────────────────────────────────────────────────

    def _check_entry_acl(self, entry_device: str, src_ip: str,
                          dst_public: str, dst_internal: str,
                          proto: str, dst_port: Optional[int],
                          src_port: Optional[int],
                          entry_iface: Optional[str],
                          entry_method: str = "internet", egress_iface=None) -> list:
        """
        Check ACL/policy at the entry firewall for the inbound traffic.

        For ASA IPsec tunnels:
          - If 'sysopt connection permit-vpn' is configured (default), the interface
            ACL is BYPASSED for decrypted VPN traffic. Result = PERMIT.
          - If 'no sysopt connection permit-vpn', the traffic must match the
            interface ACL. The VTI nameif is used as ingress_hint.
          - Additionally, 'vpn-filter' from the tunnel-group/group-policy is checked.

        For FortiGate:
          - Decrypted VPN traffic must match a firewall policy with srcintf=phase1-iface.
          - The entry_iface is passed as ingress_hint to resolve_fortigate().

        Returns list of HopCheckResult.
        """
        try:
            from acl_engine import check_single_hop_acl
            import acl_walker as aw
            results = []
            info = self.device_map.get(entry_device, {})
            if not info:
                return results

            vendor = info.get("vendor", "asa")

            # ── ASA: Handle sysopt connection permit-vpn ──────────────────
            if vendor == "asa" and entry_method in ("ipsec_tunnel", "vpn_pool"):
                raw_cfg = self._load_config(entry_device, vendor)
                if not raw_cfg:
                    return []
                sysopt_enabled = True  # Default on ASA is enabled
                if raw_cfg and "no sysopt connection permit-vpn" in raw_cfg:
                    sysopt_enabled = False

                if sysopt_enabled:
                    # Check vpn-filter if available
                    vpn_filter_result = self._check_vpn_filter(
                        entry_device, raw_cfg, src_ip, dst_public, proto, dst_port, src_port, entry_iface
                    )
                    
                    if vpn_filter_result:
                        if vpn_filter_result.ingress_check:
                            vpn_filter_result.ingress_check.notes.append(
                                f"✅ Interface ACL on {entry_iface} bypassed by 'sysopt connection permit-vpn'"
                            )
                        results.append(vpn_filter_result)
                    else:
                        # Interface ACL is bypassed for decrypted VPN traffic and no vpn-filter
                        hop_result = aw.HopCheckResult(hostname=entry_device, vendor=vendor)
                        hop_result.ingress_check = aw.WalkResult(
                            verdict="PERMIT",
                            acl_name="sysopt-permit-vpn",
                            direction="in"
                        )
                        hop_result.ingress_check.notes.append(
                            f"✅ Permitted by 'sysopt connection permit-vpn' — "
                            f"interface ACL bypassed for decrypted {entry_method} traffic "
                            f"(iface: {entry_iface})"
                        )
                        results.append(hop_result)
                    
                    # VPN bypass applies at ingress. An outbound access-group can still filter this branch.
                    if egress_iface:
                        from path_resolver import FirewallHop
                        hop = FirewallHop(hostname=entry_device, vendor=vendor, site=info.get("site", ""),
                                          ingress_interface=entry_iface, egress_interface=egress_iface)
                        checked = check_single_hop_acl(hop, src_ip, dst_internal, proto, dst_port, src_port,
                                                       self.vault_reader, self.warehouse_dir)
                        if checked:
                            results[0].egress_check = checked.egress_check
                    return results
                # else: fall through to normal ACL check with VTI nameif as ingress

            # ── Standard ACL check (Internet, or ASA with no sysopt) ──────
            from path_resolver import FirewallHop
            hop = FirewallHop(
                hostname          = entry_device,
                vendor            = vendor,
                site              = info.get("site", "UNKNOWN"),
                ingress_interface = entry_iface,
                egress_interface  = egress_iface,
                cache_age_hours   = info.get("cache_age", 0.0)
            )

            # Modern firewalls (ASA 8.3+, FortiGate) evaluate the ingress ACL against the POST-NAT internal IP
            eval_dst = dst_internal if vendor in ("asa", "fortigate") else dst_public

            hop_check = check_single_hop_acl(
                hop=hop,
                src_ip   = src_ip,
                dst_ip   = eval_dst,
                proto    = proto,
                dst_port = dst_port,
                src_port = src_port,
                vault_reader  = self.vault_reader,
                warehouse_dir = self.warehouse_dir
            )
            if hop_check:
                results.append(hop_check)

            return results
        except Exception:
            return []

    def _check_vpn_filter(self, hostname: str, raw_cfg: str,
                           src_ip: str, dst_ip: str,
                           proto: str, dst_port: Optional[int],
                           src_port: Optional[int],
                           entry_iface: Optional[str] = None):
        """
        Check if a vpn-filter ACL exists in the tunnel-group/group-policy config
        and evaluate it against the traffic.
        """
        import re
        import acl_walker as aw
        
        # Determine pool name if we came from a pool interface
        pool_name = None
        if entry_iface and entry_iface.startswith("pool_"):
            pool_name = entry_iface.replace("pool_", "")

        vpn_filter_acl = None
        
        if pool_name:
            # We need to find all group-policies that are associated with this pool.
            # A pool can be associated directly in the group-policy:
            #   group-policy GP attributes
            #    address-pools value POOL
            # Or it can be associated via a tunnel-group:
            #   tunnel-group TG general-attributes
            #    address-pool POOL
            #    default-group-policy GP
            
            associated_gps = set()
            
            # 1. Find group-policies directly referencing the pool
            current_gp = None
            for line in raw_cfg.splitlines():
                m_gp = re.match(r'^group-policy\s+(\S+)\s+attributes', line)
                if m_gp:
                    current_gp = m_gp.group(1)
                    continue
                if current_gp and line.startswith(" "):
                    if "address-pools value " in line:
                        m_pool = re.search(r'address-pools value\s+(.+)', line)
                        if m_pool and pool_name in m_pool.group(1).split():
                            associated_gps.add(current_gp)
                elif current_gp and not line.startswith(" "):
                    current_gp = None
                    
            # 2. Find tunnel-groups referencing the pool, and extract their default-group-policy
            current_tg = None
            current_tg_pool_match = False
            current_tg_gp = None
            for line in raw_cfg.splitlines():
                m_tg = re.match(r'^tunnel-group\s+(\S+)\s+general-attributes', line)
                if m_tg:
                    if current_tg_pool_match and current_tg_gp:
                        associated_gps.add(current_tg_gp)
                    current_tg = m_tg.group(1)
                    current_tg_pool_match = False
                    current_tg_gp = None
                    continue
                if current_tg and line.startswith(" "):
                    if "address-pool " in line:
                        m_pool = re.search(r'address-pool\s+(.+)', line)
                        if m_pool and pool_name in m_pool.group(1).split():
                            current_tg_pool_match = True
                    elif "default-group-policy " in line:
                        m_gp = re.search(r'default-group-policy\s+(\S+)', line)
                        if m_gp:
                            current_tg_gp = m_gp.group(1)
                elif current_tg and not line.startswith(" "):
                    if current_tg_pool_match and current_tg_gp:
                        associated_gps.add(current_tg_gp)
                    current_tg = None
            if current_tg_pool_match and current_tg_gp:
                associated_gps.add(current_tg_gp)

            # 3. For all associated group-policies, find their vpn-filter
            matching_policies = []
            for gp in associated_gps:
                # Find the vpn-filter for this specific gp
                gp_filter = None
                in_gp = False
                for line in raw_cfg.splitlines():
                    if re.match(fr'^group-policy\s+{re.escape(gp)}\s+attributes', line):
                        in_gp = True
                        continue
                    if in_gp and line.startswith(" "):
                        if "vpn-filter value " in line:
                            m_filt = re.search(r'vpn-filter value\s+(\S+)', line)
                            if m_filt:
                                gp_filter = m_filt.group(1)
                    elif in_gp and not line.startswith(" "):
                        in_gp = False
                if gp_filter:
                    matching_policies.append({"gp": gp, "filter": gp_filter})

            # 4. If we found multiple distinct policies, prompt the user
            if matching_policies:
                if len(matching_policies) == 1:
                    vpn_filter_acl = matching_policies[0]["filter"]
                else:
                    import sys
                    print(f"\n[!] Multiple VPN profiles use the pool '{pool_name}'.", file=sys.stderr)
                    for idx, pol in enumerate(matching_policies):
                        print(f"  {idx + 1}) Group-Policy: {pol['gp']} (vpn-filter: {pol['filter']})", file=sys.stderr)
                    
                    choice = -1
                    while True:
                        try:
                            # Also allow the user to see the prompt in standard out if they are redirecting stderr
                            print(f"\n[?] Please select the group-policy profile [1-{len(matching_policies)}]: ", end="", flush=True)
                            ans = input()
                            choice = int(ans.strip())
                            if 1 <= choice <= len(matching_policies):
                                break
                            print("Invalid selection. Try again.", file=sys.stderr)
                        except ValueError:
                            print("Invalid selection. Please enter a number.", file=sys.stderr)
                        except EOFError:
                            print("\n[!] No interactive terminal detected. Defaulting to first profile.", file=sys.stderr)
                            choice = 1
                            break
                        except KeyboardInterrupt:
                            print("\n[!] Cancelled by user.", file=sys.stderr)
                            raise
                    
                    vpn_filter_acl = matching_policies[choice - 1]["filter"]

        # Fallback to the first vpn-filter if we couldn't match a pool
        if not vpn_filter_acl:
            for m in re.finditer(r'group-policy\s+(\S+)\s+attributes[\s\S]*?vpn-filter\s+value\s+(\S+)', raw_cfg):
                vpn_filter_acl = m.group(2)
                break
        
        if not vpn_filter_acl:
            return None
        
        # Load ACL state to evaluate the vpn-filter
        acl_state = ""
        try:
            acl_path = self.warehouse_dir / hostname / "acl_state.txt"
            if acl_path.exists():
                acl_state = self.vault_reader(str(acl_path))
        except Exception:
            pass
        
        walk_result = aw.walk_asa(
            acl_state, vpn_filter_acl,
            src_ip, dst_ip, proto, dst_port, direction="in",
            running_config=raw_cfg
        )
        
        if walk_result:
            hop_result = aw.HopCheckResult(hostname=hostname, vendor="asa")
            walk_result.notes.append(f"ℹ VPN-filter ACL '{vpn_filter_acl}' applied from group-policy")
            hop_result.ingress_check = walk_result
            return hop_result
        
        return None

    # ──────────────────────────────────────────────────────────────────────
    # CONFIG LOADER
    # ──────────────────────────────────────────────────────────────────────

    def _load_config(self, hostname: str, vendor: str) -> str:
        """Try loading the running config for a device from the warehouse."""
        import glob
        
        # 1. Try running_config.txt first
        primary = self.warehouse_dir / hostname / "running_config.txt"
        try:
            if primary.exists():
                content = self.vault_reader(str(primary))
                if content and len(content) > 50:
                    return content
        except Exception:
            pass

        # 2. Try external paths
        base = self.warehouse_dir.parent.parent
        for pattern in [
            str(base / "running_configs" / "encrypted" / "*" / "firewalls" / f"{hostname}.cfg"),
            str(base / "running_configs" / "encrypted" / "*" / "firewalls" / f"{hostname}.txt"),
        ]:
            for path in glob.glob(pattern):
                try:
                    content = self.vault_reader(path)
                    if content and len(content) > 50:
                        return content
                except Exception:
                    pass

        # 3. Fallback: Combine all .txt/.json files in the warehouse directory (handles segmented configs like vpn_cfg.json, acl_state.json)
        combined = ""
        device_dir = self.warehouse_dir / hostname
        if device_dir.exists():
            for ext in ("*.txt", "*.json"):
                for cfg_file in device_dir.glob(ext):
                    try:
                        content = self.vault_reader(str(cfg_file))
                        if content:
                            combined += f"\n! --- {cfg_file.name} ---\n{content}"
                    except Exception:
                        pass
            if len(combined) > 50:
                return combined

        return ""
