"""
ipsec_resolver.py — IPsec VPN Traffic Resolver
==============================================
Detects if traffic leaving an interface is encapsulated into an IPsec tunnel.

Usage:
  resolver = IPsecResolver(device_map, vault_reader, warehouse_dir)
  match = resolver.resolve_ipsec(hostname, vendor, egress_iface, src_ip, dst_ip)
  if match:
      next_hop = match["peer"]
"""

import sys
from pathlib import Path
from typing import Optional

# Ensure option_8_acl_automation is on the path
_HERE = Path(__file__).parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from path_resolver import ip_in_prefix

class IPsecResolver:
    def __init__(self, device_map: dict, vault_reader, warehouse_dir: Path):
        self.device_map = device_map
        self.vault_reader = vault_reader
        self.warehouse_dir = Path(warehouse_dir)
        # Cache for loaded configs to avoid re-reading files on every hop
        self._config_cache = {}

    def resolve_ipsec(self, hostname: str, vendor: str, egress_iface: str,
                      src_ip: str, dst_ip: str) -> Optional[dict]:
        """
        Check if traffic from src_ip to dst_ip leaving egress_iface is IPsec encrypted.
        Returns a dict: {"tunnel_name": str, "peer": str, "matched_subnet": str} or None
        """
        raw_cfg = self._load_config(hostname, vendor)
        if not raw_cfg:
            return None

        try:
            if vendor == "asa" or vendor == "ios":
                return self._check_asa_vpn(hostname, raw_cfg, src_ip, dst_ip, egress_iface)
            elif vendor == "fortigate":
                return self._check_fortigate_vpn(hostname, raw_cfg, src_ip, dst_ip, egress_iface)
        except Exception as e:
            # Silently fail on parser errors to not disrupt the main trace
            pass

        return None

    def _check_asa_vpn(self, hostname: str, raw_cfg: str,
                       src_ip: str, dst_ip: str, egress_iface: str) -> Optional[dict]:
        """Check ASA/IOS VPNs using ASAVPNParser"""
        parent_dir = str(Path(__file__).parent.parent / "shared_utils")
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
        import lab_asa_vpn_parser as asa_vpn

        # The ASA parser uses target_ip to match against the destination subnet
        # and source_ip to match against the source subnet in Crypto Maps
        parser = asa_vpn.ASAVPNParser(raw_cfg, target_ip=dst_ip, source_ip=src_ip)
        matches = parser.find_vpn_matches()

        valid_matches = []
        for m in matches:
            if not m.get("peer"):
                continue
                
            # Enforce Route Evidence:
            if egress_iface:
                # If the VPN has an interface bound, it MUST match the egress interface.
                # (This prevents crypto maps on 'outside' from capturing traffic routing out 'inside')
                if m.get("interface") and m.get("interface") != egress_iface:
                    continue
                        
            valid_matches.append(m)

        if not valid_matches:
            return None

        # Sort by (prefix length, route evidence) descending
        def _score(m):
            subnet = m.get("matched_subnet", "")
            plen = -1
            
            try:
                import ipaddress
                if "/" in subnet: plen = ipaddress.IPv4Network(subnet, strict=False).prefixlen
                elif subnet: plen = 32
            except Exception: pass
            
            is_vti = (subnet == "Route-Based Tunnel Interface") or ("Route-Based" in m.get("type", ""))
            if is_vti:
                # If no specific protected subnet (e.g. 0.0.0.0/0 or generic match), use plen = 1 as catch-all
                if plen <= 0 or "Tunnel Destination" in subnet or subnet == "Route-Based Tunnel Interface":
                    plen = 1
            
            # Route Evidence Score (1 if it matches the egress_iface, 0 otherwise)
            route_score = 0
            if egress_iface:
                if m.get("interface") == egress_iface:
                    route_score = 1
                    
            return (plen, route_score)

        scored_matches = []
        for m in valid_matches:
            score_tuple = _score(m)
            plen, route_score = score_tuple
            
            if plen == 0 and route_score == 0:
                continue
                
            scored_matches.append((m, score_tuple))
            
        if not scored_matches:
            return None

        scored_matches.sort(key=lambda x: x[1], reverse=True)
        best = scored_matches[0][0]

        return {
            "tunnel_name": best.get("map_name", "unknown"),
            "peer": best["peer"],
            "matched_subnet": best.get("matched_subnet", dst_ip),
            "acl": best.get("acl")
        }

    def _check_fortigate_vpn(self, hostname: str, raw_cfg: str,
                             src_ip: str, dst_ip: str, egress_iface: str) -> Optional[dict]:
        """Check Fortinet VPNs using FortinetVPNParser"""
        import lab_fortinet_vpn_parser_v2 as fgt_vpn

        parser = fgt_vpn.FortinetVPNParser(raw_cfg, dst_ip)
        matches = parser.find_vpn_matches()
        
        # Pre-parse static routes from raw_cfg to combat stale offline RIB caches
        static_routes = []
        import re, ipaddress
        in_static = False
        curr_dst = None
        curr_dev = None
        for line in raw_cfg.splitlines():
            line = line.strip()
            if line.startswith("config router static"):
                in_static = True
            elif in_static and line == "end":
                in_static = False
            elif in_static:
                if line.startswith("edit "):
                    curr_dst = "0.0.0.0/0"
                    curr_dev = None
                elif line.startswith("set dst "):
                    parts = line.replace("set dst ", "").strip().split()
                    if len(parts) == 2:
                        try: curr_dst = str(ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=False))
                        except: pass
                elif line.startswith("set device "):
                    curr_dev = line.replace("set device ", "").strip('"\'')
                elif line.startswith("next") or line == "next":
                    if curr_dev:
                        static_routes.append({"prefix": curr_dst, "dev": curr_dev})
                        
        best_static_dev = None
        best_static_plen = -1
        try:
            target_ip = ipaddress.IPv4Address(dst_ip)
            for sr in static_routes:
                net = ipaddress.IPv4Network(sr["prefix"], strict=False)
                if target_ip in net:
                    if net.prefixlen > best_static_plen:
                        best_static_plen = net.prefixlen
                        best_static_dev = sr["dev"]
        except Exception:
            pass

        valid_matches = []
        for m in matches:
            if not m.get("peer") or m["peer"] == "Unknown":
                continue
            
            # We NO LONGER hard filter Phase 1 VTIs by egress_iface here.
            # Why? Because if the offline RIB cache is stale, egress_iface defaults to the WAN port.
            # We want all VTIs to compete using static route evidence or default scores.
            valid_matches.append(m)

        if not valid_matches:
            return None

        # Sort by (prefix length, route evidence) descending
        def _score(m):
            subnet = m.get("matched_subnet", "")
            map_name = m.get("map_name")
            
            plen = -1
            if subnet == "Route-Based Tunnel Interface" or subnet == "0.0.0.0/0": 
                plen = 0 # Base for VTI is 0, since it catches everything unless a static route overrides it.
            else:
                try:
                    if "/" in subnet: plen = ipaddress.IPv4Network(subnet, strict=False).prefixlen
                    elif subnet: plen = 32
                except Exception: pass
            
            route_score = 0
            
            # 1. Config Evidence: Check if this tunnel has the BEST static route in the config for dst_ip!
            if best_static_dev and best_static_dev == map_name:
                plen = best_static_plen # Use the static route's prefix length!
                route_score = 2 # Configured static route strongly beats generic egress_iface
            
            # 2. RIB Evidence: Route Evidence Score from path_resolver (stale-prone)
            if egress_iface:
                phase1_name = m.get("phase1_name")
                if map_name == egress_iface or phase1_name == egress_iface:
                    if route_score < 1:
                        route_score = 1
                elif m.get("bound_interface") == egress_iface:
                    # Is this a Route-Based VPN that we are falsely matching on its physical interface?
                    is_vti = False
                    if "VTI" in m.get("type", ""):
                        is_vti = True
                    elif m.get("matched_subnet") == "0.0.0.0/0":
                        src_subs = m.get("raw_src_subnet", [])
                        if not isinstance(src_subs, list): src_subs = [str(src_subs)]
                        if "0.0.0.0/0" in src_subs:
                            is_vti = True
                            
                    if not is_vti:
                        if route_score < 1:
                            route_score = 1
                    
            return (plen, route_score)

        scored_matches = []
        for m in valid_matches:
            score_tuple = _score(m)
            plen, route_score = score_tuple
            
            # Filter out Route-Based tunnels (VTI) that have NO routing evidence
            if plen == 0 and route_score == 0:
                continue
                
            scored_matches.append((m, score_tuple))
            
        if not scored_matches:
            return None

        scored_matches.sort(key=lambda x: x[1], reverse=True)
        best = scored_matches[0][0]

        return {
            "tunnel_name": best.get("map_name", "unknown"),
            "peer": best["peer"],
            "matched_subnet": best.get("matched_subnet", dst_ip),
            "acl": best.get("acl")
        }


    def _load_config(self, hostname: str, vendor: str) -> str:
        """Try loading the running config for a device from the warehouse."""
        if hostname in self._config_cache:
            return self._config_cache[hostname]

        import glob
        
        # 1. Try running_config.txt first
        primary = self.warehouse_dir / hostname / "running_config.txt"
        try:
            if primary.exists():
                content = self.vault_reader(str(primary))
                if content and len(content) > 50:
                    self._config_cache[hostname] = content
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
                        self._config_cache[hostname] = content
                        return content
                except Exception:
                    pass

        # 3. Fallback: Combine all .txt files in the warehouse directory
        combined = ""
        device_dir = self.warehouse_dir / hostname
        if device_dir.exists():
            for txt_file in device_dir.glob("*.txt"):
                try:
                    content = self.vault_reader(str(txt_file))
                    if content:
                        combined += f"\n! --- {txt_file.name} ---\n{content}"
                except Exception:
                    pass
            if len(combined) > 50:
                self._config_cache[hostname] = combined
                return combined

        self._config_cache[hostname] = ""
        return ""
