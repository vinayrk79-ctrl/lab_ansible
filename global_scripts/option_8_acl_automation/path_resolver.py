"""
path_resolver.py — Hop-by-Hop Path Resolver
============================================
Determines the ordered list of firewalls/routers that traffic must traverse
from src_ip to dst_ip using cached routing tables and interface maps.

Algorithm:
  1. Build a global device map from warehouse (vendor, routing table, interfaces)
  2. Find Hop 1: the device with src_ip on a directly-connected interface
  3. From Hop 1: LPM on routing table for dst_ip
     - If directly connected: path ends
     - If via next-hop IP:  find which device owns that next-hop IP → Hop 2
  4. Recurse until dst is directly connected, path exits managed network,
     or a loop is detected
  5. Return ordered list of FirewallHop objects

No live device reads — operates 100% from warehouse cache files.
"""

import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Set, Union

_SHARED = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils')
if _SHARED not in sys.path:
    sys.path.append(_SHARED)
from lab_capture_text import unwrap_command_output
try:
    import lab_ip_locator_core as locator_core   # ARP + transit-aware ownership
except Exception:
    locator_core = None


# =============================================================================
# DATA STRUCTURES
# =============================================================================


# =============================================================================
# DC → HOSTNAME PREFIX MAP
# Maps site codes to hostname prefix patterns (case-insensitive).
# Add new sites here when the network grows.
# =============================================================================
DC_SITE_PATTERNS = {
    "LAB_A": ["lab_a", "lab-asa", "lab-fgt", "lab-ios", "lab-nxos", "edge_lab_a"],
    "LAB_B": ["lab_b", "lab-srx", "edge_lab_b"],
    "LAB_C": ["lab_c", "edge_lab_c"],
    "LAB_D": ["lab_d", "edge_lab_d"],
    "LAB_E": ["lab_e", "lab-os10", "edge_lab_e"],
}

@dataclass
class FirewallHop:
    hostname:          str
    vendor:            str          # asa, fortigate, ios, azure
    site:              str          # LAB_B, LAB_A, LAB_C, LAB_D, LAB_E
    ingress_interface: Optional[str] = None
    egress_interface:  Optional[str] = None
    next_hop_ip:       Optional[str] = None   # next-hop IP from matched route
    exit_prefix:       Optional[str] = None   # the route prefix that matched dst
    cache_age_hours:   float        = 0.0
    via_tunnel:        bool         = False
    l2_bypassed:       bool         = False
    tunnel_peer:       Optional[str] = None
    translated_src_ip: Optional[str] = None
    translated_dst_ip: Optional[str] = None
    notes:             list         = field(default_factory=list)
    source_files:      list         = field(default_factory=list)


@dataclass
class PathResult:
    src_ip:    str
    dst_ip:    str
    hops:      list            # [FirewallHop]
    complete:  bool = True     # False if path exits managed network
    loop:      bool = False
    error:     Optional[str]  = None


# =============================================================================
# UTILITY: IP MEMBERSHIP CHECK
# =============================================================================

def normalize_to_ip(addr: str) -> str:
    """
    Normalize an address that may be a host IP or CIDR subnet.
    For host IPs:  "198.19.5.20"    → "198.19.5.20"
    For subnets:   "198.19.7.0/24" → "198.19.7.0"  (network address)
    Returns a plain IP string (no prefix length).
    """
    if "/" in addr:
        try:
            net = ipaddress.ip_network(addr, strict=False)
            return str(net.network_address)
        except ValueError:
            return addr.split("/")[0]
    return addr


def ip_in_prefix(ip: str, prefix: str) -> bool:
    """
    Return True if ip (host or subnet) overlaps with prefix (CIDR).
    Handles:
      - host IP vs prefix:    "198.19.5.20" in "198.19.5.0/24" → True
      - subnet vs prefix:     "198.19.7.0/24" in "198.19.19.0/16" → True
      - subnet vs subnet:     overlap check
    """
    try:
        if '-' in str(prefix) and '/' not in str(prefix):   # "start-end" pool range
            lo, hi = (ipaddress.ip_address(x.strip()) for x in str(prefix).split('-', 1))
            if '/' in str(ip):
                n = ipaddress.ip_network(ip, strict=False)
                return lo <= n.network_address and n.broadcast_address <= hi
            return lo <= ipaddress.ip_address(normalize_to_ip(ip)) <= hi
        prefix_net = ipaddress.ip_network(prefix, strict=False)
        if '/' in str(ip):
            test_net = ipaddress.ip_network(ip, strict=False)
            return test_net.subnet_of(prefix_net)
        else:
            test_ip = ipaddress.ip_address(normalize_to_ip(ip))
            return test_ip in prefix_net
    except (ValueError, TypeError):
        return False


def pool_contains(ip: str, data: dict) -> bool:
    """True if ip lies inside a pool_<name> pseudo-interface (exact start/end bounds when known)."""
    if not isinstance(data, dict):
        return False
    lo, hi = data.get("pool_start_ip"), data.get("pool_end_ip")
    if lo and hi:
        return ip_in_prefix(ip, f"{lo}-{hi}")
    return bool(data.get("prefix")) and ip_in_prefix(ip, data["prefix"])


def subnets_overlap(a: str, b: str) -> bool:
    """Return True if two CIDR prefixes overlap at all."""
    try:
        na = ipaddress.ip_network(a, strict=False)
        nb = ipaddress.ip_network(b, strict=False)
        return na.overlaps(nb)
    except ValueError:
        return False


def lpm(ip: str, routes: list) -> list:
    """
    Longest Prefix Match: find the best matching routes for ip.
    ip may be a host IP or CIDR subnet — normalized automatically.
    routes must be pre-sorted by prefix_len descending (as parsers return them).
    Returns a list of matching route dicts with the same (best) prefix length, or empty list.
    """
    test_ip = normalize_to_ip(ip)
    best_len = -1
    best_routes = []
    for route in routes:
        length = route["prefix_len"]
        if length >= best_len and ip_in_prefix(test_ip, route["prefix"]):
            if length > best_len:
                best_routes.clear()
                best_len = length
            best_routes.append(route)
    return best_routes


# =============================================================================
# DEVICE MAP BUILDER
# =============================================================================

def build_device_map(warehouse_dir: Path, vault_reader, site_filter: str = None) -> dict:
    """
    Scan the warehouse for all devices and build the device map.
    If site_filter is given (e.g. 'LAB_E', 'LAB_C'), only load devices
    whose hostname matches that site's prefix patterns.

    Returns:
        {
          "lab-device-171": {
            "vendor":     "asa",
            "site":       "LAB_E",
            "routes":     [...],
            "interfaces": {...},
            "cache_age":  2.3,
          },
          ...
        }
    """
    # Import vendor parsers — paths resolved dynamically
    _add_vendor_path()
    import vendors.asa_parser        as asa_p
    import vendors.fortigate_parser  as fgt_p
    import vendors.ios_parser        as ios_p
    import vendors.azure_parser      as az_p

    device_map = {}

    # Build prefix filter list for the selected site
    site_prefixes = []
    if site_filter:
        site_key = site_filter.upper()
        if site_key in DC_SITE_PATTERNS:
            site_prefixes = [p.lower() for p in DC_SITE_PATTERNS[site_key]]

    for host_dir in sorted(warehouse_dir.iterdir()):
        if not host_dir.is_dir():
            continue
        hostname = host_dir.name
        hn_lower = hostname.lower()

        if site_filter and site_prefixes:
            # Explicit exclusion: lab-device-112 and lab-device-113 belong to LAB_E, not LAB_B.
            if site_filter.upper() == "LAB_B" and (hn_lower.startswith("lab-device-112") or hn_lower.startswith("lab-device-113")):
                continue
            if not any(hn_lower.startswith(p) for p in site_prefixes):
                continue

        meta_file    = host_dir / "_meta.json"
        routing_file = host_dir / "routing_state.txt"

        if not routing_file.exists():
            routing_file = None

        # Load meta
        vendor = "unknown"
        site   = "UNKNOWN"
        if meta_file.exists():
            try:
                meta = json.loads(vault_reader(str(meta_file)))
                vendor = meta.get("vendor", meta.get("platform", "unknown")).lower()
                site   = meta.get("site", "UNKNOWN").upper()
            except Exception:
                pass
                
        # ── Site filter ──────────
        if site_filter:
            if site != "UNKNOWN":
                if site != site_filter.upper():
                    continue
            else:
                # Fallback to hostname prefixes
                if site_prefixes and not any(hn_lower.startswith(p) for p in site_prefixes):
                    continue

        # Normalize vendor names
        if any(k in vendor for k in ["fortinet", "fortigate", "fgt", "fortios"]):
            vendor = "fortigate"
        elif any(k in vendor for k in ["ios", "router"]):
            vendor = "ios"
        elif "azure" in vendor:
            vendor = "azure"
        elif "asa" in vendor:
            vendor = "asa"

        # Cache age
        cache_age = 999.0
        if routing_file and routing_file.exists():
            import time
            age_secs   = time.time() - routing_file.stat().st_mtime
            cache_age  = round(age_secs / 3600, 1)

        # (Routing table parsing moved below raw_cfg resolution)

        # Load interface map (for finding which device "owns" an IP)
        interfaces = {}
        vips = []
        config_file = host_dir / "running_config.txt"
        
        # Determine actual config content
        raw_cfg = ""
        if config_file.exists():
            raw_cfg = vault_reader(str(config_file))
            
        if not raw_cfg:
            # Fallback to the full running_configs repository for all vendors
            import glob
            base_dw = warehouse_dir.parent.parent  # <repo>/data_warehouse
            # Try firewalls directory first
            cfg_matches = glob.glob(str(base_dw / "running_configs" / "encrypted" / "*" / "firewalls" / f"{hostname}.cfg"))
            if not cfg_matches:
                # Try routers directory
                cfg_matches = glob.glob(str(base_dw / "running_configs" / "encrypted" / "*" / "routers" / f"{hostname}.cfg"))
            if cfg_matches:
                config_file = Path(cfg_matches[0])
                raw_cfg = vault_reader(str(config_file)) or ""

        if vendor == "unknown":
            if re.search(r"(?m)^ASA Version |^access-group \S+ (?:in|out) interface ", raw_cfg):
                vendor = "asa"
            elif re.search(r"(?m)^\s*config (?:system |firewall |vdom\s*$)", raw_cfg):
                vendor = "fortigate"
            elif re.search(r"(?m)^version \d+\.|^Cisco IOS", raw_cfg):
                vendor = "ios"

        # Load and parse routing table
        routes = []
        if routing_file and routing_file.exists():
            try:
                raw = unwrap_command_output(vault_reader(str(routing_file)) or "")
                if vendor == "asa":
                    object_catalog = asa_p.parse_object_catalog(raw_cfg) if raw_cfg else None
                    routes = asa_p.parse_routing_table(raw, object_catalog=object_catalog)
                elif vendor == "fortigate":
                    routes = fgt_p.parse_routing_table(raw)
                elif vendor == "ios":
                    routes = ios_p.parse_routing_table(raw)
                # Azure: route tables are per-subnet, loaded on-demand
            except Exception as e:
                print(f"[DEBUG] Route Parse Error ({hostname}): {e}")
                routes = []
                
        if raw_cfg:
            try:
                if vendor == "asa":
                    ifaces = asa_p.parse_interfaces(raw_cfg)
                    interfaces = {nameif: data for nameif, data in ifaces.items()}
                elif vendor == "fortigate":
                    ifaces = fgt_p.parse_interfaces(raw_cfg)
                    vips = fgt_p.parse_vips(raw_cfg)
                    for idx, vip in enumerate(vips):
                        if vip["extip"]:
                            extip = vip["extip"].split("-")[0]
                            ifaces[f"vip_{idx}"] = {"ip": extip, "mask": "255.255.255.255", "prefix": extip + "/32"}
                            
                    addr_cat = fgt_p.parse_address_catalog(raw_cfg)
                    vpn_pools = fgt_p.parse_vpn_pools(raw_cfg)
                    for pool_name in vpn_pools:
                        if pool_name in addr_cat["objects"]:
                            obj = addr_cat["objects"][pool_name]
                            if obj["type"] == "ipmask" and "subnet" in obj:
                                ifaces[f"pool_{pool_name}"] = {"ip": obj["subnet"].split("/")[0], "mask": "255.255.255.255", "prefix": obj["subnet"]}
                            elif obj["type"] == "iprange" and "start" in obj:
                                ifaces[f"pool_{pool_name}"] = {"ip": obj["start"], "mask": "255.255.255.255", "prefix": obj["start"] + "-" + obj["end"],
                                                               "pool_start_ip": obj["start"], "pool_end_ip": obj["end"], "pool_kind": "ssl-vpn"}

                    for p1_name, rng in fgt_p.parse_ipsec_modecfg_pools(raw_cfg).items():
                        ifaces[f"pool_{p1_name}"] = {"ip": rng["start"], "mask": "255.255.255.255",
                                                     "prefix": rng["start"] + "-" + rng["end"],
                                                     "pool_start_ip": rng["start"], "pool_end_ip": rng["end"],
                                                     "pool_kind": "ipsec-modecfg", "phase1": p1_name,
                                                     "raw_name": p1_name}

                    interfaces = {name: data for name, data in ifaces.items()}
                elif vendor == "ios":
                    ifaces = ios_p.parse_interfaces(raw_cfg)
                    interfaces = {name: data for name, data in ifaces.items()}
            except Exception:
                interfaces = {}

        device_map[hostname] = {
            "vendor":     vendor,
            "site":       site,
            "routes":     routes,
            "interfaces": interfaces,
            "cache_age":  cache_age,
            "vips":       vips,
            "source_files": [str(p) for p in (config_file, routing_file, host_dir / "acl_state.txt")
                             if p and p.is_file()],
        }



        # If running_config gave no interfaces, try interfaces.txt as fallback
        # (some devices only have show interface brief cached, not full running config)
        if not interfaces:
            ifaces_file = host_dir / "interfaces.txt"
            if ifaces_file.exists():
                raw_iface = vault_reader(str(ifaces_file))
                # Quick regex parse: extract IP/mask lines from show interface output
                # e.g: "  Internet address is 198.19.8.1/24"
                #      "  ip address 198.19.8.1 255.255.255.0"
                for m in re.finditer(
                    r'Internet\s+address\s+is\s+([\d.]+)/([\d]+)',
                    raw_iface, re.IGNORECASE
                ):
                    ip_str  = m.group(1)
                    plen    = m.group(2)
                    try:
                        net    = ipaddress.ip_network(f"{ip_str}/{plen}", strict=False)
                        iname  = f"iface_{ip_str}"
                        device_map[hostname]["interfaces"][iname] = {"ip": ip_str, "prefix": str(net)}
                    except ValueError:
                        pass

    # ── EDGE Router Support ──────────
    # EDGE routers don't have cached JSONs or routing_state.txt. We read their raw configs.
    edge_base = warehouse_dir.parent.parent / "edge_warehouse" / "edge_configs"
    if edge_base.exists():
        for edge_dir in edge_base.iterdir():
            if not edge_dir.is_dir(): continue
            hostname = edge_dir.name
            hn_lower = hostname.lower()

            if site_prefixes and not any(hn_lower.startswith(p) for p in site_prefixes):
                continue

            # Load raw configs
            raw_cfg = ""
            for f in edge_dir.iterdir():
                if f.name.endswith(".txt"):
                    try:
                        c = vault_reader(str(f))
                        if c: raw_cfg += f"\n=== {f.name} ===\n" + c
                    except Exception:
                        pass

            if not raw_cfg: continue

            # Parse interfaces using IOS parser
            interfaces = {}
            try:
                interfaces = ios_p.parse_interfaces(raw_cfg)
            except Exception:
                pass

            # Synthesize "connected" routes from the interfaces
            routes = []
            for ifname, ifdata in interfaces.items():
                if ifdata.get("prefix"):
                    try:
                        net = ipaddress.ip_network(ifdata["prefix"], strict=False)
                        routes.append({
                            "prefix": str(net),
                            "next_hop": "directly_connected",
                            "interface": ifname,
                            "proto": "connected",
                            "proto_code": "C",
                            "admin_distance": 0,
                            "metric": 0,
                            "prefix_len": net.prefixlen,
                            "vrf": ifdata.get("vrf")
                        })
                    except ValueError:
                        pass
            
            # Parse dynamic routes from the ip_routes.txt file included in raw_cfg
            try:
                parsed_routes = ios_p.parse_routing_table(raw_cfg)
                routes.extend(parsed_routes)
            except Exception as e:
                pass

            # Parse static routes from config
            for line in raw_cfg.splitlines():
                ls = line.strip()
                if not ls.startswith("ip route "):
                    continue
                parts = ls.split()
                if len(parts) >= 5:
                    idx = 2
                    vrf = None
                    if parts[idx].lower() == "vrf":
                        vrf = parts[idx+1]
                        idx += 2
                    if len(parts) > idx + 2:
                        ip_str = parts[idx]
                        mask_str = parts[idx+1]
                        nexthop = parts[idx+2]
                        try:
                            net = ipaddress.ip_network(f"{ip_str}/{mask_str}", strict=False)
                            routes.append({
                                "prefix": str(net),
                                "next_hop": nexthop,
                                "interface": nexthop if not "." in nexthop and not ":" in nexthop else "",
                                "proto": "static",
                                "proto_code": "S",
                                "admin_distance": 1,
                                "metric": 0,
                                "prefix_len": net.prefixlen,
                                "vrf": vrf
                            })
                        except ValueError:
                            pass

            device_map[f"🛑[EDGE] {hostname}"] = {
                "vendor":     "ios",
                "site":       "UNKNOWN",
                "routes":     sorted(routes, key=lambda r: r["prefix_len"], reverse=True),
                "interfaces": interfaces,
                "cache_age":  0.0,
                "vips":       [],
                "source_files": [str(p) for p in sorted(edge_dir.glob("*.txt"))]
            }

    return device_map


def _add_vendor_path():
    """Ensure the acl_automation directory is in sys.path for vendor imports."""
    acl_dir = str(Path(__file__).parent)
    if acl_dir not in sys.path:
        sys.path.insert(0, acl_dir)


def find_device_for_ip(src_ip: str, device_map: dict, dst_ip: str = None, exclude_device: str = None, exact: bool = False, return_all: bool = False, ipsec_resolver=None, include_routes: bool = True) -> Union[Optional[str], list]:
    """
    Find which device logically "owns" or routes from src_ip.
    If return_all is True, returns a list of all candidate starting devices.
    """
    if not device_map:
        return None

    test_ip = normalize_to_ip(src_ip)
    test_dst = normalize_to_ip(dst_ip) if dst_ip else None

    # 0. Locator core: a source that sits on a managed (non-transit) segment —
    #    interface IP, or ARP-confirmed connected host — starts at its owner.
    #    Not confident / not in this device_map → fall through to the heuristics.
    if not exact and locator_core is not None:
        hit = locator_core.owner_in_device_map(src_ip if '/' in str(src_ip) else test_ip, device_map, min_confidence=80,
                                               connected_only=True, exclude=exclude_device)
        if hit and not hit['verdict'].startswith('TRANSIT'):
            return [hit['host']] if return_all else hit['host']

    # 4 & 5. Combined Transit Border Check (VPN + Routing)
    if test_dst:
        # Find firewalls that act as transit between src_ip and dst_ip based on routing interfaces.
        transit_candidates = []
        for hostname, info in device_map.items():
            if exclude_device and hostname == exclude_device: continue
            if any(x in hostname.lower() for x in ["console", "oob", "mgmt"]): continue
            vendor = info.get("vendor", "")
            if vendor not in ["asa", "fortigate"]: continue
            
            # Find routes pointing to dst_ip
            route_matches = lpm(test_dst, info.get("routes", []))
            if not route_matches: continue
            
            # Find RPF towards src_ip
            rpf_matches = lpm(test_ip, info.get("routes", []))
            if not rpf_matches: continue
            
            if all(out.get("interface") and out.get("interface") == back.get("interface")
                   for out in route_matches for back in rpf_matches):
                continue
            prefixlen = rpf_matches[0].get("prefix_len", 0)
            transit_candidates.append((hostname, prefixlen))

        if transit_candidates:
            # Sort by RPF prefix length (longest matching route back to source is best)
            transit_candidates.sort(key=lambda x: x[1], reverse=True)
            best_score = transit_candidates[0][1]
            best_candidates = [hostname for hostname, score in transit_candidates if score == best_score]

            # Now, among the best candidates, check if any of them match an inbound IPsec VPN policy.
            vpn_matches = []
            if ipsec_resolver:
                for hostname in best_candidates:
                    info = device_map[hostname]
                    match = ipsec_resolver.resolve_ipsec(
                        hostname, info.get("vendor", ""), None, test_dst, test_ip
                    )
                    if match:
                        vpn_matches.append(hostname)
            
            if vpn_matches:
                if return_all:
                    return vpn_matches
                return vpn_matches[0]
                
            if return_all:
                return best_candidates
            return best_candidates[0]

    # 1. Exact match pass (crucial for next-hops)
    if exact:
        exact_owners = []
        for hostname, info in device_map.items():
            if exclude_device and hostname == exclude_device: continue
            for iface_name, data in info["interfaces"].items():
                if isinstance(data, dict) and data.get("ip") == test_ip:
                    exact_owners.append(hostname)
                    break
        if exact_owners:
            return exact_owners if return_all else exact_owners[0]
        return [] if return_all else None  # If we require an exact IP match and didn't find one, fail.

    # 2. Direct interface match (longest prefix match logic for src_ip)
    candidates = []
    for hostname, info in device_map.items():
        if exclude_device and hostname == exclude_device:
            continue
        for iface_name, data in info["interfaces"].items():
            if not isinstance(data, dict):
                continue
            prefixes = []
            if data.get("prefix"):
                prefixes.append(data.get("prefix"))
            if data.get("secondary_prefixes"):
                prefixes.extend(data.get("secondary_prefixes"))
            
            matched = False
            for prefix in prefixes:
                if prefix and ip_in_prefix(test_ip, prefix):
                    net = ipaddress.ip_network(prefix, strict=False)
                    is_fw = 1 if any(x in hostname.lower() for x in ["fw", "firewall", "asa", "fgt"]) else 0
                    candidates.append((net.prefixlen, is_fw, hostname))
                    matched = True
                    break
            if matched:
                break
                
    top_candidates = []
    if candidates:
        if return_all:
            # If return_all is True, return ALL firewalls that have an interface covering the IP,
            # regardless of prefix length (handles shared transit/VLANs where a /16 and /24 overlap).
            top_candidates = candidates
        else:
            max_prefix = max(c[0] for c in candidates)
            top_candidates = [c for c in candidates if c[0] == max_prefix]

    if top_candidates:
        if return_all:
            return list(set(c[2] for c in top_candidates))
        return top_candidates[0][2]
        
    if not include_routes:
        return [] if return_all else None

    # 3. External / routing match
    route_candidates = []
    best_prefix_len = -1
    for hostname, info in device_map.items():
        if exclude_device and hostname == exclude_device: continue
        if not return_all and any(x in hostname.lower() for x in ["console", "oob", "mgmt"]): continue
        for route in info.get("routes", []):
            if route["prefix"] == "0.0.0.0/0": continue
            if ip_in_prefix(test_ip, route["prefix"]):
                plen = route.get("prefix_len", 0)
                if plen > best_prefix_len:
                    best_prefix_len = plen
                    route_candidates = [hostname]
                elif plen == best_prefix_len and hostname not in route_candidates:
                    route_candidates.append(hostname)

    if top_candidates:
        if return_all:
            return list(set(c[2] for c in top_candidates))
        return top_candidates[0][2]
        
    if route_candidates:
        if return_all:
            return list(set(route_candidates))
        return route_candidates[0]


def find_device_owning_nexthop(next_hop_ip: str, device_map: dict, exclude_device: str = None, return_all: bool = False) -> Union[Optional[str], list]:
    """
    Find which device has the next_hop_ip exactly on one of its interfaces.
    If exact match fails (e.g. VRRP/HSRP VIP), fall back to finding a device with an interface in the same subnet.
    """
    exact_match = find_device_for_ip(next_hop_ip, device_map, exclude_device=exclude_device, exact=True, return_all=return_all)
    
    if exact_match:
        return sorted(set(exact_match)) if return_all else exact_match

    subnet_owners = []
    test_ip = normalize_to_ip(next_hop_ip)
    
    for hostname, info in device_map.items():
        if exclude_device and hostname == exclude_device:
            continue
        for iface_name, data in info.get("interfaces", {}).items():
            if not isinstance(data, dict):
                continue
            pfx = data.get("prefix")
            sec_pfxs = data.get("secondary_prefixes", [])
            all_pfxs = [pfx] + sec_pfxs if pfx else sec_pfxs
            
            for p in all_pfxs:
                if p and ip_in_prefix(test_ip, p):
                    subnet_owners.append(hostname)
                    break

    if subnet_owners:
        return sorted(set(subnet_owners)) if return_all else subnet_owners[0]
        
    return [] if return_all else None


def exact_next_hop_interfaces(address, device_map, exclude_device=None):
    """Identify the specific managed interfaces with this next-hop address."""
    return sorted({(host, data.get("parent_interface", iface)) for host, dev in device_map.items() if host != exclude_device
                  for iface, data in dev.get("interfaces", {}).items()
                  if isinstance(data, dict) and not iface.startswith(("pool_", "vip_"))
                  and address == data.get("ip")})


def interface_networks(data):
    for prefix in (data.get("prefix"), *(data.get("secondary_prefixes") or ())):
        if prefix:
            try:
                network = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue
            if network.prefixlen:
                yield network


def vrf_name(name):
    return None if name in (None, "", "default", "global") else name


def scoped_route_matches(address, device, iface):
    interfaces = device.get("interfaces", {})
    context = interfaces.get(iface) or {}
    routes = device.get("routes", [])
    if "vrf" in context:
        vrf = vrf_name(context["vrf"])
        routes = [route for route in routes if vrf_name(route.get("vrf")) == vrf]
    if context.get("vdom"):
        routes = [route for route in routes
                  if (route.get("vdom") or (interfaces.get(route.get("interface")) or {}).get("vdom"))
                  in (None, context["vdom"])]
    matches = lpm(address, routes)
    if matches and all(route.get("admin_distance") is not None for route in matches):
        distance = min(route["admin_distance"] for route in matches)
        matches = [route for route in matches if route["admin_distance"] == distance]
    # Metrics from different routing protocols need not be comparable.
    if (matches and len({route.get("proto") for route in matches}) == 1
            and all(route.get("metric") is not None for route in matches)):
        metric = min(route["metric"] for route in matches)
        matches = [route for route in matches if route["metric"] == metric]
    return list({(r["prefix"], r.get("interface"), r.get("next_hop")): r for r in matches}.values())


def route_link_interface(route, device):
    """Identify the local link for a route, including static routes without an interface."""
    iface, gateway = route.get("interface"), route.get("next_hop")
    if iface and iface.casefold() in {"null", "null0", "blackhole", "discard", "reject"}:
        return None
    try:
        address = ipaddress.ip_address(gateway)
    except ValueError:
        return iface if gateway == "directly_connected" else None
    interfaces = device.get("interfaces", {})
    if iface:
        networks = list(interface_networks(interfaces.get(iface) or {}))
        return iface if not networks or any(address in network for network in networks) else None
    matches = []
    for name, data in interfaces.items():
        if name.startswith(("pool_", "vip_")) or not isinstance(data, dict):
            continue
        if "vrf" in route and vrf_name(route["vrf"]) != vrf_name(data.get("vrf")):
            continue
        if route.get("vdom") and route["vdom"] != data.get("vdom"):
            continue
        matches.extend((network.prefixlen, data.get("parent_interface", name))
                       for network in interface_networks(data) if address in network)
    if matches:
        best = max(length for length, _ in matches)
        links = {name for length, name in matches if length == best}
        if len(links) == 1:
            return links.pop()
    return None


# =============================================================================
# INTERFACE IDENTIFICATION
# =============================================================================

def find_ingress_interface(ip: str, device_info: dict) -> Optional[str]:
    """
    Find which interface on the device contains the given IP.
    Returns interface/nameif name.
    """
    for iface_name, data in device_info.get("interfaces", {}).items():
        prefix = data.get("prefix") if isinstance(data, dict) else data
        if prefix and ip_in_prefix(ip, prefix):
            return iface_name
            
    # If not directly connected, traffic from this IP arrives on the interface 
    # we would use to route back to it.
    route_matches = lpm(ip, device_info.get("routes", []))
    if route_matches and "interface" in route_matches[0]:
        return route_matches[0]["interface"]
        
    return None


def find_egress_interface(route: dict) -> Optional[str]:
    """Extract egress interface name from a matched route dict."""
    return route.get("interface")


# =============================================================================
# MAIN PATH RESOLVER
# =============================================================================

def _dfs_path(current_hostname: str, src_ip: str, current_dst_ip: str, 
              current_hops: list, visited: set, device_map: dict, 
              vault_reader, warehouse_dir, dc_scope: str, nat_resolver=None, ipsec_resolver=None,
              initial_ingress_iface: str = None, strict_adjacency: bool = False) -> list:
    """Recursive DFS to trace all possible ECMP paths."""
    
    # Base case: loop detected
    if current_hostname in visited:
        res = PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=list(current_hops))
        res.loop = True
        res.error = f"Routing loop detected at {current_hostname}"
        return [res]

    visited = set(visited)
    visited.add(current_hostname)
    dev = device_map[current_hostname]

    if initial_ingress_iface and (not current_hops or strict_adjacency):
        ingress_iface = initial_ingress_iface
    else:
        ingress_iface = find_ingress_interface(src_ip, dev) if not current_hops else \
                        find_ingress_interface_via_nexthop(current_hostname, current_hops, dev)

    # ─── SAME SUBNET (LAYER 2) CHECK ──────────────────────────────
    if not current_hops:
        shared_prefix = None
        shared_iface = None
        for iface_name, data in dev.get("interfaces", {}).items():
            pfx = data.get("prefix") if isinstance(data, dict) else data
            if pfx and ip_in_prefix(src_ip, pfx) and ip_in_prefix(current_dst_ip, pfx):
                shared_prefix = pfx
                shared_iface = iface_name
                break

        if shared_prefix:
            hop = FirewallHop(
                hostname          = current_hostname,
                vendor            = dev["vendor"],
                site              = dev["site"],
                ingress_interface = shared_iface,
                egress_interface  = shared_iface,
                next_hop_ip       = "directly_connected",
                exit_prefix       = shared_prefix,
                cache_age_hours   = dev["cache_age"],
                via_tunnel        = False,
                l2_bypassed       = True
            )
            hop.notes.append(f"Source and Destination are in the same subnet ({shared_prefix}) on {shared_iface} (L2 switched). Firewall is bypassed.")
            res = PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=list(current_hops) + [hop])
            res.complete = True
            return [res]

    # INBOUND IPsec VPN Check (Did it arrive via a tunnel?)
    inbound_ipsec_notes = []
    if ipsec_resolver and ingress_iface and len(current_hops) == 0:
        try:
            # Check if there is a VPN bound to the ingress interface covering the source IP
            inbound_match = ipsec_resolver.resolve_ipsec(
                current_hostname, dev["vendor"], ingress_iface,
                current_dst_ip, src_ip  # Swap src/dst to check if src_ip is covered by a VPN on ingress
            )
            if inbound_match:
                inbound_ipsec_notes.append(
                    f"🔓 Arrived via inbound IPsec tunnel '{inbound_match.get('tunnel_name', inbound_match.get('map_name'))}' "
                    f"from peer {inbound_match.get('peer')}"
                )
        except Exception as e:
            inbound_ipsec_notes.append(f"[WARNING] Inbound IPsec resolution crashed: {e}")

    # DNAT PRE-TRANSLATION (Check if this device DNATs current_dst_ip on ingress)
    dnat_notes = []
    translated_dst_ip = None
    if dev.get("vendor") in ("asa", "fortigate") and nat_resolver and ingress_iface:
        dnat_res = nat_resolver.resolve_dnat(current_dst_ip, preferred_device=current_hostname, ingress_iface=ingress_iface)
        if dnat_res.matched and dnat_res.translated_ip:
            translated_dst_ip = dnat_res.translated_ip
            current_dst_ip = translated_dst_ip
            dnat_notes.extend(dnat_res.notes)
    else:
        for vip in dev.get("vips", []):
            if vip["extip"] == current_dst_ip or ip_in_prefix(current_dst_ip, vip["extip"] + "/32"):
                translated_dst_ip = vip["mappedip"]
                current_dst_ip = translated_dst_ip
                dnat_notes.append(f"🔄 DNAT (VIP) matched: translated {vip['extip']} to {vip['mappedip']}")
                break

    # LPM for dst_ip on this device's routing table
    route_matches = (scoped_route_matches(current_dst_ip, dev, ingress_iface)
                     if strict_adjacency else lpm(current_dst_ip, dev["routes"]))

    if not route_matches and not strict_adjacency:
        owning_devices = find_device_for_ip(current_dst_ip, device_map, exclude_device=current_hostname, return_all=True, exact=True)
        if owning_devices:
            route_matches = [{
                "prefix": current_dst_ip + "/32",
                "next_hop": "mpls_implicit_jump",
                "interface": "MPLS_CORE",
                "mpls_targets": owning_devices
            }]

    if not route_matches:
        hop = FirewallHop(
            hostname          = current_hostname,
            vendor            = dev["vendor"],
            site              = dev["site"],
            ingress_interface = ingress_iface,
            egress_interface  = None,
            cache_age_hours   = dev["cache_age"],
            translated_dst_ip = translated_dst_ip
        )
        if dnat_notes:
            hop.notes.extend(dnat_notes)
        hop.notes.append(f"No route to {current_dst_ip} — check routing table")
        res = PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=list(current_hops) + [hop])
        res.complete = False
        if strict_adjacency:
            res.error = f"{current_hostname} has no cached forward route covering {current_dst_ip}."
        return [res]

    all_paths = []
    
    # ECMP Branching: Iterate through ALL route matches
    for route in route_matches:
        branch_hops = list(current_hops)
        
        egress_iface = route_link_interface(route, dev) if strict_adjacency else find_egress_interface(route)
        next_hop_ip  = route.get("next_hop")
        via_tunnel   = egress_iface and any(
            t in egress_iface.lower() for t in ["tunnel", "vpn", "ipsec"]
        )

        hop = FirewallHop(
            hostname          = current_hostname,
            vendor            = dev["vendor"],
            site              = dev["site"],
            ingress_interface = ingress_iface,
            egress_interface  = egress_iface,
            next_hop_ip       = next_hop_ip if next_hop_ip != "directly_connected" else None,
            exit_prefix       = route.get("prefix"),
            cache_age_hours   = dev["cache_age"],
            via_tunnel        = via_tunnel,
            translated_dst_ip = translated_dst_ip
        )
        
        if dnat_notes:
            hop.notes.extend(dnat_notes)

        if inbound_ipsec_notes:
            hop.notes.extend(inbound_ipsec_notes)

        if dev["cache_age"] > 24:
            hop.notes.append(f"⚠ Cache is {dev['cache_age']}h old — results may be stale")
            
        if len(route_matches) > 1:
            hop.notes.append(f"ℹ ECMP branch via {next_hop_ip}")

        branch_hops.append(hop)

        if strict_adjacency and not egress_iface:
            error = f"{current_hostname} has no verified egress link for cached route {route['prefix']} via {next_hop_ip}."
            all_paths.append(PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=branch_hops, complete=False, error=error))
            continue

        # Apply SNAT if it occurred on this hop
        # NAT Translation Check
        # For accurate NAT on ASA/FGT, we must pass the ingress and egress interfaces we just discovered.
        next_src_ip = src_ip
        if nat_resolver:
            try:
                snat_res = nat_resolver.resolve_snat(
                    src_ip, dst_ip=current_dst_ip, egress_device=current_hostname,
                    ingress_iface=ingress_iface, egress_iface=egress_iface
                )
                if snat_res and snat_res.matched:
                    hop.translated_src_ip = snat_res.translated_ip
                    hop.notes.extend(snat_res.notes)
                    next_src_ip = snat_res.translated_ip
            except Exception as e:
                hop.notes.append(f"[WARNING] NAT resolution crashed: {e}")

        # IPsec VPN Check
        if ipsec_resolver and not via_tunnel:
            try:
                ipsec_match = ipsec_resolver.resolve_ipsec(
                    current_hostname, dev["vendor"], egress_iface,
                    next_src_ip, current_dst_ip
                )
                if ipsec_match:
                    next_hop_ip = ipsec_match.get("peer")
                    via_tunnel = True
                    hop.via_tunnel = True
                    hop.tunnel_peer = next_hop_ip
                    hop.next_hop_ip = next_hop_ip if next_hop_ip != "directly_connected" else None
                    hop.notes.append(f"🔒 IPsec tunnel '{ipsec_match.get('tunnel_name')}' to {next_hop_ip}")
                    hop.notes.append(f"   (Matched encryption domain: {ipsec_match.get('matched_subnet')})")
                    if ipsec_match.get("acl"):
                        hop.notes.append(f"   (Crypto ACL: {ipsec_match.get('acl')})")
            except Exception as e:
                hop.notes.append(f"[WARNING] IPsec resolution crashed: {e}")

        # ─── Is dst directly connected here? (path ends) ──────────────
        if next_hop_ip == "directly_connected":
            res = PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=branch_hops)
            res.complete = True
            all_paths.append(res)
            continue

        # ─── Find next hop device ─────────────────────────────────────
        if not next_hop_ip:
            hop.notes.append(f"Next hop IP unknown for route {route.get('prefix')}")
            res = PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=branch_hops)
            res.complete = False
            all_paths.append(res)
            continue

        if strict_adjacency:
            peers = exact_next_hop_interfaces(next_hop_ip, device_map, exclude_device=current_hostname)
        elif next_hop_ip == "mpls_implicit_jump":
            peers = [(host, None) for host in route.get("mpls_targets", [])]
            hop.notes.append(f"☁ Jumping across MPLS/Core to {peers[0][0]} (Destination IP matched connected subnet)")
        else:
            peers = [(host, None) for host in find_device_owning_nexthop(
                next_hop_ip, device_map, exclude_device=current_hostname, return_all=True)]
        
        if not peers:
            hop.notes.append(
                f"→ Next hop {next_hop_ip} (route: {route.get('prefix')}) "
                f"exits managed network / not in {dc_scope}cache"
            )
            res = PathResult(src_ip=src_ip, dst_ip=current_dst_ip, hops=branch_hops)
            res.complete = False
            if strict_adjacency:
                res.error = f"Forward next hop {next_hop_ip} on {current_hostname} has no exact interface match in the managed cache."
            all_paths.append(res)
            continue

        # Recurse into all candidate next devices (handles HA / VRRP ambiguities)
        for next_dev, next_iface in peers:
            branch_results = _dfs_path(
                next_dev, next_src_ip, current_dst_ip, branch_hops, 
                visited, device_map, vault_reader, warehouse_dir, dc_scope,
                nat_resolver=nat_resolver, ipsec_resolver=ipsec_resolver,
                initial_ingress_iface=next_iface, strict_adjacency=strict_adjacency
            )
            all_paths.extend(branch_results)

    return all_paths


def resolve_path(src_ip: str, dst_ip: str, device_map: dict, vault_reader=None, warehouse_dir=None, nat_resolver=None,
                 start_device: str = None, ingress_iface: str = None, strict_adjacency: bool = False) -> list:
    """
    Resolve the hop-by-hop path from src_ip to dst_ip.
    Returns a list of PathResult objects (multiple if ECMP exists).
    """
    dc_scope = "managed "
    
    if warehouse_dir and vault_reader:
        try:
            from ipsec_resolver import IPsecResolver
            ipsec_resolver = IPsecResolver(device_map, vault_reader, warehouse_dir)
        except ImportError:
            ipsec_resolver = None
    else:
        ipsec_resolver = None

    # ─── Step 1: Find the device that src_ip enters through ───────────────
    if start_device:
        src_devices = [start_device]
    else:
        src_devices = find_device_for_ip(src_ip, device_map, dst_ip=dst_ip, return_all=True, ipsec_resolver=ipsec_resolver)
    
    src_devices = sorted(set(src_devices or []))
    
    if not src_devices:
        res = PathResult(src_ip=src_ip, dst_ip=dst_ip, hops=[])
        res.complete = False
        res.error    = (
            f"Could not find any managed device with a directly-connected "
            f"interface containing {src_ip}. "
            f"Check that device cache is fresh and routing_state.txt exists."
        )
        return [res]

    # ─── Step 2: DFS Trace ─────────────────────────────────────────
    all_paths = []
    for src_device in src_devices:
        paths = _dfs_path(
            src_device, src_ip, dst_ip, [], set(), 
            device_map, vault_reader, warehouse_dir, dc_scope, nat_resolver=nat_resolver, ipsec_resolver=ipsec_resolver,
            initial_ingress_iface=ingress_iface, strict_adjacency=strict_adjacency
        )
        all_paths.extend(paths)

    for path in all_paths:
        for hop in path.hops:
            hop.source_files = device_map[hop.hostname].get("source_files", [])
    return all_paths


def find_ingress_interface_via_nexthop(hostname: str, hops: list, dev: dict) -> Optional[str]:
    """
    For hops after the first, determine ingress interface by checking
    which interface the previous hop's next-hop IP falls on.
    """
    if not hops:
        return None
    prev_hop = hops[-1]
    if not prev_hop.next_hop_ip:
        return None

    import ipaddress
    try:
        prev_nh = ipaddress.ip_address(prev_hop.next_hop_ip)
        for iface_name, data in dev.get("interfaces", {}).items():
            prefix = data.get("prefix") if isinstance(data, dict) else data
            if not prefix:
                continue
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                if prev_nh in net:
                    return iface_name
            except ValueError:
                continue
    except ValueError:
        pass

    return None
