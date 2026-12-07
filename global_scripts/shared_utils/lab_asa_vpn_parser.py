#!/usr/bin/env python3
"""
LAB Networks - ASA VPN Config Parser
Parses raw Cisco ASA running-configs to correlate a target IP to VPN peers.
Supports Policy-Based (Crypto Maps) and Route-Based (VTI) IPsec.
"""

import re
import ipaddress

class ASAVPNParser:
    def __init__(self, config_text, target_ip, source_ip=None):
        self.config_lines = [line.strip() for line in config_text.splitlines()]
        self.target_ip = None
        self.target_subnet = None
        self.source_ip = None
        self.source_subnet = None
        try:
            if "/" in target_ip:
                self.target_subnet = ipaddress.IPv4Network(target_ip, strict=False)
            else:
                self.target_ip = ipaddress.ip_address(target_ip)
        except ValueError:
            pass

        if source_ip:
            try:
                if "/" in source_ip:
                    self.source_subnet = ipaddress.IPv4Network(source_ip, strict=False)
                else:
                    self.source_ip = ipaddress.ip_address(source_ip)
            except ValueError:
                pass

        self.objects = {}         # name -> [ipaddress.IPv4Network, ...]
        self.live_sas = []
        self.object_groups = {}   # name -> [name_of_object_or_group, ...]
        self.acls = {}            # name -> [permitted_object_or_group_or_subnet, ...]
        self.crypto_maps = []     # [{'name': X, 'seq': Y, 'acl': Z, 'peer': P}]
        self.crypto_map_interfaces = {} # map_name -> [interface, ...]
        self.vtis = {}            # nameif -> peer_ip
        self.routes = []          # [{'nameif': X, 'subnet': Y, 'mask': Z}]
        self.tunnel_groups = {}   # peer_ip -> {'group_policy': name}
        self.group_policies = {}  # name -> {'vpn_filter': acl_name}
        self.vpn_pools = {}       # pool_name -> {'start': ip, 'end': ip, 'prefix': cidr}

        self._parse_config()

    def _parse_config(self):
        # State tracking
        current_object = None
        current_object_group = None
        current_interface = None
        
        for line in self.config_lines:
            if not line: continue
            
            # --- Object Parsing ---
            if line.startswith("object network"):
                parts = line.split()
                if len(parts) >= 3:
                    current_object = parts[2]
                    current_object_group = None
                    self.objects[current_object] = []
                    continue
            
            if current_object:
                if line.startswith("host "):
                    ip_str = line.split()[1]
                    try:
                        self.objects[current_object].append(ipaddress.IPv4Network(f"{ip_str}/32"))
                    except: pass
                elif line.startswith("subnet "):
                    parts = line.split()
                    if len(parts) >= 3:
                        try:
                            self.objects[current_object].append(ipaddress.IPv4Network(f"{parts[1]}/{parts[2]}"))
                        except: pass
                elif line.startswith("range "):
                    parts = line.split()
                    if len(parts) >= 3:
                        try:
                            start = ipaddress.IPv4Address(parts[1])
                            end = ipaddress.IPv4Address(parts[2])
                            self.objects[current_object].extend(ipaddress.summarize_address_range(start, end))
                        except: pass
                if not line.startswith(" ") and not line.startswith("object network"):
                    current_object = None

            # --- Object Group Parsing ---
            if line.startswith("object-group network"):
                parts = line.split()
                if len(parts) >= 3:
                    current_object_group = parts[2]
                    current_object = None
                    self.object_groups[current_object_group] = []
                    continue
            
            if current_object_group:
                if line.startswith("network-object object "):
                    self.object_groups[current_object_group].append(line.split()[2])
                elif line.startswith("network-object host "):
                    ip_str = line.split()[2]
                    obj_name = f"_anon_host_{ip_str}"
                    self.objects[obj_name] = []
                    try:
                        self.objects[obj_name].append(ipaddress.IPv4Network(f"{ip_str}/32"))
                        self.object_groups[current_object_group].append(obj_name)
                    except: pass
                elif line.startswith("network-object "):
                    parts = line.split()
                    if len(parts) >= 3:
                        obj_name = f"_anon_sub_{parts[1]}"
                        self.objects[obj_name] = []
                        try:
                            self.objects[obj_name].append(ipaddress.IPv4Network(f"{parts[1]}/{parts[2]}"))
                            self.object_groups[current_object_group].append(obj_name)
                        except: pass
                
                if not line.startswith(" ") and not line.startswith("object-group network"):
                    current_object_group = None

            # --- ACL Parsing ---
            if line.startswith("access-list"):
                parts = line.split()
                if "extended permit ip" in line:
                    acl_name = parts[1]
                    if acl_name not in self.acls:
                        self.acls[acl_name] = []
                    
                    # Syntax: access-list <name> extended permit ip <source_obj> <dest_obj>
                    try:
                        ip_idx = parts.index("ip")
                        idx = ip_idx + 1
                        
                        def parse_obj(parts, start_idx):
                            if start_idx >= len(parts): return None, start_idx
                            if parts[start_idx] == "object-group" and start_idx + 1 < len(parts): 
                                return parts[start_idx+1], start_idx + 2
                            if parts[start_idx] == "object" and start_idx + 1 < len(parts): 
                                return parts[start_idx+1], start_idx + 2
                            if parts[start_idx] == "host" and start_idx + 1 < len(parts): 
                                obj_name = f"_anon_acl_host_{parts[start_idx+1]}"
                                self.objects[obj_name] = [ipaddress.IPv4Network(f"{parts[start_idx+1]}/32")]
                                return obj_name, start_idx + 2
                            if parts[start_idx] in ["any", "any4"]: 
                                obj_name = "_anon_acl_any"
                                self.objects[obj_name] = [ipaddress.IPv4Network("0.0.0.0/0")]
                                return obj_name, start_idx + 1
                            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[start_idx]) and start_idx + 1 < len(parts):
                                obj_name = f"_anon_acl_sub_{parts[start_idx]}"
                                self.objects[obj_name] = [ipaddress.IPv4Network(f"{parts[start_idx]}/{parts[start_idx+1]}")]
                                return obj_name, start_idx + 2
                            return None, start_idx + 1 # fallback

                        # Parse source object
                        src_obj, dest_idx = parse_obj(parts, idx)
                        # Parse destination object
                        dst_obj, _ = parse_obj(parts, dest_idx)
                        
                        if src_obj and dst_obj:
                            self.acls[acl_name].append({"src": src_obj, "dst": dst_obj})
                    except ValueError:
                        pass

            # --- Crypto Map Parsing ---
            if line.startswith("crypto map"):
                # crypto map servicenet_map 15 match address servicenet_iridium_voice
                # crypto map servicenet_map 15 set peer 198.19.32.212
                # crypto map servicenet_map interface outside
                parts = line.split()
                if len(parts) >= 4 and parts[2] == "interface":
                    # Note: index 2 for 'interface' because 'crypto map map_name interface iface' -> ['crypto', 'map', 'map_name', 'interface', 'iface']
                    # wait, 'crypto map mymap interface outside' -> parts[3] is 'interface', parts[2] is 'mymap'
                    pass # handled below
                if len(parts) >= 5 and parts[3] == "interface":
                    map_name = parts[2]
                    iface = parts[4]
                    if map_name not in self.crypto_map_interfaces:
                        self.crypto_map_interfaces[map_name] = []
                    self.crypto_map_interfaces[map_name].append(iface)
                elif len(parts) >= 7 and parts[4] == "match" and parts[5] == "address":
                    self.crypto_maps.append({
                        "name": parts[2],
                        "seq": parts[3],
                        "acl": parts[6],
                        "peer": None
                    })
                elif len(parts) >= 7 and parts[4] == "set" and parts[5] == "peer":
                    peer_ip = parts[6]
                    map_name = parts[2]
                    map_seq = parts[3]
                    for cmap in self.crypto_maps:
                        if cmap['name'] == map_name and cmap['seq'] == map_seq:
                            cmap['peer'] = peer_ip

            # --- VTI Interface Parsing ---
            if line.startswith("interface Tunnel"):
                # Handle both "interface Tunnel1" and "interface Tunnel 1"
                current_interface = line[len("interface "):].strip()
                self.vtis[current_interface] = {"nameif": None, "peer": None}
                continue

            if current_interface:
                if line.startswith("nameif "):
                    self.vtis[current_interface]["nameif"] = line.split()[1]
                elif line.startswith("tunnel destination "):
                    self.vtis[current_interface]["peer"] = line.split()[2]
                
                if line.startswith("!") or line.startswith("interface ") and not line.startswith("interface Tunnel"):
                    current_interface = None

            # --- Live SA Parsing ---
            if line.startswith("interface: "):
                current_interface = line.split("interface: ")[1].strip()
                self.live_sas.append({"interface": current_interface, "peer": None, "crypto_map": None})
            elif line.startswith("Crypto map tag:") and len(self.live_sas) > 0:
                match = re.search(r"Crypto map tag: ([^,]+)", line)
                if match: self.live_sas[-1]["crypto_map"] = match.group(1)
            elif line.startswith("current_peer:") and len(self.live_sas) > 0:
                match = re.search(r"current_peer:\s+([0-9\.]+)", line)
                if match: self.live_sas[-1]["peer"] = match.group(1)

            # --- Route Parsing ---
            if line.startswith("route "):
                # route vti-AzureAPAC 198.19.33.0 255.255.252.0 198.19.34.2 1
                parts = line.split()
                if len(parts) >= 4:
                    self.routes.append({
                        "nameif": parts[1],
                        "subnet": parts[2],
                        "mask": parts[3]
                    })
            else:
                # Parse routing table format: S 198.19.35.0 255.255.255.0 [1/0] via 198.19.34.2, vti-AzureAPAC
                rmatch = re.match(r"^[A-Za-z\*\s]+\s+([0-9\.]+)\s+([0-9\.]+)\s+\[\d+/\d+\]\s+via\s+[0-9\.]+,?\s+(\S+)", line)
                if rmatch:
                    self.routes.append({
                        "nameif": rmatch.group(3),
                        "subnet": rmatch.group(1),
                        "mask": rmatch.group(2)
                    })

            # --- Tunnel-Group Parsing ---
            # tunnel-group 198.19.35.170 general-attributes
            #  default-group-policy GP_VPN_AZURE
            tg_match = re.match(r'^tunnel-group\s+(\S+)\s+general-attributes', line)
            if tg_match:
                current_tunnel_group = tg_match.group(1)
                if current_tunnel_group not in self.tunnel_groups:
                    self.tunnel_groups[current_tunnel_group] = {}
            elif hasattr(self, '_current_tunnel_group') and self._current_tunnel_group:
                pass  # handled below

            if line.strip().startswith("default-group-policy "):
                # Find the most recent tunnel-group context
                parts = line.strip().split()
                if len(parts) >= 2:
                    # Associate with the last tunnel-group we saw
                    for tg_key in reversed(list(self.tunnel_groups.keys())):
                        if 'group_policy' not in self.tunnel_groups[tg_key]:
                            self.tunnel_groups[tg_key]['group_policy'] = parts[1]
                            break

            # --- Group-Policy Parsing ---
            # group-policy GP_VPN_AZURE attributes
            #  vpn-filter value ACL_VPN_FILTER
            gp_match = re.match(r'^group-policy\s+(\S+)\s+attributes', line)
            if gp_match:
                gp_name = gp_match.group(1)
                if gp_name not in self.group_policies:
                    self.group_policies[gp_name] = {}

            if line.strip().startswith("vpn-filter value "):
                parts = line.strip().split()
                if len(parts) >= 3:
                    # Associate with the last group-policy we saw
                    for gp_key in reversed(list(self.group_policies.keys())):
                        if 'vpn_filter' not in self.group_policies[gp_key]:
                            self.group_policies[gp_key]['vpn_filter'] = parts[2]
                            break

            # --- IP Local Pool Parsing ---
            # ip local pool VPN_POOL 198.19.36.1-198.19.36.254 mask 255.255.255.0
            pool_match = re.match(r'^ip\s+local\s+pool\s+(\S+)\s+([\d.]+)-([\d.]+)(?:\s+mask\s+([\d.]+))?', line)
            if pool_match:
                pool_name = pool_match.group(1)
                start_ip = pool_match.group(2)
                end_ip = pool_match.group(3)
                mask = pool_match.group(4) if pool_match.group(4) else "255.255.255.255"
                try:
                    net = ipaddress.IPv4Network(f"{start_ip}/{mask}", strict=False)
                    self.vpn_pools[pool_name] = {
                        "start": start_ip,
                        "end": end_ip,
                        "mask": mask,
                        "prefix": str(net)
                    }
                except ValueError:
                    self.vpn_pools[pool_name] = {
                        "start": start_ip,
                        "end": end_ip,
                        "mask": mask,
                        "prefix": f"{start_ip}/{mask}"
                    }

    def _resolve_group(self, item_name, resolved=None):
        if resolved is None: resolved = set()
        networks = []
        if item_name in resolved: return networks
        resolved.add(item_name)

        if item_name in self.objects:
            networks.extend(self.objects[item_name])
        
        if item_name in self.object_groups:
            for child in self.object_groups[item_name]:
                networks.extend(self._resolve_group(child, resolved))
                
        return networks

    def find_vpn_matches(self):
        if not self.target_ip and not self.target_subnet:
            return []

        results = []

        # 1. Policy Based VPNs
        # Pre-resolve all ACLs to their constituent networks to save time
        acl_networks = {}
        for acl_name, items in self.acls.items():
            acl_networks[acl_name] = []
            for item in items:
                src_nets = self._resolve_group(item["src"])
                dst_nets = self._resolve_group(item["dst"])
                acl_networks[acl_name].append({"src_nets": src_nets, "dst_nets": dst_nets})
        
        # Check Crypto Maps
        for cmap in self.crypto_maps:
            acl = cmap.get('acl')
            peer = cmap.get('peer')
            if not peer: continue
            
            # Check if the user is explicitly searching for the peer IP itself
            if self.target_ip and str(self.target_ip) == peer:
                 results.append({
                     "type": "VPN Peer IP",
                     "peer": peer,
                     "map_name": cmap.get('name', 'Unknown'),
                     "matched_subnet": f"Peer Gateway ({peer})"
                 })
                 
            if not acl: continue
            
            rules = acl_networks.get(acl, [])
            for rule in rules:
                dst_matched = False
                src_matched = False
                matched_dst_net = None
                
                # Check DST against self.target_ip/subnet
                for net in rule["dst_nets"]:
                    if self.target_subnet and net.overlaps(self.target_subnet):
                        dst_matched = True; matched_dst_net = net; break
                    elif self.target_ip and self.target_ip in net:
                        dst_matched = True; matched_dst_net = net; break
                        
                # Check SRC against self.source_ip/subnet
                if not self.source_ip and not self.source_subnet:
                    # If no source provided, assume matched (backward compatibility)
                    src_matched = True
                else:
                    for net in rule["src_nets"]:
                        if self.source_subnet and net.overlaps(self.source_subnet):
                            src_matched = True; break
                        elif self.source_ip and self.source_ip in net:
                            src_matched = True; break

                if src_matched and dst_matched:
                    ifaces = self.crypto_map_interfaces.get(cmap['name'], [])
                    if not ifaces:
                        ifaces = [None] # If we don't know the interface, allow it to match anywhere
                    vpn_filter = self._get_vpn_filter_for_peer(peer)
                    for iface in ifaces:
                        results.append({
                            "type": "Policy-Based (Crypto Map)",
                            "peer": peer,
                            "map_name": cmap['name'],
                            "seq": cmap.get('seq', ''),
                            "acl": acl,
                            "matched_subnet": str(matched_dst_net) if matched_dst_net else "Unknown",
                            "interface": iface,
                            "vpn_filter": vpn_filter
                        })
                    break # Matched this map, no need to check other networks for this map

        # 2. Route Based VPNs (VTI)
        # Map nameif to tunnel destination
        nameif_to_peer = {}
        for tun, data in self.vtis.items():
            if data['nameif'] and data['peer']:
                nameif_to_peer[data['nameif']] = data['peer']
            if data['peer'] and self.target_ip and str(self.target_ip) == data['peer']:
                results.append({
                    "type": "Route-Based (VTI Endpoint)",
                    "peer": data['peer'],
                    "map_name": tun,
                    "matched_subnet": f"Tunnel Destination ({data['peer']})"
                })

        for route in self.routes:
            try:
                # ONLY consider this route a VPN route if the interface is actually a known VTI!
                if route['nameif'] not in nameif_to_peer and route['nameif'] not in [d['nameif'] for d in self.vtis.values() if d['nameif']]:
                    continue
                    
                if route['subnet'] == "0.0.0.0" and route['mask'] in ["0.0.0.0", "0"]:
                    continue
                net = ipaddress.IPv4Network(f"{route['subnet']}/{route['mask']}")
                matched = False
                if self.target_subnet and net.overlaps(self.target_subnet):
                    matched = True
                elif self.target_ip and self.target_ip in net:
                    matched = True
                
                if matched:
                    peer = nameif_to_peer.get(route['nameif'])
                    vpn_filter = None
                    if peer:
                        vpn_filter = self._get_vpn_filter_for_peer(peer)
                    
                    results.append({
                        "type": "Route-Based (VTI)",
                        "peer": peer or "Unknown_VTI_Peer",
                        "interface": route['nameif'],
                        "matched_subnet": str(net),
                        "vpn_filter": vpn_filter
                    })
            except: pass

        # 3. Check Live IPsec SAs
        for sa in self.live_sas:
            if sa.get("peer") and self.target_ip and str(self.target_ip) == sa["peer"]:
                # Avoid duplicates with VTI Endpoint
                already_found = any(r.get("peer") == sa["peer"] for r in results)
                if not already_found:
                    results.append({
                        "type": "Live IPsec SA (ASA)",
                        "peer": sa["peer"],
                        "interface": sa["interface"],
                        "map_name": sa["crypto_map"] or "Unknown",
                        "matched_subnet": f"Live SA Peer ({sa['peer']})"
                    })
        return results

    def _get_vpn_filter_for_peer(self, peer_ip):
        """Look up the vpn-filter ACL for a given tunnel-group peer IP."""
        tg = self.tunnel_groups.get(peer_ip, {})
        gp_name = tg.get('group_policy')
        if gp_name:
            gp = self.group_policies.get(gp_name, {})
            return gp.get('vpn_filter')
        return None

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3:
        print("Usage: python3 lab_asa_vpn_parser.py <config_file> <target_ip>")
        sys.exit(1)
        
    config_file = sys.argv[1]
    target_ip = sys.argv[2]
    
    with open(config_file, "r") as f:
        cfg = f.read()
        
    parser = ASAVPNParser(cfg, target_ip)
    matches = parser.find_vpn_matches()
    
    import json
    print(json.dumps(matches, indent=2))
