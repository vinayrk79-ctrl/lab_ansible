"""
LAB Longest Prefix Match (LPM) Engine
--------------------------------------
Mathematical routing simulator. Resolves Next-Hop IPs recursively and understands vendor-specific Administrative Distance (AD) metrics.
"""

import re
import ipaddress

class LabRoutingEngine:
    def __init__(self):
        pass

    def _parse_cisco_asa(self, text):
        routes = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            # E.g. S*       0.0.0.0 0.0.0.0 [1/0] via 198.19.39.65, outside
            # C        198.19.11.0 255.255.255.0 is directly connected, inside
            # R        198.19.31.0 255.255.255.0 [120/5] via 198.19.39.97, 00:00:21, servicenet
            if 'via' in line or 'connected' in line:
                parts = re.split(r'\s+', line)
                if len(parts) >= 3:
                    try:
                        ip = parts[1]
                        mask = parts[2]
                        if ip == '0.0.0.0' and mask == '0.0.0.0':
                            network = ipaddress.ip_network('0.0.0.0/0')
                        else:
                            network = ipaddress.ip_network(f"{ip}/{mask}", strict=False)

                        next_hop = None
                        interface = None
                        ad = None
                        metric = None

                        if 'via' in line:
                            via_match = re.search(r'via\s+([0-9\.]+)', line)
                            if via_match:
                                next_hop = via_match.group(1)
                        else:
                            next_hop = "connected"

                        # Extract interface name (last comma-separated token)
                        comma_parts = [p.strip() for p in line.split(',')]
                        if len(comma_parts) >= 2:
                            last = comma_parts[-1].strip()
                            # Interface names don't start with digits or contain brackets
                            if last and not last[0].isdigit() and '[' not in last:
                                interface = last

                        # Extract AD/metric from [AD/metric]
                        ad_match = re.search(r'\[(\d+)/(\d+)\]', line)
                        if ad_match:
                            ad = int(ad_match.group(1))
                            metric = int(ad_match.group(2))

                        route_type = parts[0].rstrip('*')

                        routes.append({
                            'cidr': str(network),
                            'network': network,
                            'prefix_len': network.prefixlen,
                            'next_hop': next_hop,
                            'interface': interface,
                            'type': route_type,
                            'ad': ad,
                            'metric': metric,
                            'raw': line
                        })
                    except Exception:
                        pass
        return routes

    def _parse_fortios(self, text):
        routes = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            # S*      0.0.0.0/0 [10/0] via 198.19.40.1, port1
            # C       172.16.0.0/16 is directly connected, port2
            if '/' in line and ('via' in line or 'connected' in line):
                parts = re.split(r'\s+', line)
                if len(parts) >= 2:
                    try:
                        network_str = parts[1]
                        network = ipaddress.ip_network(network_str, strict=False)

                        next_hop = None
                        interface = None
                        ad = None
                        metric = None

                        if 'via' in line:
                            via_match = re.search(r'via\s+([0-9\.]+)', line)
                            if via_match:
                                next_hop = via_match.group(1)
                        else:
                            next_hop = "connected"

                        # Extract interface (after last comma)
                        comma_parts = [p.strip() for p in line.split(',')]
                        if len(comma_parts) >= 2:
                            last = comma_parts[-1].strip()
                            # Fortinet: port1, port2 etc. Also handle [1/0] trailing
                            iface = re.match(r'^([a-zA-Z][\w\-\.]*)', last)
                            if iface:
                                interface = iface.group(1)

                        # AD/metric
                        ad_match = re.search(r'\[(\d+)/(\d+)\]', line)
                        if ad_match:
                            ad = int(ad_match.group(1))
                            metric = int(ad_match.group(2))

                        route_type = parts[0].rstrip('*')

                        routes.append({
                            'cidr': str(network),
                            'network': network,
                            'prefix_len': network.prefixlen,
                            'next_hop': next_hop,
                            'interface': interface,
                            'type': route_type,
                            'ad': ad,
                            'metric': metric,
                            'raw': line
                        })
                    except Exception:
                        pass
        return routes

    def _parse_cisco_ios(self, text):
        """Parse Cisco IOS 'show ip route' output — uses CIDR notation like 198.19.4.0/24"""
        routes = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            # E.g. O        198.19.4.0/24 [110/2] via 198.19.18.1, 00:00:21, GigabitEthernet0/0
            # C        172.16.0.0/16 is directly connected, GigabitEthernet0/1
            # S*       0.0.0.0/0 [1/0] via 198.19.40.1
            if '/' in line and ('via' in line or 'connected' in line):
                parts = re.split(r'\s+', line)
                if len(parts) >= 2:
                    try:
                        network_str = parts[1]
                        network = ipaddress.ip_network(network_str, strict=False)

                        next_hop = None
                        interface = None
                        ad = None
                        metric = None

                        if 'via' in line:
                            via_match = re.search(r'via\s+([0-9\.]+)', line)
                            if via_match:
                                next_hop = via_match.group(1)
                        else:
                            next_hop = "connected"

                        # Extract interface name
                        comma_parts = [p.strip() for p in line.split(',')]
                        if len(comma_parts) >= 2:
                            last = comma_parts[-1].strip()
                            if last and not last[0].isdigit() and '[' not in last:
                                interface = last
                        # Fallback interface extraction for IOS format like "connected, GigabitEthernet0/1"
                        if not interface and 'connected,' in line:
                            idx = line.find('connected,')
                            interface = line[idx+10:].strip()

                        ad_match = re.search(r'\[(\d+)/(\d+)\]', line)
                        if ad_match:
                            ad = int(ad_match.group(1))
                            metric = int(ad_match.group(2))

                        route_type = parts[0].rstrip('*')

                        routes.append({
                            'cidr': str(network),
                            'network': network,
                            'prefix_len': network.prefixlen,
                            'next_hop': next_hop,
                            'interface': interface,
                            'type': route_type,
                            'ad': ad,
                            'metric': metric,
                            'raw': line
                        })
                    except Exception:
                        pass
        return routes

    def _parse_juniper_srx(self, text):
        routes = []
        current_route = None

        for line in text.splitlines():
            line = line.strip()
            if not line: continue
            
            # Check for prefix line e.g., 0.0.0.0/0          *[Static/5] 297w0d 13:28:24
            m_prefix = re.match(r'^([0-9\.]+/\d+)\s+\*?\[([^\]]+)\]', line)
            if m_prefix:
                if current_route:
                    routes.append(current_route)
                
                network_str = m_prefix.group(1)
                protocol_str = m_prefix.group(2) # e.g. "Static/5"
                
                ad = None
                route_type = protocol_str
                if '/' in protocol_str:
                    parts = protocol_str.split('/')
                    route_type = parts[0]
                    try: ad = int(parts[1])
                    except ValueError: pass
                        
                try:
                    network = ipaddress.ip_network(network_str, strict=False)
                    current_route = {
                        'cidr': str(network),
                        'network': network,
                        'prefix_len': network.prefixlen,
                        'next_hop': None,
                        'interface': None,
                        'type': route_type,
                        'ad': ad,
                        'metric': 0,
                        'raw': line
                    }
                except ValueError:
                    current_route = None
                    
            elif current_route:
                # Check for next-hop line
                current_route['raw'] += " " + line
                
                m_to = re.search(r'to\s+([0-9\.]+)', line)
                if m_to:
                    current_route['next_hop'] = m_to.group(1)
                elif 'Reject' in line or 'Discard' in line:
                    current_route['next_hop'] = 'blackhole'
                elif current_route['type'] in ('Direct', 'Local'):
                    current_route['next_hop'] = 'connected'
                    
                m_via = re.search(r'via\s+([^\s]+)', line)
                if m_via:
                    current_route['interface'] = m_via.group(1)
                    
                routes.append(current_route)
                current_route = None

        if current_route:
            routes.append(current_route)

        return routes

    def parse_table(self, vendor_fmt, text):
        if not text: return []
        if 'asa' in vendor_fmt:
            return self._parse_cisco_asa(text)
        elif 'fortios' in vendor_fmt or 'fortinet' in vendor_fmt:
            return self._parse_fortios(text)
        elif 'ios' in vendor_fmt:
            return self._parse_cisco_ios(text)
        elif 'juniper' in vendor_fmt:
            return self._parse_juniper_srx(text)
        # Fallback: try IOS/FortiOS CIDR format then ASA space format
        r = self._parse_cisco_ios(text)
        if r: return r
        return self._parse_cisco_asa(text)

    def parse_config(self, vendor_fmt, text):
        """Parse static routes from offline configuration files."""
        routes = []
        if not text: return routes
        
        if 'asa' in vendor_fmt:
            # ASA format: route outside 198.19.4.0 255.255.255.0 198.19.18.1 1
            for line in text.splitlines():
                ls = line.strip()
                if ls.startswith('route '):
                    parts = ls.split()
                    if len(parts) >= 5:
                        try:
                            iface = parts[1]
                            ip = parts[2]
                            mask = parts[3]
                            nhop = parts[4]
                            if ip == '0.0.0.0' and mask == '0.0.0.0':
                                net = ipaddress.ip_network('0.0.0.0/0')
                            else:
                                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                            routes.append({
                                'cidr': str(net), 'network': net, 'prefix_len': net.prefixlen,
                                'next_hop': nhop, 'interface': iface, 'type': 'S (Config)',
                                'ad': 1, 'metric': 0, 'raw': ls
                            })
                        except ValueError:
                            pass
                            
        elif 'ios' in vendor_fmt:
            # IOS format: ip route [vrf X] 198.19.4.0 255.255.255.0 [interface] 198.19.18.1 [AD]
            import re
            for line in text.splitlines():
                ls = line.strip()
                if ls.startswith('ip route '):
                    ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', ls)
                    if len(ips) >= 2:
                        try:
                            ip = ips[0]
                            mask = ips[1]
                            nhop = ips[2] if len(ips) >= 3 else 'connected'
                            if ip == '0.0.0.0' and mask == '0.0.0.0':
                                net = ipaddress.ip_network('0.0.0.0/0')
                            else:
                                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                            routes.append({
                                'cidr': str(net), 'network': net, 'prefix_len': net.prefixlen,
                                'next_hop': nhop, 'interface': None, 'type': 'S (Config)',
                                'ad': 1, 'metric': 0, 'raw': ls
                            })
                        except ValueError:
                            pass
                            
        elif 'fortios' in vendor_fmt or 'fortinet' in vendor_fmt:
            # FortiOS format block:
            # config router static
            #   edit 1
            #     set dst 198.19.4.0 255.255.255.0
            #     set gateway 198.19.18.1
            #     set device "port1"
            current_dst = None
            current_gw = None
            current_dev = None
            in_static = False
            for line in text.splitlines():
                ls = line.strip()
                if ls == 'config router static':
                    in_static = True
                elif ls == 'end' and in_static:
                    in_static = False
                elif in_static and ls.startswith('edit '):
                    current_dst = current_gw = current_dev = None
                elif in_static and ls.startswith('set dst '):
                    current_dst = ls[8:].replace('"', '')
                elif in_static and ls.startswith('set gateway '):
                    current_gw = ls[12:].replace('"', '')
                elif in_static and ls.startswith('set device '):
                    current_dev = ls[11:].replace('"', '')
                elif in_static and ls == 'next':
                    if current_dst and current_gw:
                        try:
                            ip, mask = current_dst.split()[:2]
                            if ip == '0.0.0.0' and mask == '0.0.0.0':
                                net = ipaddress.ip_network('0.0.0.0/0')
                            else:
                                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                            routes.append({
                                'cidr': str(net), 'network': net, 'prefix_len': net.prefixlen,
                                'next_hop': current_gw, 'interface': current_dev, 'type': 'S (Config)',
                                'ad': 10, 'metric': 0, 'raw': f"set dst {current_dst} via {current_gw} dev {current_dev}"
                            })
                        except Exception:
                            pass
                            
        elif 'juniper' in vendor_fmt:
            # Junos format: set routing-options static route 198.19.41.0/16 next-hop 198.19.18.1
            # Or: set routing-options static route 10.0.0.0/8 discard
            for line in text.splitlines():
                ls = line.strip()
                if 'routing-options static route ' in ls:
                    parts = ls.split('route ')[1].split()
                    if len(parts) >= 1:
                        try:
                            network_str = parts[0]
                            if '/' not in network_str:
                                continue
                            ip, mask = network_str.split('/')
                            if ip == '0.0.0.0' and mask == '0':
                                net = ipaddress.ip_network('0.0.0.0/0')
                            else:
                                net = ipaddress.ip_network(network_str, strict=False)
                                
                            nhop = 'blackhole'
                            if 'next-hop' in ls:
                                nhop_idx = parts.index('next-hop') if 'next-hop' in parts else -1
                                if nhop_idx != -1 and len(parts) > nhop_idx + 1:
                                    nhop = parts[nhop_idx + 1]
                            elif 'discard' in ls or 'reject' in ls:
                                nhop = 'blackhole'
                                
                            routes.append({
                                'cidr': str(net), 'network': net, 'prefix_len': net.prefixlen,
                                'next_hop': nhop, 'interface': None, 'type': 'Static (Config)',
                                'ad': 5, 'metric': 0, 'raw': ls
                            })
                        except Exception:
                            pass
        return routes

    def find_winner(self, target_ip, routes):
        try:
            target = ipaddress.ip_address(target_ip)
        except ValueError:
            return None

        best_route = None
        for r in routes:
            if target in r['network']:
                if best_route is None or r['prefix_len'] > best_route['prefix_len']:
                    best_route = r

        if best_route:
            br = best_route.copy()
            del br['network']
            return br
        return None

    def find_all_matches(self, target_ip, routes, skip_default=True):
        """Return all routes matching the target IP, sorted by prefix length descending."""
        try:
            target = ipaddress.ip_address(target_ip)
        except ValueError:
            return []

        matches = []
        for r in routes:
            if target in r['network']:
                if skip_default and r['prefix_len'] == 0:
                    continue
                br = r.copy()
                del br['network']
                matches.append(br)

        matches.sort(key=lambda x: x['prefix_len'], reverse=True)
        return matches

    def resolve_recursive(self, target_ip, all_devices_routes, ip_to_device=None):
        """
        Trace the forwarding path across devices.
        all_devices_routes: dict of {hostname: [route_list]}
        ip_to_device: dict of {ip_string: hostname} for interface IP ownership
        Returns list of (hostname, route_dict) tuples forming the path.
        """
        if not ip_to_device:
            return []

        try:
            target = ipaddress.ip_address(target_ip)
        except ValueError:
            return []

        path = []
        visited = set()
        current_ip = target_ip

        # Find the first device that has the most specific route
        best_host = None
        best_route = None
        best_prefix = -1
        for host, routes in all_devices_routes.items():
            winner = self.find_winner(current_ip, routes)
            if winner and winner['prefix_len'] > best_prefix:
                best_host = host
                best_route = winner
                best_prefix = winner['prefix_len']

        if best_host and best_route:
            path.append((best_host, best_route))
            visited.add(best_host)

            # Follow next-hop chain
            nh = best_route.get('next_hop')
            max_hops = 10
            while nh and nh != 'connected' and max_hops > 0:
                max_hops -= 1
                nh_device = ip_to_device.get(nh)
                if not nh_device or nh_device in visited:
                    break
                visited.add(nh_device)
                if nh_device in all_devices_routes:
                    nh_routes = all_devices_routes[nh_device]
                    nh_winner = self.find_winner(target_ip, nh_routes)
                    if nh_winner:
                        path.append((nh_device, nh_winner))
                        nh = nh_winner.get('next_hop')
                    else:
                        break
                else:
                    break

        return path


class LabVPNSensor:
    def __init__(self):
        pass
