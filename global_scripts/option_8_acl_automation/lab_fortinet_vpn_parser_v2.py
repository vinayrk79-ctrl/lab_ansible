#!/usr/bin/env python3
import re
import ipaddress
import shlex

class FortinetVPNParser:
    def __init__(self, vpn_text, target_ip):
        self.vpn_text = vpn_text
        self.target_ip_str = target_ip
        self.target_ip = None
        self.target_subnet = None
        try:
            if "/" in target_ip:
                self.target_subnet = ipaddress.IPv4Network(target_ip, strict=False)
            else:
                self.target_ip = ipaddress.ip_address(target_ip)
        except ValueError:
            pass

    def _parse_fortinet_blocks(self):
        blocks = []
        current_config = None
        current_edit = None
        current_lines = []
        
        for line in self.vpn_text.splitlines():
            sline = line.strip()
            if not sline: continue
            
            if sline.startswith("config "):
                current_config = sline[7:]
            elif sline.startswith("edit "):
                current_edit = sline[5:].strip('"\'')
                if current_config:
                    current_lines = [f"config {current_config}", line]
                else:
                    current_lines = [line]
            elif sline == "next":
                if current_edit is not None:
                    current_lines.append(line)
                    blocks.append({
                        "type": current_config,
                        "name": current_edit,
                        "lines": current_lines
                    })
                    current_edit = None
                    current_lines = []
            elif sline == "end":
                current_config = None
                current_edit = None
                current_lines = []
            else:
                if current_edit is not None:
                    current_lines.append(line)
        return blocks

    def find_vpn_matches(self):
        blocks = self._parse_fortinet_blocks()
        results = []
        seen = set()
        
        try:
            from vendors.fortigate_parser import parse_address_catalog
            catalog = parse_address_catalog(self.vpn_text)
            objects = catalog.get("objects", {})
            groups = catalog.get("groups", {})
        except Exception:
            objects = {}
            groups = {}

        def _resolve_obj(obj_name):
            nets = []
            if obj_name in objects:
                obj = objects[obj_name]
                if obj.get("type") == "ipmask" and "subnet" in obj:
                    try:
                        nets.append(ipaddress.IPv4Network(obj["subnet"], strict=False))
                    except Exception:
                        # Ignore invalid IP formats; continue parsing valid ones
                        pass
                elif obj.get("type") == "iprange" and "start" in obj and "end" in obj:
                    try:
                        start = ipaddress.IPv4Address(obj["start"])
                        end = ipaddress.IPv4Address(obj["end"])
                        nets.extend(ipaddress.summarize_address_range(start, end))
                    except Exception:
                        # Ignore invalid IP formats; continue parsing valid ones
                        pass
            elif obj_name in groups:
                for member in groups.get(obj_name, {}).get("members", []):
                    nets.extend(_resolve_obj(member))
            return nets

        # Build dictionary of phase1 interfaces -> (remote-gw, bound-interface)
        phase1_peers = {}
        for block in blocks:
            if block['type'] == "vpn ipsec phase1-interface":
                b_text = '\n'.join(block['lines'])
                m_gw = re.search(r"set remote-gw\s+([0-9\.]+)", b_text)
                # Handle quoted interface names (e.g. set interface "port2" or set interface port2)
                m_iface_q = re.search(r'set interface\s+"([^"]+)"', b_text)
                if not m_iface_q:
                    m_iface_q = re.search(r"set interface\s+'([^']+)'", b_text)
                if not m_iface_q:
                    m_iface_q = re.search(r"set interface\s+(\S+)", b_text)
                
                if m_gw:
                    bound_iface = m_iface_q.group(1) if m_iface_q else None
                    phase1_peers[block['name']] = {"remote-gw": m_gw.group(1), "interface": bound_iface}
                    
        # 1. Route-Based (VTI) Match
        for p1_name, p1_info in phase1_peers.items():
            peer_ip = p1_info["remote-gw"]
            sig = f"Fortinet Phase1 (VTI)_{p1_name}"
            if sig not in seen:
                seen.add(sig)
                results.append({
                    "type": "Fortinet Phase1 (VTI)",
                    "peer": peer_ip,
                    "map_name": p1_name,
                    "bound_interface": p1_info["interface"],
                    "matched_subnet": "Route-Based Tunnel Interface",
                    "all_selectors": [],
                    "raw_block": ""
                })
                
        # 2. Policy-Based Match (Phase2 Selectors)
        for block in blocks:
            if block['type'] == "vpn ipsec phase2-interface":
                b_text = '\n'.join(block['lines'])
                p1_name = None
                # Handle quoted names with spaces (e.g. set phase1name "AMOS LAB_B")
                m_p1_quoted = re.search(r'set phase1name\s+"([^"]+)"', b_text)
                if m_p1_quoted:
                    p1_name = m_p1_quoted.group(1)
                else:
                    m_p1_sq = re.search(r"set phase1name\s+'([^']+)'", b_text)
                    if m_p1_sq:
                        p1_name = m_p1_sq.group(1)
                    else:
                        m_p1 = re.search(r"set phase1name\s+(\S+)", b_text)
                        if m_p1:
                            p1_name = m_p1.group(1).strip("\"'")
                
                p1_info = phase1_peers.get(p1_name)
                if not p1_info: continue
                peer_ip = p1_info["remote-gw"]
                bound_iface = p1_info["interface"]
                
                # Extract src-addr-name
                src_names = []
                for line in block['lines']:
                    m_src = re.match(r'^\s*set\s+src-addr-name\s+(.*)', line)
                    if m_src:
                        try:
                            src_names.extend(shlex.split(m_src.group(1)))
                        except Exception:
                            src_names.extend([x.strip('"\'') for x in m_src.group(1).split()])
                            
                # Resolve source subnets
                raw_src_subnets = []
                for s_name in src_names:
                    nets = _resolve_obj(s_name)
                    for net in nets:
                        raw_src_subnets.append(str(net))
                
                # Check raw src-subnet if object not used
                if not raw_src_subnets:
                    m_sub = re.search(r"set src-subnet\s+([0-9\.]+)\s+([0-9\.]+)", b_text)
                    if m_sub:
                        try:
                            net = ipaddress.IPv4Network(f"{m_sub.group(1)}/{m_sub.group(2)}", strict=False)
                            raw_src_subnets.append(str(net))
                        except Exception:
                            pass

                # Extract dst-addr-name
                dst_names = []
                for line in block['lines']:
                    m_dst = re.match(r'^\s*set\s+dst-addr-name\s+(.*)', line)
                    if m_dst:
                        try:
                            dst_names.extend(shlex.split(m_dst.group(1)))
                        except Exception:
                            dst_names.extend([x.strip('"\'') for x in m_dst.group(1).split()])
                
                # Resolve destination subnets and check overlap
                matched_subnet = None
                for d_name in dst_names:
                    nets = _resolve_obj(d_name)
                    for net in nets:
                        if self.target_subnet and net.overlaps(self.target_subnet):
                            matched_subnet = str(net)
                            break
                        elif self.target_ip and self.target_ip in net:
                            matched_subnet = str(net)
                            break
                    if matched_subnet: break
                
                # Check raw dst-subnet if object not used
                if not matched_subnet:
                    m_sub = re.search(r"set dst-subnet\s+([0-9\.]+)\s+([0-9\.]+)", b_text)
                    if m_sub:
                        try:
                            net = ipaddress.IPv4Network(f"{m_sub.group(1)}/{m_sub.group(2)}", strict=False)
                            if (self.target_subnet and net.overlaps(self.target_subnet)) or (self.target_ip and self.target_ip in net):
                                matched_subnet = str(net)
                        except Exception:
                            # Ignore invalid IP formats; continue parsing valid ones
                            pass

                if matched_subnet:
                    sig = f"Fortinet Phase2 (Selectors)_{block['name']}"
                    if sig not in seen:
                        seen.add(sig)
                        results.append({
                            "type": "Fortinet Phase2 (Selectors)",
                            "peer": peer_ip,
                            "map_name": block["name"],
                            "phase1_name": p1_name,
                            "bound_interface": bound_iface,
                            "matched_subnet": matched_subnet,
                            "raw_src_subnet": raw_src_subnets,
                            "all_selectors": dst_names,
                            "raw_block": b_text
                        })

        return results

if __name__ == "__main__":
    import sys
    import json
    if len(sys.argv) < 3:
        print("Usage: python3 lab_fortinet_vpn_parser_v2.py <vpn_text_file> <target_ip>")
        sys.exit(1)
        
    with open(sys.argv[1], "r") as f:
        text = f.read()
        
    parser = FortinetVPNParser(text, sys.argv[2])
    print(json.dumps(parser.find_vpn_matches(), indent=2))
