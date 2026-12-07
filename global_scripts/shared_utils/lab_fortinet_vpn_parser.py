#!/usr/bin/env python3
import re
import ipaddress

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
        if not self.target_ip and not self.target_subnet:
            return []

        blocks = self._parse_fortinet_blocks()
        results = []
        seen = set()
        
        for block in blocks:
            b_text = '\n'.join(block['lines'])
            
            # Check if target is inside the block text at all (fast filter)
            if self.target_ip_str not in b_text:
                continue
                
            matched_by = None
            type_str = ""
            peer_ip = "Unknown"
            all_sels = []
            
            # Identify block type
            if block['type'] == "vpn ipsec phase1-interface":
                # Look for remote-gw
                m_gw = re.search(r"set remote-gw\s+([0-9\.]+)", b_text)
                if m_gw: peer_ip = m_gw.group(1)
                
                type_str = "Fortinet Phase1 (VTI)"
                matched_by = f"Config Block ({block['name']})"
                
            elif block['type'] == "vpn ipsec phase2-interface":
                type_str = "Fortinet Phase2 (Selectors)"
                matched_by = f"Config Block ({block['name']})"
                
            elif block['type'] == "firewall policy":
                type_str = "Fortinet Firewall Policy"
                matched_by = f"Policy ({block['name']})"
                
            elif block['type'] == "router static":
                type_str = "Fortinet Static Route"
                matched_by = f"Route ({block['name']})"
                
            else:
                type_str = f"Fortinet Config ({block['type']})"
                matched_by = f"Block ({block['name']})"

            sig = f"{type_str}_{block['name']}"
            if sig not in seen:
                seen.add(sig)
                results.append({
                    "type": type_str,
                    "peer": peer_ip,
                    "map_name": block["name"],
                    "matched_subnet": matched_by,
                    "all_selectors": all_sels,
                    "raw_block": "\n".join(block['lines'])
                })
                    
        return results

if __name__ == "__main__":
    import sys
    import json
    if len(sys.argv) < 3:
        print("Usage: python3 lab_fortinet_vpn_parser.py <vpn_text_file> <target_ip>")
        sys.exit(1)
        
    with open(sys.argv[1], "r") as f:
        text = f.read()
        
    parser = FortinetVPNParser(text, sys.argv[2])
    print(json.dumps(parser.find_vpn_matches(), indent=2))
