#!/usr/bin/env python3
"""
LAB Networks - Offline VPN Overlap Check
Runs VPN overlap checks entirely offline using decrypted backups or device cache.
"""

import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import sys
import os
import yaml
import subprocess
import ipaddress
import re
from lab_vault_helper import read_vault_file

BOLD = '\033[1m'
RED = '\033[0;31m'
GREEN = '\033[0;32m'
YELLOW = '\033[1;33m'
CYAN = '\033[0;36m'
NC = '\033[0m'

def get_device_info(base_name):
    inv_path = os.path.join(os.path.dirname(__file__), '..', '..', 'global_inventory', 'dc_inventory_tree.yaml')
    try:
        with open(inv_path, 'r') as f:
            inv = yaml.safe_load(f)
    except Exception as e:
        print(f"Error loading inventory: {e}")
        return None, None, None

    # Recursive search
    def search_group(group_name, group_data):
        if not group_data: return None, None, None
        hosts = group_data.get('hosts', {})
        for h in hosts:
            if h.startswith(base_name):
                vendor = 'fortinet' if 'fortinet' in group_name.lower() or 'fortios' in group_name.lower() else 'asa'
                site_match = re.match(r'([A-Z]{3})_', group_name)
                site_prefix = site_match.group(1) if site_match else 'GLOBAL'
                return h, vendor, site_prefix
        
        for child_name, child_data in group_data.get('children', {}).items():
            h, v, s = search_group(child_name, child_data)
            if h: return h, v, s
        return None, None, None

    return search_group('all', inv.get('all', {}))

def check_route_overlap(routing_text, target_subnet):
    overlaps = []
    try:
        t_net = ipaddress.IPv4Network(target_subnet, strict=False)
    except: return overlaps

    for line in routing_text.splitlines():
        line = line.strip()
        # Look for subnets in the line e.g. 198.19.1.0/16 or 198.19.1.0 255.255.0.0
        match1 = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})', line)
        if match1:
            try:
                if match1.group(1) == "0.0.0.0" and (match1.group(2) == "0" or match1.group(2) == "0.0.0.0"):
                    continue
                r_net = ipaddress.IPv4Network(f"{match1.group(1)}/{match1.group(2)}", strict=False)
                if r_net.overlaps(t_net):
                    overlaps.append(line)
            except: pass
            continue
            
        match2 = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
        if match2:
            try:
                if match2.group(1) == "0.0.0.0" and (match2.group(2) == "0.0.0.0" or match2.group(2) == "0"):
                    continue
                r_net = ipaddress.IPv4Network(f"{match2.group(1)}/{match2.group(2)}", strict=False)
                if r_net.overlaps(t_net):
                    overlaps.append(line)
            except: pass
            
    return overlaps

def main():
    if len(sys.argv) < 4:
        print("Usage: python3 offline_vpn_check.py <firewall_base> <local_subnet> <remote_subnet>")
        sys.exit(1)

    base_name = sys.argv[1]
    local_sub = sys.argv[2]
    remote_sub = sys.argv[3]

    print(f"\n{CYAN}===================================================={NC}")
    print(f"{YELLOW}      OFFLINE VPN OVERLAP CHECK: {remote_sub}{NC}")
    print(f"{CYAN}===================================================={NC}")

    host, vendor, site = get_device_info(base_name)
    if not host:
        print(f"{RED}Error: Could not find firewall starting with '{base_name}' in inventory.{NC}")
        sys.exit(1)

    print(f"TARGET FIREWALL: {BOLD}{host}{NC} [{vendor.upper()}] (Site: {site})")
    print(f"PROPOSED LOCAL:  {local_sub}")
    print(f"PROPOSED REMOTE: {remote_sub}")
    print("-" * 52)

    vpn_matches = []
    route_overlaps = []

    _SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
    _REPO_ROOT  = os.path.join(_SCRIPT_DIR, '..', '..')
    CACHE_BASE  = os.path.join(_REPO_ROOT, 'data_warehouse', 'device_cache', 'encrypted')
    CONFIG_BASE = os.path.join(_REPO_ROOT, 'data_warehouse', 'running_configs', 'encrypted')

    if vendor == 'asa':
        cfg_path = os.path.join(CONFIG_BASE, site, "firewalls", f"{host}.cfg")
        route_path = os.path.join(CACHE_BASE, host, "routing_state.txt")
        if not os.path.exists(route_path):
            route_path = os.path.join(CACHE_BASE, host, "routing_cfg.txt")
        if not os.path.exists(route_path):
            route_path = os.path.join(CACHE_BASE, host, "routing_table.txt")
            
        if not os.path.exists(cfg_path):
            alt_cfg = os.path.join(CACHE_BASE, host, "running_config.txt")
            if os.path.exists(alt_cfg):
                cfg_path = alt_cfg
            else:
                print(f"{RED}Error: Offline VPN backup not found for ASA at {cfg_path}{NC}")
                print("Please run the Device Cache Harvester playbook first.")
                sys.exit(1)
            
        # Decrypt via ansible-vault helper
        cfg_text = read_vault_file(cfg_path)
        if not cfg_text:
            print(f"{RED}Error decrypting {cfg_path}{NC}")
            sys.exit(1)

        from lab_asa_vpn_parser import ASAVPNParser
        parser = ASAVPNParser(cfg_text, remote_sub)
        vpn_matches = parser.find_vpn_matches()

        # Route overlap logic (ASA routes start with 'route ' or contain routing info)
        route_text = read_vault_file(route_path) if os.path.exists(route_path) else ""
        routing_lines = [l for l in route_text.splitlines() if l.strip().startswith("route ") or "via" in l]
        route_overlaps = check_route_overlap("\n".join(routing_lines), remote_sub)

    elif vendor == 'fortinet':
        cache_dir = os.path.join(CACHE_BASE, host)
        vpn_txt = os.path.join(cache_dir, 'vpn_cfg.txt')
        if not os.path.exists(vpn_txt):
            vpn_txt = os.path.join(cache_dir, 'vpn_state.txt')
        route_txt = os.path.join(cache_dir, 'routing_state.txt')
        if not os.path.exists(route_txt):
            route_txt = os.path.join(cache_dir, 'routing_cfg.txt')

        if not os.path.exists(cache_dir) or not os.path.exists(vpn_txt) or not os.path.exists(route_txt):
            print(f"{RED}Error: Device cache not found for Fortinet at {cache_dir}{NC}")
            print("Please run the Device Cache Harvester playbook first.")
            sys.exit(1)

        cfg_text = read_vault_file(vpn_txt)
        r_text = read_vault_file(route_txt)

        from lab_fortinet_vpn_parser import FortinetVPNParser
        parser = FortinetVPNParser(cfg_text, remote_sub)
        vpn_matches = parser.find_vpn_matches()
        route_overlaps = check_route_overlap(r_text, remote_sub)

    # --- REPORT ---
    print(f"\n{BOLD}[1] VPN LAYER (POLICIES & SELECTORS){NC}")
    if not vpn_matches:
        print(f"  {GREEN}✅ CLEAN - No overlapping crypto maps or phase 2 selectors.{NC}")
    else:
        print(f"  {RED}⚠️ CONFLICT FOUND! The proposed subnet overlaps with existing VPNs:{NC}")
        for m in vpn_matches:
            if vendor == 'asa':
                print(f"    - [{m['type']}] OVERLAP: {m['matched_subnet']} -> ACL: {m.get('acl','')} -> PEER: {m['peer']}")
            else:
                print(f"    - [{m['type']}] OVERLAP: {m['matched_subnet']} ({m.get('direction','')}) -> TUNNEL: {m['map_name']} -> PEER: {m['peer']}")

    print(f"\n{BOLD}[2] ROUTING LAYER (RIB & VTI CORRELATION){NC}")
    if not route_overlaps:
        print(f"  {GREEN}✅ CLEAN - No overlapping routing paths found.{NC}")
    else:
        print(f"  {RED}⚠️ CONFLICT FOUND! The proposed subnet overlaps with existing routes:{NC}")
        for r in route_overlaps:
            print(f"    - {r}")

    print(f"\n{CYAN}===================================================={NC}")
    if not vpn_matches and not route_overlaps:
        print(f"{GREEN}STATUS: READY - Safe to Deploy{NC}")
    else:
        print(f"{RED}STATUS: !!! BLOCKED - OVERLAP DETECTED !!!{NC}")
    print(f"{CYAN}===================================================={NC}")


if __name__ == "__main__":
    main()
