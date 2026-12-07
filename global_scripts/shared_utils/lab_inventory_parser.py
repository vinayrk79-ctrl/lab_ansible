#!/usr/bin/env python3
import os
import re
import sys
from pathlib import Path
from lab_vault_helper import read_vault_file
import os
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

CACHE_BASE = f"{REPO_ROOT}/backups/device_cache"

def parse_inventory(text):
    text = text.strip()
    if not text: return ("Unknown", "Unknown", "Unknown")
    
    os_ver, model, serial = "Unknown", "Unknown", "Unknown"
    
    if "NXOS:" in text:
        m_ver = re.search(r'NXOS:\s*version\s*([^\s]+)', text)
        if m_ver: os_ver = "NX-OS " + m_ver.group(1)
        m_model = re.search(r'cisco\s+(Nexus\d+\s+[^\s]+)', text)
        if m_model: model = m_model.group(1)
        m_serial = re.search(r'Processor Board ID\s+([A-Z0-9]+)', text)
        if m_serial: serial = m_serial.group(1)

    elif "Product               :" in text: # Dell
        m_ver = re.search(r'Software version\s*:\s*([^\s]+)', text)
        if m_ver: os_ver = "Dell OS10 " + m_ver.group(1)
        m_model = re.search(r'Product\s*:\s*([^\s]+)', text)
        if m_model: model = m_model.group(1)
        # Svc Tag is typically the 2nd to last token on the line starting with * 1
        m_serial = re.search(r'\*\s*1\s+[^\n]+\s+([A-Z0-9]{7})\s+\d', text)
        if m_serial: serial = m_serial.group(1)

    elif "Hardware inventory:" in text or "Junos:" in text:
        m_ver = re.search(r'Junos:\s*([^\s]+)', text)
        if m_ver: os_ver = "Junos " + m_ver.group(1)
        
        m_mod = re.search(r'Model:\s*([^\s]+)', text)
        if m_mod: model = m_mod.group(1)
        
        m_chas = re.search(r'^Chassis\s+(.*)$', text, re.MULTILINE)
        if m_chas:
            parts = m_chas.group(1).split()
            if len(parts) >= 2:
                serial = parts[-2]
                if model == "Unknown":
                    model = parts[-1]

    elif "FortiGate" in text:
        m_ver = re.search(r'Version:\s*([^\s]+)\s+(v[^\s,]+)(?:,\s*([^,\n]+))?', text)
        if m_ver:
            model = m_ver.group(1)
            os_ver = "FortiOS " + m_ver.group(2)
            if m_ver.group(3):
                os_ver += " " + m_ver.group(3)
        m_serial = re.search(r'Serial-Number:\s*([A-Z0-9]+)', text)
        if m_serial: serial = m_serial.group(1)

    elif "Cisco Adaptive Security Appliance" in text:
        m_ver = re.search(r'Software Version\s*([^\s]+)', text)
        if m_ver: os_ver = "ASA " + m_ver.group(1)
        m_model = re.search(r'Hardware:\s*([^,]+),', text)
        if m_model: model = m_model.group(1)
        m_serial = re.search(r'Serial Number:\s*([A-Z0-9]+)', text)
        if m_serial: serial = m_serial.group(1)

    elif "Cisco IOS" in text:

        # IOS or IOS-XE
        m_ver = re.search(r'Version\s+([^\s,]+)', text)
        if m_ver: os_ver = ("IOS-XE " if "XE" in text else "IOS ") + m_ver.group(1)
        
        m_model = re.search(r'cisco\s+([^\s]+(?:/[^\s]+)?(?:\s+\([^\)]+\))?)\s+processor', text)
        if m_model: model = m_model.group(1)
        
        m_serial = re.search(r'(?:Processor board ID|System serial number)\s*:?\s*([A-Z0-9]+)', text, re.IGNORECASE)
        if m_serial: serial = m_serial.group(1)

    return (os_ver, model, serial)


def main():
    if len(sys.argv) > 1:
        target_site = sys.argv[1].upper()
    else:
        target_site = "GLOBAL"

    print("\n" + "="*95)
    print(f"{'DEVICE INVENTORY (' + target_site + ')':^95}")
    print("="*95)
    print(f"{'HOSTNAME':<25} | {'OS VERSION':<25} | {'MODEL':<25} | {'SERIAL NUMBER':<15}")
    print("-" * 95)
    
    cache_dir = Path(CACHE_BASE)
    if not cache_dir.exists():
        print(f"No cache directory found at {CACHE_BASE}")
        return

    hosts_found = 0
    hosts_unknown = 0
    
    for device_dir in sorted(cache_dir.iterdir()):
        if not device_dir.is_dir(): continue
        
        hostname = device_dir.name
        
        if target_site != "GLOBAL":
            if target_site not in hostname.upper():
                continue
                
        inv_file = device_dir / "inventory.txt"
        
        if inv_file.exists():
            text = read_vault_file(str(inv_file))
            os_ver, model, serial = parse_inventory(text)
            print(f"{hostname:<25} | {os_ver:<25} | {model:<25} | {serial:<15}")
            hosts_found += 1
        else:
            # We don't have inventory for this host yet
            hosts_unknown += 1

    print("-" * 95)
    print(f"Total Hosts Parsed: {hosts_found}")
    print(f"Total Hosts Missing Cache: {hosts_unknown}")
    print("="*95)
    print("NOTE: If hosts are missing, run Option 7 -> 1 (Generic Device Audit) to refresh the cache.")
    print("\nPress Enter to return to menu...")

if __name__ == "__main__":
    main()
