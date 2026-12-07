#!/usr/bin/env python3
import os, sys, json, subprocess
import yaml
from ansible.parsing.vault import VaultLib, VaultSecret

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CACHE_DIR = os.path.join(BASE_DIR, "data_warehouse", "device_cache", "encrypted")
OUTPUT_DIR = os.path.join(BASE_DIR, "data_warehouse", "audits", "global_arp", "encrypted")
INV_PATH = os.path.join(BASE_DIR, "global_inventory", "dc_inventory_tree.yaml")
VAULT_PASS_FILE = os.path.join(BASE_DIR, ".ansible_vault-pass")

try:
    with open(VAULT_PASS_FILE, 'r') as f:
        vault_pass = f.read().strip()
    vault = VaultLib([('default', VaultSecret(vault_pass.encode('utf-8')))])
except Exception as e:
    print(f"[ERROR] Vault init failed: {e}")
    sys.exit(1)

def vault_view(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, 'rb') as f:
            raw = f.read()
        return (vault.decrypt(raw) if vault.is_encrypted(raw) else raw).decode('utf-8', errors='replace')
    except:
        return None

site_role_map = {}
if os.path.exists(INV_PATH):
    with open(INV_PATH, 'r') as f:
        inv = yaml.safe_load(f)

    def _hosts(node):
        r = list((node.get("hosts") or {}).keys())
        for c in (node.get("children") or {}).values():
            if isinstance(c, dict): r.extend(_hosts(c))
        return r

    for site, sd in (inv.get("all",{}).get("children",{}).get("global_dc",{}).get("children",{}).items()):
        if not isinstance(sd, dict): continue
        for rg, rd in (sd.get("children") or {}).items():
            if not isinstance(rd, dict): continue
            g = rg.lower()
            role = ("FIREWALL" if "firewall" in g else "SWITCH" if "switch" in g else "ROUTER" if "router" in g else "UNKNOWN")
            for h in _hosts(rd):
                site_role_map[h.lower()] = {"site": site, "role": role}

def classify(hostname, host_dir):
    info = site_role_map.get(hostname.lower())
    role = "UNKNOWN"
    site = "GLOBAL"
    if info:
        role = info["role"]
        site = info["site"]
        if role != "UNKNOWN":
            return role, site
            
    h = hostname.lower()
    vendor = ""
    try:
        meta = vault_view(os.path.join(host_dir, "_meta.json")) or ""
        vendor = json.loads(meta).get("vendor", "").lower()
    except: pass

    if any(k in h for k in ("fw", "asa", "fgt", "forti", "srx")):
        role = "FIREWALL"
    elif any(k in h for k in ("switch", "sw", "nxos", "os10")):
        role = "SWITCH"
    elif any(k in h for k in ("router", "rtr", "ios", "edge")):
        role = "ROUTER"
    elif "asa" in vendor or "fortios" in vendor or "forti" in vendor:
        role = "FIREWALL"
    
    if site == "GLOBAL":
        for candidate in ("LAB_A", "LAB_B", "LAB_C", "LAB_D", "LAB_E"):
            prefix = candidate.lower()
            if h.startswith((prefix + "-", prefix + "_", f"edge_{prefix}")):
                site = candidate
                break
    return role, site

def main():
    if not os.path.exists(CACHE_DIR):
        print(f"[ERROR] Cache directory not found: {CACHE_DIR}")
        sys.exit(1)
        
    processed_count = 0
    for hostname in os.listdir(CACHE_DIR):
        host_dir = os.path.join(CACHE_DIR, hostname)
        if not os.path.isdir(host_dir) or hostname == "console_devices":
            continue
            
        role, site = classify(hostname, host_dir)
        
        if role != "FIREWALL":
            continue
            
        arp_content = None
        arp_sources = [
            os.path.join(host_dir, "arp.txt"),
            os.path.join(host_dir, "arp_console.txt"),
            os.path.join(host_dir, f"{hostname}_show_arp.txt")
        ]
        
        for src in arp_sources:
            if os.path.exists(src):
                arp_content = vault_view(src)
                if arp_content:
                    break
                    
        if not arp_content:
            continue
            
        site_folder = os.path.join(OUTPUT_DIR, site)
        os.makedirs(site_folder, exist_ok=True)
        
        out_file = os.path.join(site_folder, f"{hostname}_arp.txt")
        with open(out_file, "w") as f:
            f.write(f"# SITE: {site} | DEVICE: {hostname}\n")
            f.write("# ------------------------------------------------------------\n")
            f.write(arp_content)
            
        with open(out_file, "r") as f:
            first_line = f.readline().strip()
            
        if first_line != "$ANSIBLE_VAULT;1.1;AES256":
            subprocess.run([
                "ansible-vault", "encrypt", out_file, 
                "--vault-password-file", VAULT_PASS_FILE
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
        processed_count += 1
        print(f"[+] Generated ARP audit for {hostname} in {site} folder.")
        
    print(f"\n[SUCCESS] Generated {processed_count} ARP audit files in {OUTPUT_DIR}")

if __name__ == "__main__":
    main()
