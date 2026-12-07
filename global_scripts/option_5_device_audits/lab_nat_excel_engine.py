#!/usr/bin/env python3
"""
LAB NAT Configuration Excel Engine
Generates a highly formatted per-site Excel audit report mapping Private to Public NAT configurations across platforms.
Includes hit counts, precise SNAT/DNAT definitions, and port translation extraction.
"""
import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import sys, os, json, re
import concurrent.futures
import xlsxwriter
from ansible.parsing.vault import VaultLib, VaultSecret
import yaml
from datetime import datetime

REPO_ROOT      = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
BASE_DIR       = os.path.join(REPO_ROOT, "data_warehouse/device_cache/encrypted")
EDGE_DIR        = os.path.join(REPO_ROOT, "data_warehouse/edge_warehouse/edge_configs")
VAULT_PASS_FILE = f"{REPO_ROOT}/.ansible_vault-pass"

if len(sys.argv) < 2:
    print("Usage: lab_nat_excel_engine.py <output.xlsx>")
    sys.exit(1)

OUTPUT_FILE = sys.argv[1]

try:
    with open(VAULT_PASS_FILE, 'r') as f:
        vault_pass = f.read().strip()
    vault = VaultLib([('default', VaultSecret(vault_pass.encode('utf-8')))])
except Exception as e:
    print(f"[ERROR] Vault init failed: {e}")
    sys.exit(1)

def vault_view(path):
    if not os.path.exists(path): return None
    try:
        with open(path, 'rb') as f: raw = f.read()
        return (vault.decrypt(raw) if vault.is_encrypted(raw) else raw).decode('utf-8', errors='replace')
    except: return None

def san(val):
    if not isinstance(val, str): return str(val) if val is not None else ""
    val = "".join(c for c in val if ord(c) >= 32 or c == '\t').strip()
    if val and val[0] in ('=', '+', '-', '@'): val = "'" + val
    return val

# ── Inventory map ─────────────────────────────────────────────────────────────
INV_PATH = os.path.join(REPO_ROOT, "global_inventory", "dc_inventory_tree.yaml")
site_role_map = {}

if os.path.exists(INV_PATH):
    with open(INV_PATH, 'r') as f: inv = yaml.safe_load(f)

    def _hosts(node):
        r = list((node.get("hosts") or {}).keys())
        for c in (node.get("children") or {}).values():
            if isinstance(c, dict): r.extend(_hosts(c))
        return r

    for site, sd in (inv.get("all",{}).get("children",{}).get("global_dc",{}).get("children",{}).items()):
        if not isinstance(sd, dict): continue
        for rg, rd in (sd.get("children") or {}).items():
            if not isinstance(rd, dict): continue
            for h in _hosts(rd): site_role_map[h.lower()] = {"site": site}

def classify(hostname):
    info = site_role_map.get(hostname.lower())
    site = "GLOBAL"
    if info: site = info["site"]
    h = hostname.lower()
    if site == "GLOBAL":
        for candidate in ("LAB_A", "LAB_B", "LAB_C", "LAB_D", "LAB_E"):
            prefix = candidate.lower()
            if h.startswith((prefix + "-", prefix + "_", f"edge_{prefix}")):
                site = candidate
                break
    return site

# ── Parsers ───────────────────────────────────────────────────────────────────

def parse_nat_config(hostname, site, config_text):
    results = []
    lines = config_text.splitlines()

    # Cisco ASA
    current_obj = ""
    current_host = ""
    
    # Fortinet
    in_vip = False
    in_pool = False
    vip_name = ""
    extip = ""
    mappedip = ""
    extintf = ""
    extport = ""
    mappedport = ""
    pool_name = ""
    startip = ""
    
    # Juniper
    static_rules = {}

    for line in lines:
        line = line.strip()
        
        # --- Cisco IOS ---
        if line.startswith("ip nat inside source static"):
            pat_st = re.search(r'ip nat inside source static\s+(tcp|udp)\s+([\d\.]+)\s+(\d+)\s+([\d\.]+)\s+(\d+)', line, re.I)
            if pat_st:
                p_priv = f"{pat_st.group(2)}:{pat_st.group(3)}"
                p_pub = f"{pat_st.group(4)}:{pat_st.group(5)}"
                results.append({"platform": "Cisco IOS", "type": "DNAT/SNAT (Static PAT)", "private": p_priv, "public": p_pub, "interfaces": "-", "hits": "-", "desc": "Static Port Forward"})
                continue
            
            st_match = re.search(r'ip nat inside source static(?: network)?\s+([\d\.]+)\s+([\d\.]+)', line, re.I)
            if st_match:
                p_priv = st_match.group(1)
                p_pub = st_match.group(2)
                t_type = "SNAT (Static 1:1)"
                t_desc = "Static IP Translation"
                if p_priv == p_pub:
                    t_type = "NAT Exemption (IPSec)"
                    t_desc = "Identity NAT"
                results.append({"platform": "Cisco IOS", "type": t_type, "private": p_priv, "public": p_pub, "interfaces": "-", "hits": "-", "desc": t_desc})
                continue
        elif line.startswith("ip nat inside source list"):
            pat_match = re.search(r'ip nat inside source list\s+(\S+)\s+interface\s+(\S+)\s+overload', line, re.I)
            if pat_match:
                results.append({"platform": "Cisco IOS", "type": "SNAT (Dynamic PAT)", "private": f"ACL: {pat_match.group(1)}", "public": f"Intf: {pat_match.group(2)}", "interfaces": pat_match.group(2), "hits": "-", "desc": "Overload Source NAT"})
                continue
        elif line.startswith("ip nat pool"):
            pool_match = re.search(r'ip nat pool\s+(\S+)\s+([\d\.]+)\s+([\d\.]+)', line, re.I)
            if pool_match:
                results.append({"platform": "Cisco IOS", "type": "SNAT (IP Pool)", "private": "Dynamic", "public": f"{pool_match.group(2)} - {pool_match.group(3)}", "interfaces": "-", "hits": "-", "desc": pool_match.group(1)})
                continue

        # --- Cisco ASA Operational (show nat) ---
        asa_sh = re.search(r'\d+\s+\(([^)]+)\)\s+to\s+\(([^)]+)\)\s+(.*)', line, re.I)
        if asa_sh:
            intfs = f"{asa_sh.group(1)}->{asa_sh.group(2)}"
            details = asa_sh.group(3)
            hits = "0"
            hm = re.search(r'translate_hits = (\d+)', details)
            if hm: hits = hm.group(1)
            
            p_priv, p_pub, t_type = "", "", "NAT"
            
            src_m = re.search(r'source\s+(static|dynamic)\s+(\S+)\s+(\S+)', details, re.I)
            dst_m = re.search(r'destination\s+(static|dynamic)\s+(\S+)\s+(\S+)', details, re.I)
            svc_m = re.search(r'service\s+(tcp|udp)\s+(\S+)\s+(\S+)', details, re.I)
            
            if src_m and not dst_m:
                p_priv = src_m.group(2)
                p_pub = src_m.group(3)
                if svc_m:
                    p_priv += f":{svc_m.group(2)}"
                    p_pub += f":{svc_m.group(3)}"
                t_type = "SNAT (Static)" if src_m.group(1).lower()=="static" else "SNAT (Dynamic PAT)"
            elif dst_m and not src_m:
                p_pub = dst_m.group(2)
                p_priv = dst_m.group(3)
                if svc_m:
                    p_pub += f":{svc_m.group(2)}"
                    p_priv += f":{svc_m.group(3)}"
                t_type = "DNAT"
            elif src_m and dst_m:
                t_type = "Twice NAT"
                p_priv = f"{src_m.group(2)} -> {dst_m.group(3)}"
                p_pub = f"{src_m.group(3)} -> {dst_m.group(2)}"
                if src_m.group(2) == src_m.group(3) and dst_m.group(2) == dst_m.group(3):
                    t_type = "NAT Exemption (IPSec)"
                    p_priv = src_m.group(2)
                    p_pub = src_m.group(3)
            
            if "no-proxy-arp" in details or "route-lookup" in details:
                t_type = "NAT Exemption (IPSec)"
                
            results.append({"platform": "Cisco ASA", "type": t_type, "private": p_priv, "public": p_pub, "interfaces": intfs, "hits": hits, "desc": "Operational"})
            continue

        # --- Fortinet ---
        if line.startswith("config firewall vip"):
            in_vip = True; in_pool = False; continue
        elif line.startswith("config firewall ippool"):
            in_pool = True; in_vip = False; continue
        elif line == "end" or line == "end\n":
            in_vip = False; in_pool = False; continue
            
        if in_vip:
            if line.startswith("edit"):
                if vip_name and extip and mappedip:
                    p = mappedip + (f":{mappedport}" if mappedport else "")
                    u = extip + (f":{extport}" if extport else "")
                    results.append({"platform": "Fortinet", "type": "DNAT (VIP)", "private": p, "public": u, "interfaces": extintf or "-", "hits": "-", "desc": vip_name})
                vip_name = re.sub(r'^edit\s+"?([^"]+)"?', r'\1', line)
                extip = ""; mappedip = ""; extintf = ""; extport = ""; mappedport = ""
            elif line.startswith("set extip"):
                extip = line.replace("set extip", "").strip()
            elif line.startswith("set mappedip"):
                mappedip = line.replace("set mappedip", "").strip()
            elif line.startswith("set extintf"):
                extintf = line.replace("set extintf", "").replace('"', '').strip()
            elif line.startswith("set extport"):
                extport = line.replace("set extport", "").strip()
            elif line.startswith("set mappedport"):
                mappedport = line.replace("set mappedport", "").strip()
            elif line == "next":
                if vip_name and extip and mappedip:
                    p = mappedip + (f":{mappedport}" if mappedport else "")
                    u = extip + (f":{extport}" if extport else "")
                    results.append({"platform": "Fortinet", "type": "DNAT (VIP)", "private": p, "public": u, "interfaces": extintf or "-", "hits": "-", "desc": vip_name})
                    vip_name = ""; extip = ""; mappedip = ""; extintf = ""; extport = ""; mappedport = ""
        
        if in_pool:
            if line.startswith("edit"):
                if pool_name and startip:
                    results.append({"platform": "Fortinet", "type": "SNAT (IP Pool)", "private": "Dynamic", "public": startip, "interfaces": "-", "hits": "-", "desc": pool_name})
                pool_name = re.sub(r'^edit\s+"?([^"]+)"?', r'\1', line)
                startip = ""
            elif line.startswith("set startip"):
                startip = line.replace("set startip", "").strip()
            elif line == "next":
                if pool_name and startip:
                    results.append({"platform": "Fortinet", "type": "SNAT (IP Pool)", "private": "Dynamic", "public": startip, "interfaces": "-", "hits": "-", "desc": pool_name})
                    pool_name = ""; startip = ""

        # --- Juniper ---
        if line.startswith("set security nat"):
            match_dst = re.search(r'static rule-set\s+(\S+)\s+rule\s+(\S+)\s+match destination-address\s+([\d\./]+)', line)
            if match_dst:
                rs = match_dst.group(1); rule = match_dst.group(2); pub = match_dst.group(3)
                key = f"{rs}_{rule}"
                if key not in static_rules: static_rules[key] = {}
                static_rules[key]["public"] = pub
                static_rules[key]["desc"] = rule
                
            match_then = re.search(r'static rule-set\s+(\S+)\s+rule\s+(\S+)\s+then static-nat prefix\s+([\d\./]+)', line)
            if match_then:
                rs = match_then.group(1); rule = match_then.group(2); priv = match_then.group(3)
                key = f"{rs}_{rule}"
                if key not in static_rules: static_rules[key] = {}
                static_rules[key]["private"] = priv
                
            pat_int = re.search(r'source rule-set\s+(\S+)\s+rule\s+(\S+).*then source-nat interface', line)
            if pat_int:
                results.append({"platform": "Juniper", "type": "SNAT (PAT Interface)", "private": "Zone Trust", "public": "Egress Interface", "interfaces": "Egress", "hits": "-", "desc": pat_int.group(2)})
        
        # Juniper Operational
        jun_dst = re.search(r'Destination-address:\s+([\d\./]+)', line, re.I)
        if jun_dst: current_host = jun_dst.group(1) 
        
        jun_pre = re.search(r'Static-nat prefix:\s+([\d\./]+)', line, re.I)
        if jun_pre and current_host:
            t_type = "DNAT (Static)"
            if jun_pre.group(1) == current_host: t_type = "NAT Exemption (IPSec)"
            results.append({"platform": "Juniper", "type": t_type, "private": jun_pre.group(1), "public": current_host, "interfaces": "-", "hits": "-", "desc": "Operational"})
            current_host = ""
                
    for k, v in static_rules.items():
        if "private" in v and "public" in v:
            p_priv = v["private"]
            p_pub = v["public"]
            t_type = "DNAT (Static)"
            if p_priv == p_pub: t_type = "NAT Exemption (IPSec)"
            results.append({"platform": "Juniper", "type": t_type, "private": p_priv, "public": p_pub, "interfaces": "-", "hits": "-", "desc": v["desc"]})

    return results

# ── Processing ───────────────────────────────────────────────────────────────

def process_device(host_dir, hostname, is_edge=False):
    site = classify(hostname)
    
    cfg_file = os.path.join(host_dir, f"{hostname}_running_config.txt")
    if not os.path.exists(cfg_file):
        cfg_file = os.path.join(host_dir, "running_config.txt")
        
    config_text = vault_view(cfg_file) or ""
    
    nat_file = os.path.join(host_dir, "nat.txt")
    nat_text = vault_view(nat_file) or ""
    
    combined_text = config_text + "\n" + nat_text
    
    if not combined_text.strip():
        return None

    nat_entries = parse_nat_config(hostname, site, combined_text)
    if not nat_entries:
        return None

    vendor = ""
    model = ""
    serial = ""
    version = ""
    try:
        meta = vault_view(os.path.join(host_dir, "_meta.json")) or ""
        meta_data = json.loads(meta)
        vendor = meta_data.get("vendor", "")
        model = meta_data.get("model", "")
        serial = meta_data.get("serial", "")
        version = meta_data.get("os_version", "")
    except: pass

    plat_str = nat_entries[0].get("platform", "Unknown")

    dev_info = {
        "hostname": hostname,
        "folder": os.path.basename(host_dir),
        "model": model,
        "serial": serial,
        "version": version,
        "vendor": vendor or plat_str,
        "rows": nat_entries
    }
    return site, dev_info

# ── Main ──────────────────────────────────────────────────────────────────────
print("[INFO] Scanning Device Cache for NAT configurations...")

tasks = []
for d in [BASE_DIR, EDGE_DIR]:
    if os.path.exists(d):
        for h in os.listdir(d):
            tasks.append((os.path.join(d, h), h, d == EDGE_DIR))

results = []
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
    for res in ex.map(lambda x: process_device(*x), tasks):
        if res: results.append(res)

sheets_data = {}
for site, dev in results:
    sheets_data.setdefault(site, []).append(dev)

print(f"[INFO] Discovered {sum(len(d['rows']) for s in sheets_data.values() for d in s)} NAT rules across {len(results)} devices.")

# ── Excel Export ──────────────────────────────────────────────────────────────
workbook = xlsxwriter.Workbook(OUTPUT_FILE)

# Formats mimicking the Professional engine
fmt_site_title = workbook.add_format({'bold': True, 'font_size': 16, 'font_color': 'white', 'bg_color': '#2C3E50', 'align': 'center', 'valign': 'vcenter'})
fmt_generated  = workbook.add_format({'italic': True, 'font_size': 10, 'font_color': '#7F8C8D', 'bg_color': '#ECF0F1', 'align': 'center', 'valign': 'vcenter'})
fmt_device_ban = workbook.add_format({'bold': True, 'font_size': 12, 'font_color': 'white', 'bg_color': '#2980B9', 'valign': 'vcenter'})
fmt_meta_lbl   = workbook.add_format({'bold': True, 'font_size': 10, 'font_color': '#34495E', 'bg_color': '#D6EAF8', 'border': 1, 'align': 'right', 'valign': 'vcenter'})
fmt_meta_val   = workbook.add_format({'font_size': 10, 'font_color': '#2C3E50', 'bg_color': '#EBF5FB', 'border': 1, 'align': 'left', 'valign': 'vcenter'})
fmt_col_hdr    = workbook.add_format({'bold': True, 'font_color': 'white', 'bg_color': '#34495E', 'border': 1, 'align': 'center', 'valign': 'vcenter'})
fmt_cell       = workbook.add_format({'border': 1, 'valign': 'vcenter'})

# New format for stale rules (0 hits)
fmt_stale      = workbook.add_format({'bg_color': '#FDEBD0', 'font_color': '#935116', 'border': 1, 'valign': 'vcenter'})

headers = ["NAT Type", "Interfaces", "Hits", "Private IP (Local)", "Public IP (Mapped)", "Description"]
col_widths = [22, 20, 10, 25, 25, 40]

ts = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
SITE_ORDER = ["LAB_A", "LAB_B", "LAB_C", "LAB_D", "GLOBAL"]

for site in SITE_ORDER:
    if site not in sheets_data: continue
    devices = sheets_data[site]
    
    ws = workbook.add_worksheet(san(site)[:31])
    ncols = len(headers)
    for ci, w in enumerate(col_widths): ws.set_column(ci, ci, w)

    # Site Banner
    ws.set_row(0, 38)
    ws.merge_range(0, 0, 0, ncols-1, f"LAB Network Audit  ▪  NAT Configuration  ▪  {site}", fmt_site_title)
    ws.set_row(1, 16)
    ws.merge_range(1, 0, 1, ncols-1, f"Generated: {ts}   |   Source: Offline Encrypted Cache", fmt_generated)

    cur_row = 2

    for dev in sorted(devices, key=lambda x: x["hostname"].lower()):
        # Spacer
        cur_row += 1
        ws.set_row(cur_row-1, 8)

        # Device banner
        ws.set_row(cur_row, 26)
        ws.merge_range(cur_row, 0, cur_row, ncols-1, f"  ▶  {dev['hostname']}   [{dev['folder']}]", fmt_device_ban)
        cur_row += 1

        # Metadata
        meta1 = [("Model", dev["model"]), ("Serial", dev["serial"])]
        meta2 = [("OS Version", dev["version"]), ("Vendor", dev["vendor"] or "-")]
        for meta_row in [meta1, meta2]:
            ws.set_row(cur_row, 16)
            chunk = ncols // 2
            col = 0
            for label, val in meta_row:
                ws.write(cur_row, col, label+":", fmt_meta_lbl)
                end = min(col + chunk - 1, ncols - 1)
                if end > col + 1:
                    ws.merge_range(cur_row, col+1, cur_row, end, val, fmt_meta_val)
                else:
                    ws.write(cur_row, col+1, val, fmt_meta_val)
                col += chunk
            cur_row += 1

        # Headers
        ws.set_row(cur_row, 20)
        for ci, h in enumerate(headers):
            ws.write(cur_row, ci, h, fmt_col_hdr)
        cur_row += 1

        # Data rows
        for r in dev["rows"]:
            ws.set_row(cur_row, 15)
            
            # Apply stale formatting if hits == "0"
            is_stale = (r.get("hits") == "0")
            c_fmt = fmt_stale if is_stale else fmt_cell
            
            ws.write(cur_row, 0, san(r.get("type", "")), c_fmt)
            ws.write(cur_row, 1, san(r.get("interfaces", "")), c_fmt)
            ws.write(cur_row, 2, san(r.get("hits", "")), c_fmt)
            ws.write(cur_row, 3, san(r.get("private", "")), c_fmt)
            ws.write(cur_row, 4, san(r.get("public", "")), c_fmt)
            ws.write(cur_row, 5, san(r.get("desc", "")), c_fmt)
            cur_row += 1

    ws.freeze_panes(2, 0)

workbook.close()
print(f"[SUCCESS] Excel saved -> {OUTPUT_FILE}")
