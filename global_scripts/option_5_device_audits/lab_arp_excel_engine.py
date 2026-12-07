#!/usr/bin/env python3
import os
import sys
import re
import yaml
import subprocess
import xlsxwriter
from datetime import datetime
from collections import defaultdict


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
VAULT_PASS_FILE = f"{REPO_ROOT}/.ansible_vault-pass"

# ── Vault Helper ─────────────────────────────────────────────────────────────
def vault_view(filepath):
    if not os.path.isfile(filepath): return None
    try:
        if os.path.getsize(filepath) < 10: return None
        res = subprocess.run(
            ["ansible-vault", "view", filepath, "--vault-password-file", VAULT_PASS_FILE],
            capture_output=True, text=True
        )
        if res.returncode == 0:
            return res.stdout
    except Exception:
        pass
    return None

def classify(hostname, host_dir):
    h = hostname.lower()
    
    vendor = ""
    fpath = os.path.join(host_dir, "inventory_structured.json")
    if os.path.exists(fpath):
        content = vault_view(fpath) or ""
        if "fgt" in content.lower() or "forti" in content.lower():
            vendor = "fortinet"
        elif "asa" in content.lower():
            vendor = "asa"
        elif "ios" in content.lower() or "cisco" in content.lower():
            vendor = "ios"
            
    site = "GLOBAL"
    if any(k in h for k in ("fw", "asa", "fgt", "forti", "vpn", "srx")):
        role = "FIREWALL"
    elif any(k in h for k in ["rt","rtr","router","csr","asr","isr"]):
        role = "ROUTER"
    elif any(k in h for k in ["sw","switch","n9k","inm-sw","core","dmz","acess"]):
        role = "SWITCH"
    elif "fortinet" in vendor or "asa" in vendor:
        role = "FIREWALL"
    elif "ios" in vendor:
        role = "ROUTER"
    else:
        role = "UNKNOWN"

    if site == "GLOBAL":
        for candidate in ("LAB_A", "LAB_B", "LAB_C", "LAB_D", "LAB_E"):
            prefix = candidate.lower()
            if h.startswith((prefix + "-", prefix + "_", f"edge_{prefix}")):
                site = candidate
                break
    return role, site

def san(val):
    if not val or str(val).strip() == "nan": return "-"
    return str(val).strip()

def parse_arp(hostname, host_dir):
    rows = []
    arp_text = ""
    for fname in os.listdir(host_dir):
        if "arp" in fname.lower() and fname.endswith(".txt"):
            fpath = os.path.join(host_dir, fname)
            content = vault_view(fpath)
            if content:
                arp_text += "\n" + content
                
    if not arp_text.strip():
        return rows
        
    seen = set()
    ip_re = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
    mac_re = re.compile(r'([0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12})')
    age_re = re.compile(r'^\d+:\d+:\d+$|^\d+$|^-$')
    
    for line in arp_text.splitlines():
        line = line.strip()
        if not line: continue
        
        ip_m = ip_re.search(line)
        mac_m = mac_re.search(line)
        
        if ip_m and mac_m:
            ip = ip_m.group(1)
            mac = mac_m.group(1)
            
            words = line.split()
            intf_candidates = []
            for w in words:
                wl = w.lower()
                if w == ip or w == mac: continue
                if wl in ["internet", "arpa", "dynamic", "static"]: continue
                if age_re.match(w): continue
                intf_candidates.append(w)
                
            intf = intf_candidates[-1] if intf_candidates else "-"
            
            mac_clean = re.sub(r'[^0-9a-fA-F]', '', mac).lower()
            if len(mac_clean) == 12:
                mac_fmt = ":".join(mac_clean[i:i+2] for i in range(0, 12, 2))
            else:
                mac_fmt = mac
                
            key = (ip, mac_fmt)
            if key not in seen:
                seen.add(key)
                rows.append({
                    "Interface": san(intf),
                    "IP Address": san(ip),
                    "MAC Address": san(mac_fmt)
                })

    return rows

def process_host(h_tuple, mode="ALL"):
    h, host_dir = h_tuple
    h = h.strip()
    if not h: return None
    if not os.path.isdir(host_dir): return None

    role, site = classify(h, host_dir)
    if role not in ["FIREWALL", "ROUTER", "SWITCH"]: return None
    if mode != "ALL" and role != mode: return None

    rows = parse_arp(h, host_dir)
    if not rows: return None

    return (site, h, rows)


BANNER_COLORS = {
    "LAB_A": "#1F4E78",
    "LAB_B": "#375623",
    "LAB_E": "#1A3C5E",
    "LAB_C": "#843C0C",
    "LAB_D": "#4B0082",
    "GLOBAL": "#404040",
}
DEVICE_BANNER_COLORS = {
    "LAB_A": "#2E75B6",
    "LAB_B": "#538135",
    "LAB_E": "#2980B9",
    "LAB_C": "#C55A11",
    "LAB_D": "#7030A0",
    "GLOBAL": "#595959",
}

def build_excel(sheets_data, out_file):
    wb = xlsxwriter.Workbook(out_file, {'strings_to_formulas': False, 'nan_inf_to_errors': True})
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    
    fmt_cache = {}
    def fmt(props):
        key = str(sorted(props.items()))
        if key not in fmt_cache:
            fmt_cache[key] = wb.add_format(props)
        return fmt_cache[key]
        
    fmt_generated = fmt({'font_name':'Calibri','font_size':9,'italic':True,
                         'font_color':'#7F7F7F','align':'right','valign':'vcenter'})
    fmt_intf_hdr  = fmt({'bold':True,'font_name':'Calibri','font_size':10,
                         'font_color':'#1F4E78','bg_color':'#EAF0FA',
                         'valign':'vcenter','border':1})
    fmt_col_hdr   = fmt({'bold':True,'font_name':'Calibri','font_size':10,
                         'font_color':'white','bg_color':'#404040',
                         'align':'center','valign':'vcenter','border':1})
    fmt_cell      = fmt({'font_name':'Calibri','font_size':10,'valign':'vcenter','border':1})
    fmt_cell_center = fmt({'font_name':'Calibri','font_size':10,'valign':'vcenter','align':'center','border':1})
    
    SITE_ORDER = ["LAB_A", "LAB_B", "LAB_E", "LAB_C", "LAB_D", "GLOBAL"]
    
    for site in SITE_ORDER:
        if site not in sheets_data:
            continue
            
        devices = sheets_data[site]
        ws = wb.add_worksheet(site)
        
        banner_c = BANNER_COLORS.get(site, "#404040")
        device_c = DEVICE_BANNER_COLORS.get(site, "#595959")
        
        fmt_site_title = fmt({'bold':True,'font_name':'Calibri','font_size':16,
                              'font_color':'white','bg_color':banner_c,
                              'align':'center','valign':'vcenter'})
        fmt_device_ban = fmt({'bold':True,'font_name':'Calibri','font_size':12,
                              'font_color':'white','bg_color':device_c,
                              'valign':'vcenter', 'left': 2})
                              
        ncols = 3
        ws.set_column(0, 0, 8)  # Index col
        ws.set_column(1, 1, 30) # IP Address
        ws.set_column(2, 2, 30) # MAC Address
        
        ws.set_row(0, 38)
        ws.merge_range(0, 0, 0, ncols-1, f"LAB Network Audit  ▪  ARP Tables  ▪  {site}", fmt_site_title)
        
        ws.set_row(1, 16)
        ws.merge_range(1, 0, 1, ncols-1, f"Generated: {ts}   |   Source: Offline Encrypted Device Cache", fmt_generated)
        
        cur_row = 2
        
        for h in sorted(devices.keys(), key=lambda x: x.lower()):
            rows = devices[h]
            if not rows: continue
            
            cur_row += 1
            ws.set_row(cur_row, 26)
            ws.merge_range(cur_row, 0, cur_row, ncols-1, f"  ▶  {h}", fmt_device_ban)
            cur_row += 1
            
            by_intf = defaultdict(list)
            for r in rows:
                intf = r.get("Interface", "-")
                if not intf or str(intf).strip() == "nan": intf = "-"
                by_intf[intf].append(r)
                
            for intf in sorted(by_intf.keys()):
                cur_row += 1
                ws.set_row(cur_row, 18)
                ws.merge_range(cur_row, 0, cur_row, ncols-1, f"  INTERFACE {intf} SUBNET ARP:", fmt_intf_hdr)
                cur_row += 1
                
                ws.write(cur_row, 0, "#", fmt_col_hdr)
                ws.write(cur_row, 1, "IP Address", fmt_col_hdr)
                ws.write(cur_row, 2, "MAC Address", fmt_col_hdr)
                cur_row += 1
                
                for idx, entry in enumerate(by_intf[intf], 1):
                    ws.write(cur_row, 0, str(idx), fmt_cell_center)
                    ws.write(cur_row, 1, str(entry.get("IP Address", "-")), fmt_cell)
                    ws.write(cur_row, 2, str(entry.get("MAC Address", "-")), fmt_cell)
                    cur_row += 1
                    
    wb.close()
    print(f"[SUCCESS] Excel saved → {out_file}")

def main():
    if len(sys.argv) < 2:
        print("Usage: lab_arp_excel_engine.py [MODE] <output.xlsx>")
        sys.exit(1)
        
    if len(sys.argv) >= 3:
        mode = sys.argv[1].upper()
        out_file = sys.argv[2]
    else:
        mode = "ALL"
        out_file = sys.argv[1]
    base_dir = os.path.join(REPO_ROOT, "data_warehouse/device_cache/encrypted")
    host_dirs = []
    if os.path.isdir(base_dir):
        for d in os.listdir(base_dir):
            p = os.path.join(base_dir, d)
            if os.path.isdir(p):
                host_dirs.append((d, p))
                
    print(f"[INFO] Scanning {len(host_dirs)} cache folders for ARP ...")
    
    sheets_data = {}
    total = 0
    for h_tuple in host_dirs:
        res = process_host(h_tuple, mode)
        if res:
            site, h, rows = res
            sheets_data.setdefault(site, {})[h] = rows
            total += 1
            
    if not total:
        print("[WARN] No ARP data found.")
        sys.exit(0)
        
    os.makedirs(os.path.dirname(out_file), exist_ok=True)
    build_excel(sheets_data, out_file)
    print(f"[INFO]    Sites: {list(sheets_data.keys())}")
    print(f"[INFO]    Total devices with ARP data: {total}")

if __name__ == "__main__":
    main()
