#!/usr/bin/env python3
"""
LAB Interface Excel Engine - Professional Edition
Generates per-site Excel audit reports for SWITCH, FIREWALL, or ROUTER.
Supports: Cisco IOS/IOS-XE, Cisco ASA, Fortinet FortiGate, Dell OS10.
Output: XlsxWriter (100% MS Excel compatible, zero corruption).
"""
import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import sys, os, json, re
import concurrent.futures
import xlsxwriter
from ansible.parsing.vault import VaultLib, VaultSecret
from ntc_templates.parse import parse_output
import yaml
from datetime import datetime

REPO_ROOT      = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
BASE_DIR       = os.path.join(REPO_ROOT, "data_warehouse/device_cache/encrypted")
VAULT_PASS_FILE = f"{REPO_ROOT}/.ansible_vault-pass"

if len(sys.argv) < 3:
    print("Usage: lab_interface_excel_engine.py <SWITCH|FIREWALL|ROUTER> <output.xlsx>")
    sys.exit(1)

MODE        = sys.argv[1].upper()
OUTPUT_FILE = sys.argv[2]

# ── Vault setup ────────────────────────────────────────────────────────────────
try:
    with open(VAULT_PASS_FILE, 'r') as f:
        vault_pass = f.read().strip()
    vault = VaultLib([('default', VaultSecret(vault_pass.encode('utf-8')))])
except Exception as e:
    print(f"[ERROR] Vault init failed: {e}"); sys.exit(1)

def vault_view(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, 'rb') as f:
            raw = f.read()
        return (vault.decrypt(raw) if vault.is_encrypted(raw) else raw).decode('utf-8', errors='replace')
    except:
        return None

def san(val):
    """Sanitize string for Excel cell safety."""
    if not isinstance(val, str):
        return str(val) if val is not None else ""
    val = "".join(c for c in val if ord(c) >= 32 or c == '\t').strip()
    if val and val[0] in ('=', '+', '-', '@'):
        val = "'" + val
    return val

# ── Inventory map: hostname → {site, role} ─────────────────────────────────────
INV_PATH = os.path.join(REPO_ROOT, "global_inventory", "dc_inventory_tree.yaml")
site_role_map = {}   # key = hostname.lower()

if os.path.exists(INV_PATH):
    with open(INV_PATH, 'r') as f:
        inv = yaml.safe_load(f)

    def _hosts(node):
        r = list((node.get("hosts") or {}).keys())
        for c in (node.get("children") or {}).values():
            if isinstance(c, dict): r.extend(_hosts(c))
        return r

    for site, sd in (inv.get("all",{}).get("children",{})
                         .get("global_dc",{}).get("children",{}).items()):
        if not isinstance(sd, dict): continue
        for rg, rd in (sd.get("children") or {}).items():
            if not isinstance(rd, dict): continue
            g = rg.lower()
            role = ("FIREWALL" if "firewall" in g
                    else "SWITCH" if "switch" in g
                    else "ROUTER" if "router" in g
                    else "UNKNOWN")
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
            
    # Heuristic fallback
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
    elif "nxos" in vendor or "dellemc" in vendor or "dell" in vendor:
        role = "SWITCH"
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


# ─────────────────────────────────────────────────────────────────────────────
# METADATA READER
# ─────────────────────────────────────────────────────────────────────────────
def get_meta(host_dir):
    model = serial = version = inv_hostname = vendor = ""
    js = vault_view(os.path.join(host_dir, "inventory_structured.json")) or ""
    inv_txt = vault_view(os.path.join(host_dir, "inventory.txt")) or ""
    meta_txt = vault_view(os.path.join(host_dir, "_meta.json")) or ""
    try:
        vendor = json.loads(meta_txt).get("vendor", "").lower()
    except: pass

    try:
        data = json.loads(js)
        # Cisco IOS / IOS-XE
        cisco = data.get("cisco_ver", {})
        if isinstance(cisco, list) and cisco:
            c = cisco[0]
            hw   = c.get("hardware", [])
            sn   = c.get("serial", [])
            model    = hw[0] if hw else ""
            serial   = sn[0] if sn else ""
            version  = c.get("version", "")
            inv_hostname = c.get("hostname", "")
        # Fortinet
        fgt = data.get("fgt_status", [])
        if fgt:
            fs  = " ".join(fgt) if isinstance(fgt, list) else str(fgt)
            vm  = re.search(r'Version:\s*([\S]+)', fs)
            if vm: version = vm.group(1)
    except: pass

    # Dell: parse inventory.txt
    if not model and "dell" in vendor:
        m = re.search(r'System Type:\s*(\S+)', inv_txt)
        if m: model = m.group(1)
        m = re.search(r'OS Version:\s*(\S+)', inv_txt)
        if m: version = m.group(1)
        m = re.search(r'Product Serial Number\s*:\s*(\S+)', inv_txt)
        if m: serial = m.group(1)

    return model or "-", serial or "-", version or "-", inv_hostname, vendor


# ─────────────────────────────────────────────────────────────────────────────
# SWITCH PARSER
# ─────────────────────────────────────────────────────────────────────────────
def parse_switch(hostname, host_dir, vendor, site="GLOBAL"):
    rows = []
    state_text = vault_view(os.path.join(host_dir, "interfaces_state.txt")) or \
                 vault_view(os.path.join(host_dir, "interfaces_state_console.txt")) or ""
    topo_text  = vault_view(os.path.join(host_dir, "switch_topology.txt")) or ""
    is_dell    = "dell" in vendor

    # ── VLAN table from switch_topology ───────────────────────────────────────
    # Maps port → (vlan_id, vlan_name, mode Q)
    port_vlan_map = {}  # port_lower → list of (vlan_id, vlan_name, mode)
    vlan_section  = re.search(r"=== VLAN ===(.*?)(?:===|\Z)", topo_text, re.S | re.I)
    if vlan_section:
        raw = vlan_section.group(1)
        if is_dell:
            # Dell format:  NUM  Status  Description  Q Ports
            cur_vid = cur_vname = cur_mode = None
            for line in raw.splitlines():
                m = re.match(r'[\*\s]?\s*(\d+)\s+\S+\s+(.*?)\s+(A|T)\s+([\w/,\-\s\.\d]+)', line)
                if m:
                    cur_vid   = m.group(1)
                    cur_vname = m.group(2).strip()
                    cur_mode  = "Access" if m.group(3) == "A" else "Trunk"
                    for port in re.split(r'[,\s]+', m.group(4)):
                        port = port.strip()
                        if port:
                            pl = port.lower()
                            port_vlan_map.setdefault(pl, []).append((cur_vid, cur_vname, cur_mode))
                else:
                    # Continuation line
                    cont = re.match(r'\s+(A|T)\s+([\w/,\-\s\.\d]+)', line)
                    if cont and cur_vid:
                        cur_mode = "Access" if cont.group(1) == "A" else "Trunk"
                        for port in re.split(r'[,\-\s]+', cont.group(2)):
                            port = port.strip()
                            if port:
                                pl = port.lower()
                                port_vlan_map.setdefault(pl, []).append((cur_vid, cur_vname, cur_mode))
        else:
            # Cisco format: VLAN_ID  Name  Status  Ports
            cur_vid = cur_vname = None
            for line in raw.splitlines():
                m = re.match(r'^(\d{1,4})\s+(\S+)\s+active', line)
                if m:
                    cur_vid   = m.group(1)
                    cur_vname = m.group(2)
                    ports_str = line
                else:
                    if cur_vid and (line.startswith(' ') or line.startswith('\t')):
                        ports_str = line
                    else:
                        continue
                for port in re.findall(r'(Gi|Fa|Te|Eth)\d[\d/]*', ports_str or ""):
                    pl = port.lower()
                    port_vlan_map.setdefault(pl, []).append((cur_vid, cur_vname, "Access"))

    text = state_text or vault_view(os.path.join(host_dir, "interfaces.txt")) or ""
    # ── Cisco IOS switch: interfaces_state.txt ────────────────────────────────
    if not is_dell and text.strip():
        try:
            parsed = parse_output(platform="cisco_ios", command="show ip interface brief", data=text)
        except:
            parsed = []
        if not parsed:
            for line in text.splitlines():
                m = re.match(r'^(\S+)\s+([\d\.]+|unassigned)\s+YES\s+\S+\s+([\w\s]+\w)\s+(up|down)', line)
                if m:
                    parsed.append({"intf": m.group(1), "ipaddr": m.group(2),
                                   "status": m.group(3).strip(), "proto": m.group(4), "desc": ""})
        if not parsed:
            blocks = re.split(r'\n(?=[A-Za-z]+[\d/]+)', "\n" + text)
            for block in blocks:
                m = re.match(r'^(\S+)\s+is\s+(.+?),\s+line\s+protocol\s+is\s+(up|down)', block, re.I)
                if m:
                    intf = m.group(1)
                    status = m.group(2)
                    proto = m.group(3)
                    ip_m = re.search(r'Internet address is ([\d\.]+)', block, re.I)
                    ip = ip_m.group(1) if ip_m else "unassigned"
                    desc_m = re.search(r'Description:\s+(.+)', block, re.I)
                    desc = desc_m.group(1).strip() if desc_m else ""
                    parsed.append({"intf": intf, "ipaddr": ip, "status": status, "proto": proto, "desc": desc})
        for p in parsed:
            iname  = san(p.get("intf") or p.get("interface") or "")
            ip     = san(p.get("ipaddr") or p.get("ip_address") or "unassigned")
            status = san(p.get("status",""))
            proto  = san(p.get("proto") or p.get("protocol",""))
            desc   = san(p.get("desc") or "")
            if not iname: continue

            # Shorten for VLAN lookup
            short = re.sub(r"(?i)gigabitethernet", "gi", iname)
            short = re.sub(r"(?i)fastethernet",    "fa", short)
            short = re.sub(r"(?i)tengigabitethernet","te", short)
            short = short.lower()

            vlan_id = vlan_name = port_mode = "-"
            if iname.lower().startswith("vlan"):
                port_mode = "Routed SVI"
                vlan_id   = iname[4:]
                vm = re.search(rf'^\s*{vlan_id}\s+(\S+)', vlan_section.group(1) if vlan_section else "", re.M)
                vlan_name = vm.group(1) if vm else "-"
            elif short in port_vlan_map:
                entries = port_vlan_map[short]
                port_mode = entries[0][2] if entries else "Access"
                vlan_id   = ",".join(dict.fromkeys(e[0] for e in entries))
                vlan_name = ",".join(dict.fromkeys(e[1] for e in entries if e[1]))
            elif any(k in iname.lower() for k in ["loopback","lo","mgmt","management"]):
                port_mode = "Management/Loopback"
            else:
                port_mode = "Trunk (no data)"

            rows.append({
                "Interface Name": iname, "IP Address": ip,
                "Status": status, "Protocol": proto,
                "Port Mode": port_mode, "VLAN ID": vlan_id, "VLAN Name": vlan_name,
                "Description": desc,
            })
        return rows

    # ── Dell OS10 switch: parse running config if available ──────────
    if is_dell:
        # 1. Try to find running config for missing ports
        rc_paths = [
            os.path.join(REPO_ROOT, f"data_warehouse/running_configs/encrypted/{site}/switches/{hostname}.cfg"),
            os.path.join(REPO_ROOT, f"data_warehouse/running_configs/encrypted/{site}/switches/{hostname}.txt"),
            os.path.join(REPO_ROOT, f"data_warehouse/running_configs/encrypted/console_devices/{hostname}_show_running-config.txt"),
            os.path.join(REPO_ROOT, f"data_warehouse/running_configs/encrypted/GLOBAL/switches/{hostname}.cfg")
        ]
        rc_text = ""
        for rcp in rc_paths:
            rc_text = vault_view(rcp)
            if rc_text: break
        
        # Merge running config ports
        rc_ports = {}
        if rc_text:
            cur_intf = None
            for line in rc_text.splitlines():
                line = line.strip()
                mi = re.match(r'^interface\s+(ethernet\S+|vlan\S+|port-channel\S+|loopback\S+|management\S+)', line, re.I)
                if mi:
                    cur_intf = mi.group(1).lower()
                    rc_ports[cur_intf] = {"desc": "-", "mode": "-", "vlan": "-", "ip": "-", "status": "Active"}
                    continue
                if not cur_intf: continue
                
                if line.startswith("description "):
                    rc_ports[cur_intf]["desc"] = line.split("description ", 1)[1].strip('"\'')
                elif line.startswith("switchport mode "):
                    rc_ports[cur_intf]["mode"] = "Trunk" if "trunk" in line else "Access"
                elif line.startswith("switchport access vlan "):
                    rc_ports[cur_intf]["vlan"] = line.split()[-1]
                elif line.startswith("ip address "):
                    rc_ports[cur_intf]["ip"] = line.split("ip address ")[1]
                elif line == "shutdown":
                    rc_ports[cur_intf]["status"] = "Down"

        # Deduplicate ports from VLAN map and IP map
        ip_section = re.search(r"=== IP INTERFACE ===(.*?)(?:===|\Z)", topo_text, re.S | re.I)
        ip_map = {}
        if ip_section:
            for line in ip_section.group(1).splitlines():
                m = re.match(r'(\S+)\s+([\d\.]+/\d+)', line)
                if m:
                    ip_map[m.group(1).lower()] = m.group(2)

        all_ports = set(port_vlan_map.keys()) | set(rc_ports.keys()) | set(ip_map.keys())

        for port_lower in sorted(all_ports):
            entries  = port_vlan_map.get(port_lower, [])
            rc_data  = rc_ports.get(port_lower, {})
            ip_addr  = ip_map.get(port_lower) or rc_data.get("ip") or "-"
            
            access_e = [e for e in entries if e[2] == "Access"]
            trunk_e  = [e for e in entries if e[2] == "Trunk"]

            if access_e:
                port_mode = "Access"
                vlan_id   = access_e[0][0]
                vlan_name = access_e[0][1] or "-"
            elif trunk_e:
                port_mode = "Trunk"
                vlan_id   = ",".join(dict.fromkeys(e[0] for e in trunk_e[:5]))
                vlan_name = ",".join(dict.fromkeys(e[1] for e in trunk_e[:5] if e[1]))
            else:
                port_mode = rc_data.get("mode", "-")
                vlan_id   = rc_data.get("vlan", "-")
                vlan_name = "-"

            status = rc_data.get("status", "Active" if entries else "-")
            desc   = rc_data.get("desc", "-")

            rows.append({
                "Interface Name": port_lower.upper().replace("ETH","Eth"),
                "IP Address":     ip_addr,
                "Status":         status,
                "Protocol":       "-",
                "Port Mode":      port_mode,
                "VLAN ID":        vlan_id,
                "VLAN Name":      san(vlan_name),
                "Description":    san(desc),
            })
        return rows

    return rows


# ─────────────────────────────────────────────────────────────────────────────
# FIREWALL PARSER
# ─────────────────────────────────────────────────────────────────────────────
def parse_firewall(hostname, host_dir, vendor):
    rows = []
    int_text   = vault_view(os.path.join(host_dir, "interfaces.txt"))   or ""
    state_text = vault_view(os.path.join(host_dir, "interfaces_state.txt")) or ""

    # ── Fortinet FortiGate ────────────────────────────────────────────────────
    if "==[" in int_text:
        blocks = re.split(r'\s*=+\[', int_text)
        for block in blocks[1:]:
            m_n = re.match(r'([^\]]+)\]', block)
            if not m_n: continue
            iname  = san(m_n.group(1).strip())
            ip     = re.search(r'\bip:\s*(\S+)\s+(\S+)', block)
            status = re.search(r'\bstatus:\s*(\S+)', block)
            speed  = re.search(r'\bspeed:\s*([^\n\r]+)', block)
            alias  = re.search(r'\balias:\s*(\S+)', block)
            mode   = re.search(r'\bmode:\s*(\S+)', block)
            vdom   = re.search(r'\bvdom:\s*(\S+)', block)
            desc   = re.search(r'\bdescription:\s*([^\n\r]+)', block)

            ip_addr = ip.group(1) if ip else "0.0.0.0"
            subnet  = ip.group(2) if ip else "0.0.0.0"
            if ip_addr == "0.0.0.0" and "0.0.0.0" in (subnet or ""):
                continue  # unconfigured

            rows.append({
                "Interface Name": iname,
                "Zone / Alias":   san(alias.group(1)) if alias else "-",
                "VDOM":           san(vdom.group(1))  if vdom  else "root",
                "IP Address":     san(ip_addr),
                "Subnet Mask":    san(subnet),
                "Status":         san(status.group(1)) if status else "-",
                "Speed":          san(speed.group(1).strip()) if speed else "-",
                "Description":    san(desc.group(1).strip()) if desc else "-",
            })
        return rows

    # ── Cisco ASA ─────────────────────────────────────────────────────────────
    text = state_text or int_text
    seen = set()
    # ASA format 1: "show ip address" -> "Interface  NameAlias  IP  Mask  Method"
    for line in text.splitlines():
        m = re.match(
            r'^([a-zA-Z]+[\d/\.]+|Port-channel\d+|vni\d+)\s+(\S+)\s+([\d\.]+)\s+([\d\.]+)',
            line.strip(),
            re.I
        )
        if m and m.group(1).lower() not in [s.lower() for s in seen]:
            seen.add(m.group(1))
            rows.append({
                "Interface Name": san(m.group(1)),
                "Zone / Alias":   san(m.group(2)),
                "VDOM":           "-",
                "IP Address":     san(m.group(3)),
                "Subnet Mask":    san(m.group(4)),
                "Status":         "up",
                "Speed":          "-",
                "Description":    "-",
            })

    # ASA format 2: "show interface" (full text block)
    blocks = re.split(r'\nInterface\s+', "\n" + text)
    for block in blocks[1:]:
        m = re.match(r'^(\S+)\s+"(.*?)",\s+is\s+(.+?),\s+line\s+protocol\s+is', block, re.I)
        if m:
            iname = m.group(1)
            alias = m.group(2)
            status = m.group(3)
            if iname.lower() in [s.lower() for s in seen]:
                continue
            
            ip_m = re.search(r'IP\s+address\s+([\d\.]+),\s+subnet\s+mask\s+([\d\.]+)', block, re.I)
            ip = ip_m.group(1) if ip_m else "unassigned"
            mask = ip_m.group(2) if ip_m else "-"
            
            desc_m = re.search(r'Description:\s+(.+)', block, re.I)
            desc = desc_m.group(1).strip() if desc_m else "-"
            
            seen.add(iname)
            rows.append({
                "Interface Name": san(iname),
                "Zone / Alias":   san(alias) if alias else "-",
                "VDOM":           "-",
                "IP Address":     san(ip),
                "Subnet Mask":    san(mask),
                "Status":         san(status),
                "Speed":          "-",
                "Description":    san(desc),
            })

    return rows


# ─────────────────────────────────────────────────────────────────────────────
# ROUTER PARSER
# ─────────────────────────────────────────────────────────────────────────────
def parse_router(hostname, host_dir, vendor, site="GLOBAL"):
    state_text = vault_view(os.path.join(host_dir, "interfaces_state.txt")) or \
                 vault_view(os.path.join(host_dir, "interfaces_state_console.txt")) or ""
    cfg_text   = vault_view(os.path.join(host_dir, "interfaces_cfg.txt"))   or ""
    
    # Check for raw files if state is still empty
    if not state_text.strip():
        for fname in os.listdir(host_dir):
            if "show_ip_interface_brief" in fname or "show_interfaces" in fname or "interface_brief" in fname:
                state_text = vault_view(os.path.join(host_dir, fname)) or ""
                break
                
    if not cfg_text.strip():
        for fname in os.listdir(host_dir):
            if "running_config" in fname:
                cfg_text = vault_view(os.path.join(host_dir, fname)) or ""
                break
                
    rows = []
    if not state_text.strip(): return rows

    try:
        parsed = parse_output(platform="cisco_ios", command="show ip interface brief", data=state_text)
    except:
        parsed = []

    if not parsed:
        # Fallback 1: Looser regex for show ip int brief
        for line in state_text.splitlines():
            line = line.strip()
            # Match: Interface IP-Address OK? Method Status Protocol
            m = re.search(r'([A-Za-z]+\d[\w/\.\-]*)\s+([\d\.]+|unassigned)\s+(YES|NO)\s+\S+\s+(.+?)\s+(up|down)', line, re.I)
            if m:
                parsed.append({"intf": m.group(1), "ipaddr": m.group(2),
                                "status": m.group(4).strip(), "proto": m.group(5), "desc": ""})
                
        # Fallback 2: show interfaces format
        if not parsed and "line protocol" in state_text:
            cur_intf = cur_status = cur_proto = cur_ip = cur_desc = None
            for line in state_text.splitlines():
                line = line.strip()
                m = re.match(r'^(\S+)\s+is\s+(.+?),\s+line\s+protocol\s+is\s+(up|down)', line, re.I)
                if m:
                    if cur_intf:
                        parsed.append({"intf": cur_intf, "ipaddr": cur_ip or "unassigned", "status": cur_status, "proto": cur_proto, "desc": cur_desc or ""})
                    cur_intf = m.group(1)
                    cur_status = m.group(2)
                    cur_proto = m.group(3)
                    cur_ip = None
                    cur_desc = None
                elif cur_intf:
                    if line.lower().startswith("internet address is "):
                        cur_ip = line.split("is ")[1].split("/")[0]
                    elif line.lower().startswith("description: "):
                        cur_desc = line.split("description: ", 1)[1]
            if cur_intf:
                parsed.append({"intf": cur_intf, "ipaddr": cur_ip or "unassigned", "status": cur_status, "proto": cur_proto, "desc": cur_desc or ""})
    
    if not parsed:
        print(f"[WARN] Parsed 0 interfaces for ROUTER {hostname}. Data format unknown.")

    # Description map from config
    desc_map   = {}
    cur_intf   = None
    for line in cfg_text.splitlines():
        mi = re.match(r'^interface\s+(\S+)', line, re.I)
        if mi: cur_intf = mi.group(1)
        md = re.match(r'^\s+description\s+(.+)', line)
        if md and cur_intf: desc_map[cur_intf] = md.group(1).strip()

    for p in parsed:
        iname  = san(p.get("intf") or p.get("interface") or "")
        ip     = san(p.get("ipaddr") or p.get("ip_address") or "unassigned")
        status = san(p.get("status",""))
        proto  = san(p.get("proto") or p.get("protocol",""))
        desc   = san(desc_map.get(iname, p.get("desc") or ""))
        if not iname: continue
        rows.append({
            "Interface Name": iname,
            "IP Address":     ip,
            "Status":         status,
            "Protocol":       proto,
            "Description":    desc,
        })
    return rows


# ─────────────────────────────────────────────────────────────────────────────
# WORKER (per hostname)
# ─────────────────────────────────────────────────────────────────────────────
def process_host(h_tuple):
    h, host_dir = h_tuple
    h = h.strip()
    if not h: return None
    if not os.path.isdir(host_dir): return None

    role, site = classify(h, host_dir)
    if role != MODE: return None

    model, serial, version, inv_hostname, vendor = get_meta(host_dir)

    if MODE == "SWITCH":
        rows = parse_switch(h, host_dir, vendor, site)
    elif MODE == "FIREWALL":
        rows = parse_firewall(h, host_dir, vendor)
    else:
        rows = parse_router(h, host_dir, vendor, site)

    if not rows: return None

    return site, {
        "hostname": inv_hostname or h,
        "folder":   h,
        "model":    model,
        "serial":   serial,
        "version":  version,
        "vendor":   vendor,
        "rows":     rows,
    }


# ─────────────────────────────────────────────────────────────────────────────
# EXCEL BUILDER
# ─────────────────────────────────────────────────────────────────────────────
HEADERS = {
    "SWITCH":   ["Interface Name","IP Address","Status","Protocol","Port Mode","VLAN ID","VLAN Name","Description"],
    "FIREWALL": ["Interface Name","Zone / Alias","VDOM","IP Address","Subnet Mask","Status","Speed","Description"],
    "ROUTER":   ["Interface Name","IP Address","Status","Protocol","Description"],
}
COL_WIDTHS = {
    "SWITCH":   [22, 16, 22, 10, 20, 10, 26, 36],
    "FIREWALL": [22, 16, 10, 16, 16, 12, 18, 36],
    "ROUTER":   [26, 18, 26, 10, 40],
}
SITE_ORDER = ["LAB_A","LAB_B","LAB_E","LAB_C","LAB_D","GLOBAL"]

BANNER_COLORS = {
    "LAB_A": "#1F4E78",  # dark navy
    "LAB_B": "#375623",  # dark green
    "LAB_E": "#1A3C5E", # dark teal-blue
    "LAB_C": "#843C0C",  # dark orange
    "LAB_D": "#4B0082",  # dark purple
    "GLOBAL": "#404040",
}
DEVICE_BANNER_COLORS = {
    "LAB_A": "#2E75B6",
    "LAB_B": "#538135",
    "LAB_E": "#2980B9", # teal
    "LAB_C": "#C55A11",
    "LAB_D": "#7030A0",
    "GLOBAL": "#595959",
}


def build_excel(sheets_data, output_file):
    wb = xlsxwriter.Workbook(output_file, {'strings_to_formulas': False, 'nan_inf_to_errors': True})

    headers     = HEADERS[MODE]
    col_widths  = COL_WIDTHS[MODE]
    ncols       = len(headers)
    ts          = datetime.now().strftime("%Y-%m-%d %H:%M")

    # ── Pre-build formats per site ────────────────────────────────────────────
    fmt_cache = {}
    def fmt(props):
        key = str(sorted(props.items()))
        if key not in fmt_cache:
            fmt_cache[key] = wb.add_format(props)
        return fmt_cache[key]

    fmt_generated = fmt({'font_name':'Calibri','font_size':9,'italic':True,
                         'font_color':'#7F7F7F','align':'right','valign':'vcenter'})
    fmt_col_hdr   = fmt({'bold':True,'font_name':'Calibri','font_size':10,
                         'font_color':'white','bg_color':'#404040',
                         'align':'center','valign':'vcenter','border':1,'text_wrap':True})
    fmt_cell      = fmt({'font_name':'Calibri','font_size':10,'valign':'vcenter','border':1,'text_wrap':True})
    fmt_up        = fmt({'font_name':'Calibri','font_size':10,'valign':'vcenter','border':1,
                         'bg_color':'#C6EFCE','font_color':'#276221'})
    fmt_down      = fmt({'font_name':'Calibri','font_size':10,'valign':'vcenter','border':1,
                         'bg_color':'#FFC7CE','font_color':'#9C0006'})
    fmt_adm       = fmt({'font_name':'Calibri','font_size':10,'valign':'vcenter','border':1,
                         'bg_color':'#FFEB9C','font_color':'#9C6500'})
    fmt_meta_lbl  = fmt({'bold':True,'font_name':'Calibri','font_size':9,
                         'font_color':'#1F4E78','bg_color':'#EAF0FA',
                         'align':'right','valign':'vcenter','border':1})
    fmt_meta_val  = fmt({'font_name':'Calibri','font_size':9,'bg_color':'#FFFFFF',
                         'align':'left','valign':'vcenter','border':1})

    def status_fmt(s):
        sl = s.lower()
        if sl == "up" or sl == "active": return fmt_up
        if "admin" in sl: return fmt_adm
        if sl == "down": return fmt_down
        return fmt_cell

    for site in SITE_ORDER:
        if site not in sheets_data:
            continue
        devices = sheets_data[site]
        ws      = wb.add_worksheet(site)
        banner_c = BANNER_COLORS.get(site, "#404040")
        device_c = DEVICE_BANNER_COLORS.get(site, "#595959")

        fmt_site_title = fmt({'bold':True,'font_name':'Calibri','font_size':16,
                              'font_color':'white','bg_color':banner_c,
                              'align':'center','valign':'vcenter'})
        fmt_device_ban = fmt({'bold':True,'font_name':'Calibri','font_size':12,
                              'font_color':'white','bg_color':device_c,
                              'valign':'vcenter', 'left': 2})

        # Column widths
        for ci, w in enumerate(col_widths):
            ws.set_column(ci, ci, w)

        # Row 0 – Site title banner
        ws.set_row(0, 38)
        ws.merge_range(0, 0, 0, ncols-1,
                       f"LAB Network Audit  ▪  {MODE.title()} Interfaces  ▪  {site}",
                       fmt_site_title)
        # Row 1 – Timestamp
        ws.set_row(1, 16)
        ws.merge_range(1, 0, 1, ncols-1,
                       f"Generated: {ts}   |   Source: Offline Encrypted Device Cache   |   Scope: GLOBAL",
                       fmt_generated)

        cur_row = 2   # 0-indexed from here

        for dev in sorted(devices, key=lambda x: x["hostname"].lower()):
            hostname = dev["hostname"]
            folder   = dev["folder"]
            model    = dev["model"]
            serial   = dev["serial"]
            version  = dev["version"]
            vendor   = dev["vendor"].replace("dellemc.os10.os10","Dell OS10").replace(
                        "cisco.ios.ios","Cisco IOS").replace(
                        "fortios","FortiGate").replace("asa","Cisco ASA")
            rows     = dev["rows"]

            # Spacer
            cur_row += 1
            ws.set_row(cur_row-1, 8)

            # Device banner
            ws.set_row(cur_row, 26)
            ws.merge_range(cur_row, 0, cur_row, ncols-1,
                           f"  ▶  {hostname}   [{folder}]", fmt_device_ban)
            cur_row += 1

            # Metadata strip (2 rows × full width, split into label|value pairs)
            meta1 = [("Model", model), ("Serial", serial)]
            meta2 = [("OS Version", version), ("Vendor", vendor or "-")]
            for meta_row in [meta1, meta2]:
                ws.set_row(cur_row, 16)
                chunk = ncols // 2
                col   = 0
                for label, val in meta_row:
                    ws.write(cur_row, col,   label+":", fmt_meta_lbl)
                    end = min(col + chunk - 1, ncols - 1)
                    if end > col + 1:
                        ws.merge_range(cur_row, col+1, cur_row, end, val, fmt_meta_val)
                    else:
                        ws.write(cur_row, col+1, val, fmt_meta_val)
                    col += chunk
                cur_row += 1

            # Column headers
            ws.set_row(cur_row, 20)
            for ci, h in enumerate(headers):
                ws.write(cur_row, ci, h, fmt_col_hdr)
            cur_row += 1

            # Data rows
            for r in rows:
                ws.set_row(cur_row, 15)
                for ci, h in enumerate(headers):
                    val = san(r.get(h, ""))
                    if h == "Status":
                        ws.write(cur_row, ci, val, status_fmt(val))
                    else:
                        ws.write(cur_row, ci, val, fmt_cell)
                cur_row += 1

        # Freeze title + timestamp rows
        ws.freeze_panes(2, 0)

    wb.close()
    total = sum(len(devs) for devs in sheets_data.values())
    print(f"[SUCCESS] Excel saved → {output_file}")
    print(f"[INFO]    Sites: {[s for s in SITE_ORDER if s in sheets_data]}")
    print(f"[INFO]    Total devices with data: {total}")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    edge_dir = os.path.join(REPO_ROOT, "data_warehouse/edge_warehouse/edge_configs")
    dirs_to_scan = [BASE_DIR, edge_dir]
    
    tasks = []
    for d in dirs_to_scan:
        if os.path.exists(d):
            for h in os.listdir(d):
                tasks.append((h, os.path.join(d, h)))

    print(f"[INFO] Scanning {len(tasks)} cache folders  (MODE={MODE}) ...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        results = list(ex.map(process_host, tasks))

    sheets_data = {}
    for res in results:
        if res:
            site, dev = res
            sheets_data.setdefault(site, []).append(dev)

    if not sheets_data:
        print(f"[WARN] No {MODE} data found."); sys.exit(0)

    os.makedirs(os.path.dirname(os.path.abspath(OUTPUT_FILE)), exist_ok=True)
    build_excel(sheets_data, OUTPUT_FILE)


if __name__ == "__main__":
    main()
