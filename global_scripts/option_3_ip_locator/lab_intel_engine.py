#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║  LAB Unified Intelligence Engine  v2.0                         ║
║  Signal-First · Dynamic Scoring · VPN Triple-Check              ║
║  EDGE Path Stitching · Config-as-Connecting-Tissue               ║
╠══════════════════════════════════════════════════════════════════╣
║  QUICK mode : cache only — instant, zero SSH                    ║
║  DEEP  mode : cache + decrypt all offline .cfg + VPN ACL check  ║
║                                                                 ║
║  Scoring    : Rarity × Specificity × Definitiveness             ║
║  VPN        : Live SA + Static Config + ACL/Policy = confidence ║
║  EDGE        : next-hop chain → EDGE backup path trace            ║
╚══════════════════════════════════════════════════════════════════╝
"""

import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import os, sys, re, json, shlex, subprocess, ipaddress, time, yaml, concurrent.futures

try:
    from lab_asa_vpn_parser import ASAVPNParser
except ImportError:
    ASAVPNParser = None

try:
    from lab_fortinet_vpn_parser import FortinetVPNParser
except ImportError:
    FortinetVPNParser = None


try:
    from lab_lpm_engine import LabRoutingEngine
except ImportError:
    LabRoutingEngine = None

try:
    import lab_ip_locator_core as locator_core
except ImportError:
    locator_core = None

try:
    from topology_mapper import TopologyMapper
except ImportError:
    TopologyMapper = None

from datetime import datetime

from collections import defaultdict
from lab_vault_helper import read_vault_file
import lab_warehouse_paths as warehouse

class TeeLogger:
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.filename = filename
        os.makedirs(os.path.dirname(self.filename), exist_ok=True)
        # We strip ANSI color codes for the log using regex if we want, or just save them.
        # The user said "in detail if possible", so raw is fine.
        self.log = open(self.filename, 'a', encoding='utf-8')
        
    def write(self, message):
        self.terminal.write(message)
        self.log.write(message)
        
    def flush(self):
        self.terminal.flush()
        self.log.flush()
        
    def close(self):
        self.log.close()

# ── Paths ─────────────────────────────────────────────────────────────────────
SCRIPT_DIR   = os.path.dirname(os.path.abspath(__file__))
VAULT_PASS   = os.environ.get(
    'ANSIBLE_VAULT_PASSWORD_FILE',
    os.path.join(os.path.dirname(SCRIPT_DIR), '.ansible_vault-pass')
)
CACHE_BASE = str(warehouse.device_cache_root())
BACKUPS_BASE = str(warehouse.running_configs_root())

EDGE_ROOTS = [p for p in (
    os.environ.get('LAB_ANSIBLE_EDGE_CACHE'),
    str(warehouse.edge_configs_dir()),
) if p]
EDGE_REG_FILE = str(warehouse.edge_registry_file())

# ── ANSI Colours ──────────────────────────────────────────────────────────────
R  = '\033[0m';   BD = '\033[1m';  DM = '\033[2m'
RD = '\033[91m';  GR = '\033[92m'; YL = '\033[93m'
BL = '\033[94m';  MG = '\033[95m'; CY = '\033[96m'
WH = '\033[97m';  GY = '\033[90m'

def bar(score, width=12):
    filled = int(round(score / 100 * width))
    return '█' * filled + '░' * (width - filled)

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 1 — DATA LOADER
# ═══════════════════════════════════════════════════════════════════════════════

def _load_device(dev_dir, hostname):
    meta = {}
    mf = os.path.join(dev_dir, '_meta.json')
    if os.path.isfile(mf):
        try:
            # _meta.json is encrypted, so we must use read_vault_file
            content = read_vault_file(mf)
            if content:
                meta = json.loads(content)
        except Exception:
            pass
    def rd(fname):
        aliases = {
            'interfaces.txt': ['interfaces_state.txt', 'interfaces.txt', 'interfaces_state_console.txt', f'{hostname}_show_interfaces_terse.txt', f'{hostname}_show_interface.txt'],
            'routing.txt': ['routing_state.txt', 'route_rib.txt', 'routing_state_console.txt', 'routing.txt', f'{hostname}_show_route.txt'],
            'arp.txt': ['arp.txt', 'arp_console.txt', f'{hostname}_show_arp.txt'],
            'vpn.txt': ['vpn_state.txt', 'vpn_details.txt', 'vpn.txt', f'{hostname}_show_vpn.txt'],
        }
        candidates = [os.path.join(dev_dir, n) for n in aliases.get(fname, [fname]) if os.path.isfile(os.path.join(dev_dir, n))]
        for p in sorted(candidates, key=os.path.getmtime, reverse=True):
            text = read_vault_file(p)
            if text and text.strip():
                return text
        return ''
    return hostname, dict(meta=meta, interfaces=rd('interfaces.txt'),
        routing=rd('routing.txt'), routing_cfg=rd('routing_cfg.txt'),
        arp=rd('arp.txt'), nat=rd('nat.txt'), mac=rd('mac.txt'),
        vpn=rd('vpn.txt'), vpn_cfg=rd('vpn_cfg.txt'))

def get_scope_hosts(scope):
    """Dynamically parses the Ansible inventory to get all hostnames for a given scope."""
    if scope == 'GLOBAL':
        return []
    
    inv_path = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "..", "global_inventory", "dc_inventory_tree.yaml"))
    try:
        with open(inv_path, 'r') as f:
            inv = yaml.safe_load(f)
    except Exception:
        return []
        
    def extract_hosts(node, hosts_list):
        if isinstance(node, dict):
            if 'hosts' in node and node['hosts']:
                hosts_list.extend(node['hosts'].keys())
            if 'children' in node and node['children']:
                for child in node['children'].values():
                    if child:
                        extract_hosts(child, hosts_list)
                        
    hosts = []
    # Try global_dc -> scope
    try:
        extract_hosts(inv['all']['children']['global_dc']['children'].get(scope, {}), hosts)
    except Exception:
        pass
        
    # Also grab log servers
    try:
        extract_hosts(inv['all']['children']['log_servers']['children'].get(f'{scope}_log_servers', {}), hosts)
    except Exception:
        pass
        
    return [h.lower() for h in hosts]


def load_device_cache(scope='GLOBAL'):
    """Load per-device cache dirs using multithreading. Returns {hostname: {data}}."""
    scope_hosts = get_scope_hosts(scope)
    devices = {}
    if not os.path.isdir(CACHE_BASE):
        return devices
        
    tasks = []
    for hostname in os.listdir(CACHE_BASE):
        dev_dir = os.path.join(CACHE_BASE, hostname)
        if not os.path.isdir(dev_dir):
            continue
        if scope != 'GLOBAL' and hostname.lower() not in scope_hosts:
            continue
        tasks.append((dev_dir, hostname))
        
    if not tasks:
        return devices
        
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        futures = [executor.submit(_load_device, d, h) for d, h in tasks]
        for future in concurrent.futures.as_completed(futures):
            try:
                h, data = future.result()
                devices[h] = data
            except Exception:
                pass
    return devices


def _decrypt_single_cfg(hostname, filepath):
    return hostname, read_vault_file(filepath)

def load_offline_configs(scope='GLOBAL'):
    """Decrypt all offline .cfg backups using multithreading. Returns {hostname: plaintext}."""
    cfgs = {}
    if not os.path.isdir(BACKUPS_BASE):
        return cfgs
        
    tasks = []
    for site_dir_name in os.listdir(BACKUPS_BASE):
        site_path = os.path.join(BACKUPS_BASE, site_dir_name)
        if not os.path.isdir(site_path):
            continue
        if scope != 'GLOBAL' and site_dir_name.upper() != scope:
            continue
        for subdir in os.listdir(site_path):
            type_path = os.path.join(site_path, subdir)
            if not os.path.isdir(type_path):
                continue
            for fname in os.listdir(type_path):
                if fname.endswith('.cfg'):
                    hostname = fname[:-4]
                    tasks.append((hostname, os.path.join(type_path, fname)))
                    
    if not tasks:
        return cfgs
        
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        futures = [executor.submit(_decrypt_single_cfg, h, p) for h, p in tasks]
        for future in concurrent.futures.as_completed(futures):
            try:
                h, data = future.result()
                if data: cfgs[h] = data
            except Exception:
                pass
    return cfgs


def edge_router_dirs():
    """{router: backup dir} — the newest backup per router across the EDGE warehouse roots."""
    newest = {}
    for root in EDGE_ROOTS:
        if not os.path.isdir(root):
            continue
        for name in os.listdir(root):
            rdir = os.path.join(root, name)
            if not os.path.isdir(rdir):
                continue
            mtime = max((os.path.getmtime(os.path.join(rdir, f)) for f in os.listdir(rdir)), default=0)
            if name not in newest or mtime > newest[name][0]:
                newest[name] = (mtime, rdir)
    return {name: rdir for name, (_, rdir) in newest.items()}


def _load_single_edge(rdir, router):
    combined = ''
    for fname in sorted(os.listdir(rdir)):
        if fname.endswith('.txt'):
            try:
                content = read_vault_file(os.path.join(rdir, fname))
                if content:
                    combined += f'\n=== {fname} ===\n' + content
            except Exception:
                pass
    return router, combined

def load_edge_backups(scope='GLOBAL'):
    """Load EDGE router .txt backup files using multithreading."""
    edge = {}
    tasks = list(edge_router_dirs().items())
    if not tasks:
        return edge

    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        futures = [executor.submit(_load_single_edge, d, r) for r, d in tasks]
        for future in concurrent.futures.as_completed(futures):
            try:
                r, data = future.result()
                if data: edge[r] = data
            except Exception:
                pass
    return edge


def load_edge_registry():
    """Parse edge_routers.yaml → {ip: router_name} mapping for path stitching."""
    ip_map = {}
    if not os.path.isfile(EDGE_REG_FILE):
        return ip_map
    try:
        with open(EDGE_REG_FILE) as f:
            data = yaml.safe_load(f)
        if isinstance(data, dict):
            for site, routers in data.items():
                if not isinstance(routers, list):
                    continue
                for r in routers:
                    if isinstance(r, dict) and 'ip' in r and 'name' in r:
                        ip_map[r['ip']] = r['name']
    except Exception:
        pass
    return ip_map

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 2 — SEARCH ENGINES
# ═══════════════════════════════════════════════════════════════════════════════

def ip_word(ip):
    """Return regex pattern for whole-word IP match."""
    return re.compile(r'(?<!\d)' + re.escape(ip) + r'(?!\d)')


def search_interfaces(ip_str, devices):
    matches = []
    try:
        target = ipaddress.ip_address(ip_str)
    except ValueError:
        return matches

    pat = ip_word(ip_str)
    for hostname, d in devices.items():
        iface_text = d.get('interfaces', '')
        found = False
        
        # 1. Exact string match (e.g. looking up the exact IP assigned to the interface)
        for line in iface_text.splitlines():
            if pat.search(line):
                matches.append({'hostname': hostname, 'line': line.strip(),
                                 'type': 'interface', 'source': 'cache'})
                found = True
                
        # 2. Mathematical subnet match (target IP belongs to the interface's subnet)
        pattern = r'(?:ip address|set ip|ip:)\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})'
        for ip, mask in re.findall(pattern, iface_text, re.IGNORECASE):
            if ip == '0.0.0.0' or mask == '0.0.0.0': continue
            try:
                iface = ipaddress.IPv4Interface(f"{ip}/{mask}")
                if target in iface.network:
                    msg = f"Mathematical Match: {target} belongs to connected network {iface.network} (Int IP: {ip})"
                    if not any(m['hostname'] == hostname and 'Mathematical Match' in m['line'] for m in matches):
                        matches.append({'hostname': hostname, 'line': msg, 'type': 'interface', 'source': 'math'})
                        found = True
            except ValueError:
                pass

        # 3. IOS Brief format math match (assumes /24)
        if not found:
            for line in iface_text.splitlines():
                parts = re.split(r'\s+', line.strip())
                if len(parts) >= 6 and parts[2] in ['YES', 'NO'] and parts[1] != 'unassigned':
                    ip = parts[1]
                    if ip == '0.0.0.0': continue
                    try:
                        net = ipaddress.ip_network(f"{ip}/24", strict=False)
                        if target in net:
                            msg = f"Mathematical Match: {target} belongs to connected network {net} (Brief IP: {ip})"
                            if not any(m['hostname'] == hostname and 'Mathematical Match' in m['line'] for m in matches):
                                matches.append({'hostname': hostname, 'line': msg, 'type': 'interface', 'source': 'math'})
                    except ValueError:
                        pass

    return matches


def search_edge_interfaces(ip_str):
    """
    Search ALL EDGE router running_config.txt backups for:
      - 'ip address X.X.X.X'  (interface ownership)
      - 'standby N ip X.X.X.X' (HSRP/VRRP virtual IP ownership)
    Auto-extracts BGP, VRF, and route context from matched config.
    Returns matches with display_group='edge_gateway' — rendered separately
    below DC routing intelligence, not mixed in with firewall findings.
    """
    import glob as _glob
    matches = []
    edge_dirs = edge_router_dirs()
    if not edge_dirs:
        return matches

    ip_esc    = re.escape(ip_str)
    pat_iface = re.compile(r'\bip\s+address\s+' + ip_esc + r'\b', re.I)
    pat_hsrp  = re.compile(r'\bstandby\b.*\bip\s+' + ip_esc + r'\b', re.I)
    pat_vrrp  = re.compile(r'\bvrrp\b.*\bip\s+' + ip_esc + r'\b', re.I)
    pat_anyip = ip_word(ip_str)

    cfg_files = sorted(p for d in edge_dirs.values() for p in _glob.glob(os.path.join(d, '*_running_config.txt')))
    for cfg_file in cfg_files:
        edge_name = os.path.basename(os.path.dirname(cfg_file))
        try:
            txt = read_vault_file(cfg_file)
            if not txt: continue
        except Exception:
            continue

        found_type = None
        found_line = None
        for line in txt.splitlines():
            ls = line.strip()
            if not ls or not pat_anyip.search(ls):
                continue
            if pat_iface.search(ls):
                found_type, found_line = 'EDGE INTERFACE', ls
                break
            elif (pat_hsrp.search(ls) or pat_vrrp.search(ls)) and not found_type:
                found_type, found_line = 'EDGE HSRP/VRRP VIP', ls

        if not found_type:
            continue

        # ── Auto-extract context from this EDGE router config ────────────────
        ctx = {}

        # BGP neighbors (name + AS)
        bgp = []
        for ln in txt.splitlines():
            ls = ln.strip()
            if ls.startswith('neighbor ') and 'remote-as' in ls:
                bgp.append(ls)
        ctx['bgp_neighbors'] = bgp[:6]

        # VRFs defined on this router
        vrfs = re.findall(r'ip\s+vrf\s+(\S+)', txt, re.I)
        vrfs += re.findall(r'vrf\s+definition\s+(\S+)', txt, re.I)
        ctx['vrfs'] = list(dict.fromkeys(vrfs))[:8]  # unique, keep order

        # Static routes using ip_str as next-hop
        nhop_routes = [ln.strip() for ln in txt.splitlines()
                       if re.search(r'\bip\s+route\b', ln, re.I)
                       and ip_str in ln]
        ctx['nexthop_routes'] = nhop_routes[:5]

        # HSRP standby group details (all standby lines for this VIP)
        standby_lines = [ln.strip() for ln in txt.splitlines()
                         if 'standby' in ln.lower() and ip_str in ln]
        ctx['standby_lines'] = standby_lines[:3]

        # Interface that owns this IP (find parent interface block)
        iface_owner = ''
        lines_list = txt.splitlines()
        for i, ln in enumerate(lines_list):
            if ip_str in ln and ('ip address' in ln.lower() or 'standby' in ln.lower()):
                # Walk back to find interface name
                for j in range(i, -1, -1):
                    if lines_list[j].strip().startswith('interface '):
                        iface_owner = lines_list[j].strip()
                        break
                break
        ctx['interface'] = iface_owner

        matches.append({
            'hostname'      : edge_name,
            'line'          : found_line,
            'type'          : 'interface',
            'source'        : 'edge_backup',
            'edge_router'    : True,
            'label'         : found_type,
            'icon'          : '🌐' if found_type == 'EDGE INTERFACE' else '🔁',
            'display_group' : 'edge_gateway',   # render in separate section
            'edge_context'   : ctx,
        })

    return matches


def search_arp(ip_str, devices):
    matches = []
    pat = ip_word(ip_str)
    for hostname, d in devices.items():
        for line in d['arp'].splitlines():
            if pat.search(line):
                matches.append({'hostname': hostname, 'line': line.strip(),
                                 'type': 'arp', 'source': 'cache'})
    return matches


def search_nat(ip_str, devices):
    matches = []
    pat = ip_word(ip_str)
    for hostname, d in devices.items():
        for line in d['nat'].splitlines():
            if pat.search(line):
                matches.append({'hostname': hostname, 'line': line.strip(),
                                 'type': 'nat', 'source': 'cache'})
    # Range-aware: the literal match above misses an address that is merely INSIDE a pool / VIP range.
    fleet = _fleet() if locator_core is not None else None
    if fleet is not None and re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ip_str or ''):
        try:
            for host, rec, side in fleet.nat_hits(ip_str, 'GLOBAL'):
                if host not in devices:
                    continue
                where = 'translated address' if side == 'g' else 'real address'
                matches.append({'hostname': host, 'type': 'nat', 'source': 'nat-range', 'nat_side': side,
                                'line': f'[{where}] ' + locator_core.natp.describe_nat(rec)})
        except Exception:
            pass
    return matches


def normalize_mac(mac_str):
    """Normalize MAC address to compact lowercase (e.g. 001122aabbcc)."""
    return re.sub(r'[^a-fA-F0-9]', '', mac_str).lower()

def search_layer2_switchports(arp_results, devices):
    """Trace ARP IPs to physical switchports using the mac address table."""
    matches = []
    for arp in arp_results:
        line = arp['line']
        mac_m = re.search(
            r'([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|'
            r'[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-]'
            r'[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})',
            line
        )
        if not mac_m:
            continue
            
        target_mac = normalize_mac(mac_m.group(1))
        
        for hostname, d in devices.items():
            mac_text = d.get('mac', '')
            if not mac_text:
                continue
                
            for mac_line in mac_text.splitlines():
                if 'STATIC' in mac_line and 'CPU' in mac_line:
                    continue
                line_mac_norm = normalize_mac(mac_line)
                if target_mac and target_mac in line_mac_norm:
                    matches.append({'hostname': hostname, 'line': f"MAC {mac_m.group(1)} found on switchport: {mac_line.strip()}",
                                     'type': 'layer2', 'source': 'cache'})
    return matches


def search_routing(ip_str, devices):
    """
    Returns (specific_routes, default_routes, gateway_devices).
    specific = routes with prefix > 0 that contain target IP.
    default  = 0.0.0.0/0 routes (noise, always collapsed).
    gateway  = devices where this IP is used as a next-hop.
    """
    try:
        target = ipaddress.ip_address(ip_str)
    except ValueError:
        return [], [], []

    specific, defaults, gateways = [], [], []
    pat = ip_word(ip_str)
    
    lpm = LabRoutingEngine() if LabRoutingEngine else None

    for hostname, d in devices.items():
        routing_text = d.get('routing', '')
        if not routing_text:
            continue
            
        # 1. Gateway role check
        for line in routing_text.splitlines():
            ls = line.strip()
            if not ls: continue
            if re.search(r'\bvia\s+' + re.escape(ip_str), ls, re.I):
                gateways.append({'hostname': hostname, 'line': ls,
                                  'type': 'routing_gateway', 'source': 'cache'})
        
        # 2. Smart LPM Subnet Math (if available)
        math_match = False
        if lpm:
            vendor = d.get('meta', {}).get('vendor', '').lower()
            fmts = []
            if 'asa' in vendor: fmts = ['cisco_asa']
            elif 'forti' in vendor: fmts = ['fortinet']
            elif 'ios' in vendor: fmts = ['cisco_ios']
            elif 'juniper' in vendor or 'srx' in vendor: fmts = ['juniper']
            else: fmts = ['juniper', 'cisco_ios', 'cisco_asa', 'fortinet']
            
            for fmt in fmts:
                routes = lpm.parse_table(fmt, routing_text)
                
                # Gap D: Also parse the offline configuration for static routes!
                routing_cfg_text = d.get('routing_cfg', '')
                if routing_cfg_text:
                    config_routes = lpm.parse_config(fmt, routing_cfg_text)
                    routes.extend(config_routes)
                    
                if routes:
                    winner = lpm.find_winner(ip_str, routes)
                    if winner:
                        entry = {
                            'hostname': hostname, 
                            'line': winner.get('raw', winner['cidr']),
                            'type': 'routing', 
                            'source': 'cache',
                            'prefix_length': winner['prefix_len'],
                            'network': winner['cidr']
                        }
                        if winner['prefix_len'] == 0:
                            defaults.append(entry)
                        else:
                            specific.append(entry)
                        math_match = True
                    # Stop after the first format that yields valid routes
                    break
                    
        # 3. Fallback to Regex if LPM engine failed or unavailable
        if not math_match:
            for line in routing_text.splitlines():
                ls = line.strip()
                if not ls: continue
                nm = re.search(r'(\d+\.\d+\.\d+\.\d+)/(\d+)', ls)
                if nm:
                    try:
                        net = ipaddress.ip_network(f"{nm.group(1)}/{nm.group(2)}", strict=False)
                        if target in net:
                            entry = {'hostname': hostname, 'line': ls,
                                      'type': 'routing', 'source': 'cache',
                                      'prefix_length': int(nm.group(2)),
                                      'network': str(net)}
                            if int(nm.group(2)) == 0:
                                defaults.append(entry)
                            else:
                                specific.append(entry)
                    except ValueError:
                        pass

    return specific, defaults, gateways

# ── VPN Triple-Check Engines ──────────────────────────────────────────────────

def search_vpn_pools(ip_str, devices):
    matches = []
    if not locator_core:
        return matches
    try:
        target = ipaddress.ip_address(ip_str)
        target_int = int(target)
    except ValueError:
        return matches

    for hostname, d in devices.items():
        text = d.get('vpn_cfg', '') + '\n' + d.get('vpn', '')
        if not text:
            continue
        vendor = d.get('meta', {}).get('vendor', 'unknown').lower()
        pools = locator_core.normalize_pools(locator_core.parse_pools(vendor, text))
        for p in pools:
            try:
                if p.get('start_int', 0) <= target_int <= p.get('end_int', 0):
                    pool_desc = f"{p['start']}-{p['end']}" if 'start' in p else f"{p.get('network')}/{p.get('plen')}"
                    matches.append({'hostname': hostname, 'line': f"VPN Pool: {p['name']} ({pool_desc})", 'type': 'vpn_pool', 'source': 'cache'})
            except Exception:
                pass
    return matches

def vpn_pass1_live_sa(ip_str, devices):
    """Pass 1: Live IPsec SA from cache vpn.txt + vpn_cfg.txt."""
    pat = ip_word(ip_str)
    matches = {}
    for hostname, d in devices.items():
        text = d['vpn'] + '\n' + d['vpn_cfg']
        if not pat.search(text):
            continue
        ctx = []
        for line in text.splitlines():
            if pat.search(line):
                ctx.append(line.strip())
        matches[hostname] = {'has_live_sa': True, 'live_ctx': ctx[:5]}
    return matches


def vpn_pass2_static_config(ip_str, offline_cfgs):
    """Pass 2: VTI blocks + crypto-map peers + SUBNET MATH via specialized parsers."""
    pat = ip_word(ip_str)
    matches = {}
    for hostname, text in offline_cfgs.items():
        if not text:
            continue
            
        has_static = False
        vti_blocks, crypto_peers = [], []
        
        # 1. Math-based Deep Parser (Smart VPN Subnet Matching)
        deep_math_found = False
        if ASAVPNParser:
            try:
                parser = ASAVPNParser(text, ip_str)
                m_asa = parser.find_vpn_matches()
                for m in m_asa:
                    deep_math_found = True
                    has_static = True
                    peer_str = m.get('peer', 'Unknown')
                    subnet_str = m.get('matched_subnet', 'Unknown')
                    map_str = m.get('map_name', 'Unknown')
                    crypto_peers.append(f"{peer_str} (via {map_str} matching {subnet_str})")
                    if 'raw_block' in m and m['raw_block'] not in vti_blocks:
                        vti_blocks.append(m['raw_block'])
            except Exception:
                pass
                
        if FortinetVPNParser:
            try:
                parser = FortinetVPNParser(text, ip_str)
                m_fgt = parser.find_vpn_matches()
                for m in m_fgt:
                    deep_math_found = True
                    has_static = True
                    peer_str = m.get('peer', 'Unknown')
                    subnet_str = m.get('matched_subnet', 'Unknown')
                    map_str = m.get('map_name', 'Unknown')
                    crypto_peers.append(f"{peer_str} (via {map_str} matching {subnet_str})")
                    if 'raw_block' in m and m['raw_block'] not in vti_blocks:
                        vti_blocks.append(m['raw_block'])
            except Exception:
                pass
                
        # 2. Fallback to Regex-based exact match if math didn't find anything
        if pat.search(text):
            lines = text.splitlines()
            in_vti, vti_buf = False, []
            for line in lines:
                ls = line.strip()
                if re.match(r'interface Tunnel', ls, re.I):
                    in_vti, vti_buf = True, [ls]
                    continue
                if in_vti:
                    if ls.startswith('!'):
                        if pat.search('\n'.join(vti_buf)):
                            vti_blocks.append('\n'.join(vti_buf))
                            has_static = True
                        in_vti, vti_buf = False, []
                    else:
                        vti_buf.append(ls)
                
                # Regex peer checks
                if not deep_math_found:
                    if re.search(r'(set peer|tunnel destination)\s+' + re.escape(ip_str), ls, re.I):
                        if ls not in crypto_peers:
                            crypto_peers.append(ls)
                            has_static = True
                    if re.search(r'crypto map\s+\S+\s+\d+\s+set peer\s+' + re.escape(ip_str), ls, re.I):
                        if ls not in crypto_peers:
                            crypto_peers.append(ls)
                            has_static = True
                    if pat.search(ls) and any(k in ls.lower() for k in
                            ['remote-ip','set peer','gateway','dst-addr','dstaddr',
                             'tunnel destination','set remote-gw','remote-gw']):
                        if ls not in crypto_peers:
                            crypto_peers.append(ls)
                            has_static = True

        if has_static:
            matches[hostname] = {'has_static_config': True,
                                  'vti_blocks': vti_blocks,
                                  'crypto_peers': crypto_peers}
    return matches


def _object_names_for_ip(text, pat):
    """Names of ASA object / FortiGate address-or-vip blocks whose body contains the IP."""
    names, current = set(), None
    for raw in text.splitlines():
        ls = raw.strip()
        m = re.match(r'object(?:-group)?\s+network\s+(\S+)', ls, re.I) or \
            re.match(r'edit\s+"?([^"\s]+)"?\s*$', ls, re.I)
        if m:
            current = None if m.group(1).isdigit() else m.group(1)
            continue
        if re.match(r'(next|end|exit)$', ls, re.I):
            current = None
        elif current and pat.search(ls):
            names.add(current)
    return names


def vpn_pass3_acl_policy(ip_str, offline_cfgs):
    """
    Pass 3: ACL / object-group / Fortinet policy references in .cfg.
    These are traffic selectors — what subnets are SUPPOSED to use the tunnel.
    """
    pat = ip_word(ip_str)
    matches = {}
    for hostname, text in offline_cfgs.items():
        if not text or not pat.search(text):
            continue
        hits = []
        for line in text.splitlines():
            ls = line.strip()
            if not pat.search(ls):
                continue
            # Skip VPN config lines already caught in Pass 2
            if any(k in ls.lower() for k in ['crypto map','set peer','tunnel destination',
                                               'interface tunnel','remote-ip']):
                continue
            # Classify
            if re.match(r'access-list', ls, re.I) or re.search(r'\b(permit|deny|match)\b.*' + re.escape(ip_str), ls, re.I):
                tag = 'ACL'
            elif re.match(r'object\s+network|object-group\s+network', ls, re.I) or re.search(r'\b(network-object|host)\b.*' + re.escape(ip_str), ls, re.I):
                tag = 'OBJECT'
            elif 'nat' in ls.lower():
                tag = 'NAT-POLICY'
            elif re.match(r'route-map|prefix-list|ip prefix-list', ls, re.I):
                tag = 'ROUTE-POLICY'
            elif re.match(r'edit\s+\d+|config firewall', ls, re.I) or re.search(r'\bset\s+(subnet|ip|dstip|srcip|member|address)\b.*' + re.escape(ip_str), ls, re.I):
                tag = 'FIREWALL-POLICY'
            elif re.search(r'neighbor\s+' + re.escape(ip_str), ls, re.I):
                tag = 'BGP-NEIGHBOR'
            elif re.search(r'(ip\s+route|routing-options\s+static\s+route)\b', ls, re.I):
                tag = 'STATIC-ROUTE'
            else:
                tag = 'CONFIG-REF'
            hits.append({'tag': tag, 'line': ls})
        for name in sorted(_object_names_for_ip(text, pat)):
            name_pat = re.compile(r'(?<![\w.-])' + re.escape(name) + r'(?![\w.-])')
            for line in text.splitlines():
                ls = line.strip()
                if re.match(r'(object|edit)\b', ls, re.I) or pat.search(ls) or not name_pat.search(ls):
                    continue
                hits.append({'tag': 'VIA-OBJECT', 'line': f"[{name}] {ls}"})
        if hits:
            matches[hostname] = {'has_acl_policy': True, 'hits': hits}
    return matches


def _policy_pass(ip_str, devices, offline_cfgs, mode):
    pass3 = {}
    acl_pat = re.compile(
        r'(access-list|ip access-group|permit|deny|policy-map|class-map|'
        r'match|set|route-map|prefix-list|security-zone|address-book|'
        r'service-policy|inspect|nat)',
        re.I
    )
    for hostname, d in devices.items():
        cfg_text = d.get('routing_cfg', '')
        if not cfg_text:
            continue
        hits = []
        for line in cfg_text.splitlines():
            if ip_str in line and acl_pat.search(line):
                tag = 'ACL' if 'access' in line.lower() else \
                      'NAT' if 'nat' in line.lower() else \
                      'PFX' if 'prefix' in line.lower() else \
                      'RMAP' if 'route-map' in line.lower() else 'POL'
                hits.append({'tag': tag, 'line': line.strip()})
        if hits:
            pass3[hostname] = {'hits': hits}
    if mode == 'DEEP':
        for h, data in vpn_pass3_acl_policy(ip_str, offline_cfgs).items():
            if h not in pass3:
                pass3[h] = data
            else:
                pass3[h]['hits'].extend(data.get('hits', []))
    return pass3


def search_edge(ip_str, edge_data):
    """Search EDGE router backup .txt files."""
    pat = ip_word(ip_str)
    matches = []
    for router, text in edge_data.items():
        if pat.search(text):
            ctx = [l.strip() for l in text.splitlines() if pat.search(l)]
            matches.append({'hostname': router, 'type': 'edge',
                             'source': 'edge_backup', 'context': ctx[:6]})
    return matches

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 3 — EDGE PATH STITCHER
# ═══════════════════════════════════════════════════════════════════════════════

def stitch_edge_path(specific_routes, target_ip, edge_data, edge_registry):
    """
    For each specific route, check if next-hop is an EDGE router.
    If yes, search that router's backup for the target IP (or use LPM to find matching subnet routes).
    Returns list of stitched path findings.
    """
    stitched = []
    pat_via  = re.compile(r'via\s+([\d\.]+)', re.I)
    pat_ip   = ip_word(target_ip)
    
    lpm = LabRoutingEngine() if LabRoutingEngine else None

    for route in specific_routes:
        m = pat_via.search(route.get('line', ''))
        if not m:
            continue
        next_hop = m.group(1)
        
        router_name = edge_registry.get(next_hop)
        
        if not router_name:
            # Not in registry. Search edge_data for ownership of this IP (interface or VIP)
            pat_own = re.compile(r'\b(?:ip\s+address|standby\b.*\bip|vrrp\b.*\bip)\s+' + re.escape(next_hop) + r'\b', re.I)
            for rname, text in edge_data.items():
                if pat_own.search(text):
                    router_name = rname
                    break
                    
        if not router_name or router_name not in edge_data:
            continue
            
        edge_text = edge_data[router_name]
        
        # 1. Try to find a subnet route using LPM engine
        winner = None
        if lpm:
            # We assume EDGE routers use cisco_ios syntax in their routing table backups
            routes = lpm.parse_table('cisco_ios', edge_text)
            winner = lpm.find_winner(target_ip, routes)
            
        if winner:
            ctx = [winner['raw']]
            stitched.append({
                'firewall'    : route['hostname'],
                'edge_router'  : router_name,
                'edge_ip'      : next_hop,
                'fw_route'    : route['line'],
                'edge_context' : ctx,
                'type'        : 'edge_stitched',
            })
        else:
            # 2. Fallback to exact string match if LPM didn't find anything
            if pat_ip.search(edge_text):
                ctx = [l.strip() for l in edge_text.splitlines() if pat_ip.search(l)]
                stitched.append({
                    'firewall'    : route['hostname'],
                    'edge_router'  : router_name,
                    'edge_ip'      : next_hop,
                    'fw_route'    : route['line'],
                    'edge_context' : ctx[:6],
                    'type'        : 'edge_stitched',
                })

    return stitched

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 4 — NAT CHAIN
# ═══════════════════════════════════════════════════════════════════════════════

def search_sessions(ip_str):
    """Live session / translation rows (FortiGate, ASA, IOS, Junos) that mention the IP."""
    fleet = _fleet() if locator_core is not None else None
    if fleet is None or os.environ.get('LAB_ANSIBLE_LOCATOR_NO_CONN') or \
            not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ip_str or ''):
        return []
    try:
        return fleet.sessions_for(ip_str, 'GLOBAL')
    except Exception:
        return []


def extract_nat_partner(ip_str, nat_matches, devices):
    """
    If target IP appears in NAT, extract the translated/partner IP
    and return it for auto-chaining.
    """
    pat = ip_word(ip_str)
    pat_ip4 = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3})')
    partners = set()
    for m in nat_matches:
        line = m.get('line', '')
        if m.get('source') == 'nat-range' and ('NAT pool "' in line or 'dynamic NAT "' in line):
            continue   # a pool is a whole range, not a one-to-one partner
        all_ips = pat_ip4.findall(line)
        for found_ip in all_ips:
            if found_ip != ip_str:
                partners.add(found_ip)
    return list(partners)

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 5 — VPN CONFIDENCE MATRIX
# ═══════════════════════════════════════════════════════════════════════════════

def build_vpn_confidence(pass1, pass2, pass3):
    """
    Merge three VPN passes per hostname into a single confidence-scored finding.
    Returns list of scored VPN items.
    """
    all_hosts = set(pass1) | set(pass2) | set(pass3)
    findings  = []

    for hostname in all_hosts:
        has_live   = hostname in pass1
        has_static = hostname in pass2
        has_acl    = hostname in pass3

        # Score & label from confidence matrix
        if   has_live and has_static and has_acl:
            score, conf, alert = 97, 'FULLY CONFIRMED', None
        elif has_live and has_static:
            score, conf, alert = 90, 'LIVE + CONFIG', None
        elif has_static and has_acl and not has_live:
            score, conf, alert = 78, 'CONFIGURED — SA UNVERIFIED', 'Matching SA not corroborated by cached data'
        elif has_live and not has_static:
            score, conf, alert = 70, 'LIVE ONLY (static config not found)', None
        elif has_static and not has_acl and not has_live:
            score, conf, alert = 55, 'STATIC VPN PEER', None
        elif has_acl and not has_static and not has_live:
            score, conf, alert = 40, 'ACL REFERENCE ONLY', None
        else:
            score, conf, alert = 35, 'PARTIAL MATCH', None

        # Build detail lines for drill-down
        detail = []
        if has_live:
            detail.append(f"  {GR}✅ Live SA confirmed{R}")
            for ctx in pass1[hostname].get('live_ctx', [])[:3]:
                detail.append(f"     {GY}{ctx}{R}")
        else:
            detail.append(f"  {RD}❌ No active IPsec SA in cache{R}")

        if has_static:
            detail.append(f"  {GR}✅ Static config found (offline .cfg){R}")
            for vti in pass2[hostname].get('vti_blocks', [])[:1]:
                detail.append(f"     {BL}VTI: {vti.splitlines()[0]}{R}")
            for cp in pass2[hostname].get('crypto_peers', [])[:2]:
                detail.append(f"     {BL}Peer: {cp}{R}")
        else:
            detail.append(f"  {YL}⚠  No static VPN config in offline backups{R}")

        if has_acl:
            detail.append(f"  {GR}✅ ACL/Policy traffic selector found{R}")
            for hit in pass3[hostname].get('hits', [])[:3]:
                detail.append(f"     {YL}[{hit['tag']}] {hit['line']}{R}")
        else:
            detail.append(f"  {GY}   No ACL/policy reference in config{R}")

        findings.append({
            'hostname'     : hostname,
            'type'         : 'vpn',
            'score'        : score,
            'confidence'   : conf,
            'alert'        : alert,
            'has_live'     : has_live,
            'has_static'   : has_static,
            'has_acl'      : has_acl,
            'detail'       : detail,
            'label'        : f'VPN — {conf}',
            'icon'         : '🔒',
            'source'       : 'triple-check',
        })
    return findings

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 6 — IP CLASSIFIER
# ═══════════════════════════════════════════════════════════════════════════════

def classify_ip(results, intent='full'):
    """
    Read the pattern of findings and return (classification, description, weight_lens).
    weight_lens tells the renderer which data types to boost.
    Intent overrides the lens when the user has a specific goal.
    """
    has_iface   = bool(results['interface'])
    has_vpn     = bool(results['vpn_findings'])
    n_specific  = len(results['routing_specific'])
    n_gateways  = len(results['routing_gateway'])
    has_arp     = bool(results['arp'])
    has_nat     = bool(results['nat'])
    has_edge     = bool(results['edge'])
    has_stitch  = bool(results['edge_stitched'])

    # Intent-driven lens override
    if intent == 'locate_ip':
        if has_iface:
            return 'INTERNAL_DEVICE', 'IP is assigned to a device interface', 'interface'
        if has_vpn:
            return 'VPN_ENDPOINT', 'IP is a VPN peer / tunnel endpoint', 'vpn'
        if any(m.get('nat_side') == 'g' for m in results['nat']):
            return 'NAT_ADDRESS', 'IP is inside a firewall NAT pool / VIP range (translated address)', 'nat'
        if has_arp:
            return 'INTERNAL_DEVICE', 'IP found in ARP table (L2 reachable)', 'interface'
        if has_edge:
            return 'EDGE_GATEWAY', 'IP owned by EDGE infrastructure router', 'edge'
        if n_specific > 0 or n_gateways > 0:
            return 'ROUTED_ONLY', 'IP is known by route only (not directly connected)', 'routing'
        return 'UNKNOWN_EXTERNAL', 'IP not found on any device interface', 'all'

    if intent == 'locate_subnet':
        if n_specific > 0:
            if has_stitch:
                return 'KNOWN_EXTERNAL_TRACED', \
                       f'Subnet has specific routes ({n_specific} devices) + EDGE path traced', 'routing'
            return 'KNOWN_EXTERNAL', \
                   f'Subnet has specific routes on {n_specific} device(s)', 'routing'
        if n_gateways >= 1:
            return 'GATEWAY_IP', f'IP is a next-hop for {n_gateways} devices', 'routing'
        return 'UNKNOWN_EXTERNAL', 'No routing intelligence found for this subnet', 'routing'

    if intent == 'policy':
        if has_nat:
            return 'NAT_ADDRESS', 'IP appears in active NAT translations', 'nat'
        if results.get('pass3_acl'):
            return 'KNOWN_EXTERNAL', 'IP referenced in ACL/policy rules', 'all'
        return 'UNKNOWN_EXTERNAL', 'No policy/ACL references found', 'all'

    # Full forensics — original logic
    if has_iface:
        return 'INTERNAL_DEVICE', 'IP is assigned to a device interface', 'interface'

    if has_vpn:
        return 'VPN_ENDPOINT', 'IP is a VPN peer / tunnel endpoint', 'vpn'

    if n_gateways >= 3:
        return 'GATEWAY_IP', f'IP is a next-hop for {n_gateways} devices', 'routing'

    if n_specific > 0 and n_specific <= 8:
        if has_stitch:
            return 'KNOWN_EXTERNAL_TRACED', \
                   f'IP has specific routes ({n_specific} devices) + EDGE path traced', 'routing'
        return 'KNOWN_EXTERNAL', \
               f'IP has specific routes on {n_specific} device(s)', 'routing'

    if n_specific > 8:
        return 'ANYCAST_OR_SUBNET', \
               f'IP known to {n_specific} devices with specific routes', 'routing'

    if has_nat:
        return 'NAT_ADDRESS', 'IP appears in active NAT translations', 'nat'

    if has_edge:
        return 'EDGE_REFERENCED', 'IP found in EDGE router backups only', 'edge'

    return 'UNKNOWN_EXTERNAL', 'No specific routing intelligence found', 'all'

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 7 — PRIORITY SCORER
# ═══════════════════════════════════════════════════════════════════════════════

def score_all_findings(results, total_devices, classification, lens='all', intent='full'):
    """
    Score every finding. Returns sorted list high→low.
    Tier: HIGH ≥ 60, MED 30-59, LOW <30.
    lens overrides boost: 'routing'|'vpn'|'nat'|'interface'|'edge'|'all'
    intent adjusts weights: 'locate_ip' boosts iface/arp, 'locate_subnet' boosts routing, etc.
    """
    scored = []

    # Intent-based score modifiers
    iface_boost = 10 if intent == 'locate_ip' else 0
    routing_boost = 15 if intent == 'locate_subnet' else 0
    vpn_boost = 10 if intent == 'locate_ip' else (-20 if intent == 'locate_subnet' else 0)
    policy_boost = 15 if intent == 'policy' else 0

    # ── Interface ────────────────────────────────────────────────────────────
    for m in results['interface']:
        line = m.get('line', '')
        is_math_match = 'Mathematical Match' in line
        is_connected_route = 'Subnet Owner (Connected)' in line
        
        if is_math_match or is_connected_route:
            s = 70 + iface_boost
            if intent == 'locate_subnet':
                s = 65
            s = min(100, s)
            scored.append({**m, 'score': s, 'label': 'SUBNET OWNERSHIP',
                            'icon': '🖥 ', 'tier': 'MED'})
        else:
            s = 100 + iface_boost
            if lens in ('routing', 'nat', 'edge'): s = 85
            s = min(100, s)
            scored.append({**m, 'score': s, 'label': 'INTERFACE OWNERSHIP',
                            'icon': '🖥 ', 'tier': 'HIGH'})


    # ── VPN — use pre-built confidence findings ───────────────────────────────
    for f in results['vpn_findings']:
        s = f['score'] + vpn_boost
        if lens == 'vpn':    s = min(100, s + 5)
        if lens == 'routing': s = max(30, s - 10)
        s = max(0, min(100, s))
        f['score'] = s
        f['tier']  = 'HIGH' if s >= 60 else 'MED'
        scored.append(f)

    # ── VPN Pools ─────────────────────────────────────────────────────────────
    for m in results.get('vpn_pools', []):
        scored.append({**m, 'score': min(100, 80 + vpn_boost), 'label': 'VPN POOL',
                        'icon': '🏊', 'tier': 'HIGH'})

    # ── Routing — specific routes, grouped by prefix length ──────────────────
    by_prefix = defaultdict(list)
    for m in results['routing_specific']:
        by_prefix[m['prefix_length']].append(m)

    for pfx in sorted(by_prefix.keys(), reverse=True):
        group  = by_prefix[pfx]
        rarity = 1.0 - len(group) / max(total_devices, 1)
        spec   = pfx / 32.0
        s      = int((rarity * 0.5 + spec * 0.5) * 80)
        s      = max(s, 15) + routing_boost
        if lens in ('routing', 'all'): s = min(100, s + 5)
        s = min(100, s)
        for m in group:
            tier = 'HIGH' if s >= 60 else 'MED' if s >= 30 else 'LOW'
            scored.append({**m, 'score': s,
                            'label': f'SPECIFIC ROUTE /{pfx}',
                            'icon': '🗺 ', 'tier': tier})

    # ── EDGE Stitched path ────────────────────────────────────────────────────
    for st in results['edge_stitched']:
        s = 82
        if lens == 'routing': s = 88
        scored.append({**st, 'score': s,
                        'label': f"EDGE PATH TRACE: {st['firewall']} → {st['edge_router']}",
                        'icon': '🌐', 'tier': 'HIGH',
                        'hostname': st['edge_router'],
                        'line': st['fw_route']})

    # ── ARP ──────────────────────────────────────────────────────────────────
    for m in results['arp']:
        scored.append({**m, 'score': 72, 'label': 'ARP / LAYER-2',
                        'icon': '🔗', 'tier': 'HIGH'})

    # ── Layer 2 Switchports ──────────────────────────────────────────────────
    for m in results.get('layer2', []):
        scored.append({**m, 'score': 85, 'label': 'PHYSICAL SWITCHPORT',
                        'icon': '🔌', 'tier': 'HIGH'})

    # ── NAT ──────────────────────────────────────────────────────────────────
    for m in results['nat']:
        s = 68 if lens != 'nat' else 80
        if m.get('nat_side') == 'g':
            s = 90
        s = min(100, s + policy_boost)
        scored.append({**m, 'score': s, 'label': 'NAT TRANSLATION',
                        'icon': '↔ ', 'tier': 'HIGH'})

    # ── EDGE (plain) ───────────────────────────────────────────────────────────
    for m in results['edge']:
        # Don't double-show if already in stitched
        edge_hosts_stitched = {s['edge_router'] for s in results['edge_stitched']}
        if m['hostname'] in edge_hosts_stitched:
            continue
        s = 55 if lens != 'edge' else 75
        scored.append({**m, 'score': s, 'label': 'EDGE ROUTER REFERENCE',
                        'icon': '🌐', 'tier': 'MED' if s >= 30 else 'LOW'})

    # ── Gateway count ─────────────────────────────────────────────────────────
    n_gw = len(results['routing_gateway'])
    if n_gw > 0:
        s = 55 if n_gw < 10 else 30
        scored.append({'hostname': f'{n_gw} device(s) use this IP as next-hop',
                        'type': 'routing_gateway', 'score': s,
                        'label': 'GATEWAY / NEXT-HOP ROLE', 'icon': '🚦',
                        'tier': 'MED', 'line': '', 'source': 'cache',
                        'detail': [f"  {GY}{m['hostname']:40s} {m['line'][:55]}{R}"
                                   for m in results['routing_gateway'][:5]]})

    # ── NAT auto-chain ────────────────────────────────────────────────────────
    for partner_ip in results.get('nat_partners', []):
        scored.append({'hostname': partner_ip, 'type': 'nat_partner',
                        'score': 60,
                        'label': f'NAT PARTNER IP (auto-chained) → {partner_ip}',
                        'icon': '🔗', 'tier': 'HIGH',
                        'line': 'Run Deep search on this IP for full forensics',
                        'source': 'chained'})

    scored.sort(key=lambda x: x['score'], reverse=True)
    return scored

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 8 — SIGNAL RENDERER
# ═══════════════════════════════════════════════════════════════════════════════

VERDICT = {
    'INTERNAL_DEVICE'       : (GR,  '✅ INTERNAL DEVICE — IP lives on a local interface'),
    'VPN_ENDPOINT'          : (MG,  '🔒 REMOTE VPN ENDPOINT — reachable via encrypted tunnel'),
    'GATEWAY_IP'            : (CY,  '🚦 GATEWAY / NEXT-HOP — routes traffic for multiple devices'),
    'KNOWN_EXTERNAL'        : (YL,  '🌍 KNOWN EXTERNAL — specific routes; not on any interface'),
    'KNOWN_EXTERNAL_TRACED' : (GR,  '🌍 KNOWN EXTERNAL — FULLY TRACED through EDGE network path'),
    'ANYCAST_OR_SUBNET'     : (CY,  '🌐 ANYCAST / SUBNET — widely known across network'),
    'NAT_ADDRESS'           : (BL,  '↔  NAT ADDRESS — involved in active address translation'),
    'EDGE_REFERENCED'        : (CY,  '🌐 EDGE REFERENCED — found in EDGE router backups'),
    'EDGE_GATEWAY'           : (MG,  '🔁 EDGE GATEWAY — CE router / HSRP gateway device at this IP'),
    'ROUTED_ONLY'           : (YL,  '🛣  ROUTED ONLY — known by route, not directly connected'),
    'UNKNOWN_EXTERNAL'      : (RD,  '❓ UNKNOWN EXTERNAL — no specific intelligence found'),
}

def render_action_suggestions(classification, intent):
    if classification == 'ROUTED_ONLY':
        print(f"  {YL}Note: Use the appropriate option below to get more details on how this IP is routed.{R}")
    elif classification == 'UNKNOWN_EXTERNAL':
        print(f"  {GY}Note: Try global search if you're not finding it in this specific scope.{R}")

def _menu(results, fleet):
    def tag(key, name, count=None):
        return f"[{key}] {name}" + (f" ({count})" if count is not None else "")
    nat_rows, _, _ = _nat_rows(results)
    return (f"  {BD}Details{R}  {GY}press a key{R}\n"
            f"  {GY}{tag('N', 'NAT', len(nat_rows))}  "
            f"{tag('R', 'Routes', len(_collapse_ha_rows(results['routing_specific'], fleet)))}  "
            f"{tag('V', 'VPN', len(results['vpn_findings']))}  {tag('P', 'Policy')}{R}\n"
            f"  {GY}{tag('D', 'Defaults', len(_collapse_ha_rows(results['routing_default'], fleet)))}  "
            f"{tag('B', 'Route gaps', results['blackhole_count'])}  "
            f"{tag('O', 'EDGE', len(results['edge']) + len(results['edge_stitched']))}{R}\n"
            f"  {GY}[F] Source → destination flow  [W] Pinpoint  [A] All  [T] Topo  [M] Map  [C] Compare  [E] Export  [S] New search  [Q] Quit{R}")

# Verdicts where the locator pinned the address to a managed owner: the answer goes first.
OWNER_VERDICTS = {'INTERFACE_IP', 'NAT_VIP', 'NAT_POOL', 'SESSION_SEEN',
                  'VPN_POOL', 'VPN_PEER', 'VPN_REMOTE'} | (set(locator_core.CONNECTED_VERDICTS) if locator_core else set())


def _fleet():
    """Locator fleet (already built by pinpoint()). None when the core is unavailable."""
    if locator_core is None:
        return None
    try:
        return locator_core.get_fleet()
    except Exception:
        return None


def _owner_found(pin):
    return bool(pin and pin.get('owner') and pin.get('verdict') in OWNER_VERDICTS)


def _is_firewall_name(hostname):
    hl = hostname.lower()
    return any(x in hl for x in ('fw', 'asa', 'srx', 'bor', 'vpn'))


def _site_of(hostname, fleet):
    """Site from the locator inventory; name guess only for hosts the fleet doesn't know."""
    if fleet and fleet.dev.get(hostname, {}).get('site'):
        return str(fleet.dev[hostname]['site']).upper()
    hl = hostname.lower()
    for site in ('LAB_A', 'LAB_B', 'LAB_C', 'LAB_D', 'LAB_E'):
        if site.lower() in hl:
            return site
    return 'GLOBAL / OTHER'


def _ha_label(hostname, fleet):
    return fleet.ha_label(hostname) if fleet else hostname


def _collapse_ha_rows(items, fleet):
    """One row per HA pair and address: the same route or interface seen on both members (or in
    several cache files) is one fact, not several."""
    members = defaultdict(set)
    for it in items:
        if it.get('type') in ('routing', 'interface'):
            members[_ha_key(it.get('hostname', ''))].add(it.get('hostname', ''))
    out, seen = [], set()
    for it in items:
        itype = it.get('type')
        if itype not in ('routing', 'interface'):
            out.append(it)
            continue
        host = it.get('hostname', '')
        line = str(it.get('line', ''))
        if itype == 'interface':
            m = re.search(r'\d+\.\d+\.\d+\.\d+', line)
            what = m.group(0) if m else line
        else:
            what = (it.get('prefix_length'), it.get('network') or line)
        ha = _ha_key(host)
        key = (ha, itype, what)
        if key in seen:
            continue
        seen.add(key)
        out.append({**it, 'hostname': _primary_label(members[ha], fleet)})
    return out


def _ha_key(hostname):
    return locator_core.ha_key(hostname) if locator_core else hostname


def _primary_label(hosts, fleet):
    """Label an HA pair by its primary member (…-a / …-A / …-1), whichever line came first."""
    hosts = sorted(hosts, key=lambda h: (locator_core is not None and not locator_core.is_primary_name(h), h))
    return _ha_label(hosts[0], fleet)


def _nat_rows(results):
    """NAT translations as (ha_key, line) with one row per HA pair; management-access NAT is counted, not listed."""
    members, rows, seen, mgmt = defaultdict(set), [], set(), 0
    for m in results['nat']:
        host = m.get('hostname', '')
        line = str(m.get('line', '')).strip()
        if 'nlp_int_tap' in line:
            mgmt += 1
            continue
        ha = _ha_key(host)
        members[ha].add(host)
        key = (ha, re.sub(r'^\d+\s+', '', line))
        if key not in seen:
            seen.add(key)
            rows.append((ha, line))
    return rows, members, mgmt


def _print_nat(results, fleet):
    rows, members, mgmt = _nat_rows(results)
    print(f"\n  {BD}NAT TRANSLATIONS{R}  {GY}one row per HA pair{R}")
    if not rows:
        print(f"  {GY}None.{R}")
    for ha, line in rows:
        print(f"  {BL}↔ {_primary_label(members[ha], fleet)[:34]:<34}  {GY}{line[:70]}{R}")
    if mgmt:
        print(f"  {GY}{mgmt} management-access NAT entr{'y' if mgmt == 1 else 'ies'} (nlp_int_tap) not listed{R}")


def _print_sessions(results):
    sess = results.get('sessions') or []
    total = sum(f['total'] for f in sess)
    print(f"\n  {BD}CONNECTION TABLE{R}  {GY}{total} row(s) on {len(sess)} device(s) mention this IP{R}")
    if not sess:
        print(f"  {GY}None (no session data cached, or the IP has no live sessions).{R}")
    for f in sess:
        print(f"  {BL}{f['host'][:34]}{R}  {GY}{f['vendor']}, showing {len(f['rows'])} of {f['total']}{R}")
        for r in f['rows'][:10]:
            roles = '; '.join(a + (f' on {b}' if b else '') for a, b in r['roles'])
            print(f"    {GY}{r['line'][:110]}{R}  {YL}[{roles}]{R}")


def _route_ev(line):
    """'to' and 'via' from a raw route line (handles Juniper 'via st0.0' and Cisco)."""
    m_via = re.search(r'via\s+([^\s]+)', line)
    m_to = re.search(r'to\s+([\d.]+)', line)
    if m_via and m_to:
        return f"to {m_to.group(1)} via {m_via.group(1)}"
    if m_via:
        return f"via {m_via.group(1)}"
    if m_to:
        return f"to {m_to.group(1)}"
    return line[:35]


def _print_route_section(items, fleet, title, note):
    print(f"\n  {BD}{title}{R}  {GY}{note}{R}")
    if not items:
        print(f"  {GY}None.{R}")
        return
    sites = defaultdict(list)
    for it in items:
        sites[_site_of(it.get('hostname', ''), fleet)].append(it)
    for site in sorted(sites, key=lambda s: (s == 'GLOBAL / OTHER', s)):
        group = _collapse_ha_rows(sites[site], fleet)
        group.sort(key=lambda x: (not _is_firewall_name(x['hostname']), -int(x.get('prefix_length', 0))))
        print(f"\n  {GY}── {site} ({len(group)}) {'─'*50}{R}")
        for it in group:
            print(f"  {YL}{it['hostname'][:26]:<26}{R}  {CY}/{str(it.get('prefix_length', '?')):<3}{R}  "
                  f"{GY}{_route_ev(str(it.get('line', '')))[:38]}{R}")


def _print_finding_row(item):
    icon  = str(item.get('icon', '')).strip()
    itype = item.get('type', '')
    host  = str(item.get('hostname', ''))[:24]
    score = item.get('score', 0)
    alert = item.get('alert', '')

    # Special case for EDGE Gateway display group
    if item.get('display_group') == 'edge_gateway':
        icon  = str(item.get('icon', '🔁')).strip()
        label = item.get('label', 'EDGE GATEWAY')
        line  = item.get('line', '')
        print(f"  {MG}{icon} {BD}{host:<24}{R}  {MG}{label:<26}  {score:>3}  {GY}{line[:28]}{R}")
        ctx = item.get('edge_context', {})
        if ctx.get('interface'):
            print(f"  {GY}     Interface : {ctx['interface'][:65]}{R}")
        if ctx.get('standby_lines'):
            for sl in ctx['standby_lines']:
                print(f"  {GY}     HSRP     : {sl[:65]}{R}")
        if ctx.get('vrfs'):
            print(f"  {GY}     VRFs     : {', '.join(ctx['vrfs'][:6])}{R}")
        if ctx.get('bgp_neighbors'):
            print(f"  {GY}     BGP peers: {len(ctx['bgp_neighbors'])} neighbors{R}")
        return

    if itype == 'vpn':
        conf = item.get('confidence', '')
        ev   = ('SA '  if item.get('has_live')   else '--  ') + \
               ('CFG ' if item.get('has_static') else '--- ') + \
               ('ACL'  if item.get('has_acl')    else '---')
        sc   = GR if score >= 90 else YL if score >= 70 else RD
        atag = f"  {RD}<< {alert}{R}" if alert else ''
        print(f"  {sc}{icon} {host:<24}  {conf[:26]:<26}  {score:>3}  {GY}{ev}{R}{atag}")
    elif itype == 'routing':
        pfx  = item.get('prefix_length', '?')
        ev   = _route_ev(item.get('line', ''))
        print(f"  {YL}{icon} {host:<24}  {'ROUTE /'+str(pfx):<26}  {score:>3}  {GY}{ev[:35]}{R}")
    elif itype == 'interface':
        line  = item.get('line', '')
        src   = item.get('source', 'cache')
        label = item.get('label', 'INTERFACE OWNER')
        if 'Mathematical Match' in line:
            m = re.search(r'connected network ([\d\./]+)', line)
            ev = f"subnet {m.group(1)}" if m else line[:28]
        elif 'Subnet Owner (Connected)' in line:
            m = re.search(r'(\d+\.\d+\.\d+\.\d+/\d+)', line) or re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
            ev = f"connected {m.group(1)}" if m else line[:28]
        else:
            m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
            ev = m.group(1) if m else line[:28]
        col   = MG if src == 'edge_backup' else GR
        if label == 'SUBNET OWNERSHIP':
            col = CY
        print(f"  {col}{icon} {host:<24}  {label:<26}  {score:>3}  {col}{ev}{R}")
    elif itype == 'edge_stitched':
        fw  = str(item.get('firewall',''))
        edge = str(item.get('edge_router',''))
        next_hop = ''
        fw_rt = item.get('fw_route', '')
        m = re.search(r'via\s+([\d.]+)', fw_rt)
        if m: next_hop = f" ➔ {m.group(1)}"

        path_str = f"{fw} ➔ {edge}{next_hop}"
        print(f"  {GR}{icon} {host:<24}  {'TOPOLOGY PATH':<26}  {score:>3}  {GY}{path_str[:38]}{R}")
    elif itype == 'arp':
        print(f"  {BL}{icon} {host:<24}  {'ARP / L2':<26}  {score:>3}  {GY}{str(item.get('line',''))[:28]}{R}")
    elif itype == 'nat':
        print(f"  {BL}{icon} {host:<24}  {'NAT TRANSLATION':<26}  {score:>3}  {GY}{str(item.get('line',''))[:28]}{R}")
    elif itype == 'nat_partner':
        print(f"  {CY}{icon} {host:<24}  {'NAT PARTNER (chain)':<26}  {score:>3}  {GY}run Deep on this IP{R}")
    else:
        label = str(item.get('label', itype.upper()))[:24]
        print(f"  {WH}{icon} {host:<24}  {label:<26}  {score:>3}  {GY}{str(item.get('line',''))[:28]}{R}")


def render_report(ip_str, scored, classification, cls_desc, results, mode, elapsed,
                  intent='full', pin=None):
    W = 70
    total = results['total_devices']
    intent_label = INTENT_LABELS.get(intent, 'FULL FORENSICS')
    dev_summary  = results.get('device_summary', '')
    fleet = _fleet()

    results['pinpoint'] = pin

    print()
    print(f"{BD}{CY}+{'='*W}+{R}")
    hdr_plain = f"  LAB INTELLIGENCE: {ip_str}  |  {results['scope']}  |  {intent_label}  |  {mode}"
    hdr_color = f"  LAB INTELLIGENCE: {BD}{ip_str}{R}{CY}  |  {results['scope']}  |  {BD}{intent_label}{R}{CY}  |  {mode}"
    pad = W - len(hdr_plain) + 1
    print(f"{CY}|{R}{hdr_color}{' '*max(pad,0)}{CY}|{R}")
    print(f"{BD}{CY}+{'='*W}+{R}")
    print(f"  {GY}{total} devices  {elapsed:.1f}s  {mode}{R}")
    if dev_summary:
        print(f"  {GY}Inventory: {dev_summary}{R}")

    if pin:
        if not _owner_found(pin):
            print(f"\n  {BD}ROUTING INTELLIGENCE{R}  {GY}no device owns this address — locator walk of every routing table{R}")
        print_pinpoint(pin)
    else:
        cls_col = {
            'INTERNAL_DEVICE': GR, 'VPN_ENDPOINT': MG, 'GATEWAY_IP': CY,
            'KNOWN_EXTERNAL': YL, 'KNOWN_EXTERNAL_TRACED': GR,
            'ANYCAST_OR_SUBNET': CY, 'NAT_ADDRESS': BL, 'EDGE_REFERENCED': CY,
            'UNKNOWN_EXTERNAL': RD,
        }.get(classification, WH)
        print(f"\n  {BD}TYPE:{R} {cls_col}{BD}{classification}{R}  {GY}{cls_desc}{R}")
        high = [s for s in scored if s['tier'] == 'HIGH' and s.get('type') != 'nat']
        top = sorted(_collapse_ha_rows(high, fleet), key=lambda x: -x.get('score', 0))[:8]
        if top:
            print(f"\n  {BD}TOP FINDINGS{R}  {GY}locator unavailable — press a key below for the full list{R}")
            for item in top:
                _print_finding_row(item)
        else:
            print(f"\n  {RD}No high-signal findings.{R}")
            if mode == 'QUICK':
                print(f"  {YL}  Tip: rerun the search in Deep mode for full config/policy searches.{R}")
        v_col, v_text = VERDICT.get(classification, (WH, 'UNKNOWN'))
        print(f"\n  {v_col}{BD}{v_text}{R}")

    for s in scored:
        if s.get('type') == 'vpn' and s.get('alert') and (not pin or (
                pin.get('verdict') in ('VPN_POOL', 'VPN_REMOTE', 'VPN_PEER') and
                s.get('hostname') == (pin.get('owner') or {}).get('host'))):
            print(f"  {RD}{BD}  !! {s['hostname']}: {s['confidence']}{R}")

    render_action_suggestions(classification, intent)
    print(f"\n{_menu(results, fleet)}")
    print()


# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 9 — DRILL-DOWN HANDLER
# ═══════════════════════════════════════════════════════════════════════════════

def drill_down(key, results, scored, ip_str):
    """Handle single-keypress drill-down expansions."""
    k = key.upper()

    if k == 'F':
        fleet = _fleet()
        if fleet is None:
            print('  Flow unavailable: locator fleet could not be loaded.')
            return
        try:
            source = input(f'  Source IPv4 [{ip_str}]: ').strip() or ip_str
            destination = input('  Destination IPv4: ').strip()
            start = input('  Starting device [infer from source]: ').strip() or None
            vrf = input('  VRF [default]: ').strip() or 'default'
        except (EOFError, KeyboardInterrupt):
            return
        flow = fleet.flow(source, destination, results['scope'], start=start, vrf=vrf)
        print(locator_core.render_flow(flow))
        results['flow'] = flow

    elif k == 'D':
        _print_route_section(results['routing_default'], _fleet(), 'DEFAULT ROUTES', 'one row per HA pair')

    elif k == 'B':
        fleet = _fleet()
        bh = results.get('blackhole_devices', [])
        print(f"\n{BD}{YL}  ROUTE GAPS — no matching route shown ({len(bh)}); missing data is not proof of a discard{R}")
        sites = defaultdict(list)
        for h in bh:
            sites[_site_of(h, fleet)].append(h)
        for site in sorted(sites, key=lambda s: (s == 'GLOBAL / OTHER', s)):
            print(f"\n  {GY}── {site} ({len(sites[site])}) {'─'*50}{R}")
            for h in sorted(sites[site]):
                print(f"  {GY}{h}{R}")

    elif k == 'V':
        print(f"\n{BD}{MG}  FULL VPN CONFIDENCE DETAIL{R}")
        print(f"{GY}  {'─'*65}{R}")
        if not results['vpn_findings']:
            print(f"  {GY}None.{R}")
        for f in results['vpn_findings']:
            print(f"\n  {MG}{BD}{f['hostname']}{R}  "
                  f"{GY}score={f['score']}  confidence={f['confidence']}{R}")
            for dl in f.get('detail', []):
                print(dl)

    elif k == 'P':
        p3 = results.get('pass3_acl', {})
        print(f"\n{BD}{YL}  FULL POLICY / ACL DETAIL{R}")
        print(f"{GY}  {'─'*65}{R}")

        # Quick-mode fallback: search cached routing_cfg for ACL/policy lines
        if not p3:
            print(f"  {GY}Deep mode ACL data not available. Searching cached routing configs...{R}")
            quick_acl = {}
            devices = results.get('_devices', {})
            if devices:
                acl_pat = re.compile(
                    r'(access-list|ip access-group|permit|deny|policy-map|class-map|'
                    r'match|set|route-map|prefix-list|security-zone|address-book)',
                    re.I
                )
                for hostname, d in devices.items():
                    cfg_text = d.get('routing_cfg', '')
                    if not cfg_text:
                        continue
                    hits = []
                    for line in cfg_text.splitlines():
                        if ip_str in line and acl_pat.search(line):
                            tag = 'ACL' if 'access' in line.lower() else \
                                  'PFX' if 'prefix' in line.lower() else \
                                  'RMAP' if 'route-map' in line.lower() else 'POL'
                            hits.append({'tag': tag, 'line': line.strip()})
                    if hits:
                        quick_acl[hostname] = {'hits': hits}
                if quick_acl:
                    p3 = quick_acl
                else:
                    print(f"  {GY}No ACL/policy references found in cached configs.{R}")
                    print(f"  {YL}  Tip: Run Deep mode for full offline config ACL search.{R}")
            else:
                print(f"  {GY}No device data available for quick policy search.{R}")

        for hostname, data in p3.items():
            print(f"\n  {YL}{BD}{hostname}{R}")
            for hit in data.get('hits', []):
                print(f"  [{BD}{hit['tag']}{R}] {hit['line'][:90]}")

    elif k == 'C':
        print(f"\n{BD}{CY}  SIDE-BY-SIDE ROUTE COMPARISON{R}")
        print(f"{GY}  {'─'*65}{R}")
        sites = set(d['hostname'].split('_')[1] for d in results.get('routing_specific', []) if '_' in d['hostname'])
        if len(sites) < 2:
            print(f"  {GY}Not enough distinct sites for comparison (Found: {len(sites)}).{R}")
        else:
            for site in sorted(list(sites))[:2]:
                print(f"\n{WH}{BD}  --- Site: {site} ---{R}")
                print_pinpoint(pinpoint(ip_str, site))

    elif k == 'M':
        print(f"\n{BD}{CY}  LIVE DIAGNOSTICS (Ping / Traceroute){R}")
        print(f"{GY}  {'─'*65}{R}")
        # Try to find the best device from routing_specific
        best_dev = None
        if results.get('routing_specific'):
            best_dev = sorted(results['routing_specific'], key=lambda x: x['prefix_length'], reverse=True)[0]['hostname']
        elif results.get('interface'):
            best_dev = results['interface'][0]['hostname']
        
        if not best_dev:
            print(f"  {RD}No clear device to run diagnostics from.{R}")
        else:
            print(f"  {GR}Targeting best device:{R} {best_dev}")
            diag_script = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "shared_utils", "live_diag_engine.py"))
            diag_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(diag_script)} --device {shlex.quote(str(best_dev))} --diag ping --targets {shlex.quote(str(ip_str))}"
            print(f"  {GY}Running: {diag_cmd}{R}")
            os.system(diag_cmd)

    elif k == 'O':
        import glob as _glob
        print(f"\n{BD}{CY}  EDGE / PATH TRACE DETAIL{R}")
        print(f"{GY}  {'─'*65}{R}")

        # ── Step 1: collect all next-hops pointing at this IP ──────────────────
        nexthops = set()
        for m in results.get('routing_specific', []):
            line = m.get('line', '')
            for nh in re.findall(r'via\s+([\d.]+)', line):
                nexthops.add((m['hostname'], nh))

        if not nexthops:
            print(f"  {GY}No specific routes found — no EDGE path to trace.{R}")
        else:
            for fw_dev, nh_ip in sorted(nexthops):
                print(f"\n  {YL}Firewall {BD}{fw_dev}{R} {YL}exits via next-hop: {BD}{nh_ip}{R}")

        # ── Step 2: for each next-hop, find which EDGE router owns that IP ──────
        edge_dirs = edge_router_dirs()
        cfg_files = sorted(p for d in edge_dirs.values() for p in _glob.glob(os.path.join(d, '*_running_config.txt')))
        matched_routers = {}   # edge_name → {cfg_path, matched_ips}

        for cf in cfg_files:
            edge_name = os.path.basename(os.path.dirname(cf))
            try:
                txt = read_vault_file(cf) or ''
            except Exception:
                continue
            for fw_dev, nh_ip in nexthops:
                # Check if this EDGE router owns the next-hop (direct IP or HSRP standby VIP)
                if nh_ip in txt:
                    if edge_name not in matched_routers:
                        matched_routers[edge_name] = {'path': cf, 'txt': txt, 'via': set()}
                    matched_routers[edge_name]['via'].add(nh_ip)

        if not matched_routers:
            print(f"\n  {GY}Next-hop IPs not found in any EDGE router config.{R}")
            print(f"  {DM}(EDGE warehouse: {len(cfg_files)} running configs scanned){R}")
        else:
            print(f"\n  {GR}{BD}  EDGE ROUTERS IN PATH:{R}")

        # ── Step 3: subnet-aware search in matched router configs ──────────────
        # Build candidate prefixes for the target IP (exact + covering supernets)
        try:
            target_obj = ipaddress.ip_address(ip_str)
            candidate_prefixes = [ip_str]
            for prefix_len in (32, 30, 29, 28, 27, 26, 25, 24):
                net = ipaddress.ip_network(f"{ip_str}/{prefix_len}", strict=False)
                candidate_prefixes.append(str(net.network_address))
                # also add the x.y.z format for partial matching
        except Exception:
            candidate_prefixes = [ip_str]

        for edge_name, info in sorted(matched_routers.items()):
            txt  = info['txt']
            via  = ', '.join(sorted(info['via']))
            print(f"\n  {CY}{'─'*65}{R}")
            print(f"  {CY}{BD}{edge_name}{R}  {GY}(next-hop owner: {via}){R}")

            # HSRP / standby role
            if 'standby' in txt and via in txt:
                role_lines = [l.strip() for l in txt.splitlines()
                              if via in l and ('standby' in l or 'ip address' in l)]
                for rl in role_lines[:3]:
                    print(f"  {DM}  Role: {rl[:80]}{R}")

            # BGP neighbors
            bgp_neighs = []
            for line in txt.splitlines():
                ls = line.strip()
                if ls.startswith('neighbor ') and 'remote-as' in ls:
                    bgp_neighs.append(ls)
            if bgp_neighs:
                print(f"\n  {BD}  BGP Neighbors:{R}")
                for bn in bgp_neighs[:5]:
                    print(f"  {GY}  {bn[:80]}{R}")
                if len(bgp_neighs) > 5:
                    print(f"  {DM}  ... +{len(bgp_neighs)-5} more neighbors{R}")

            # Subnet-aware config hits for the target IP
            hits = []
            for line in txt.splitlines():
                if ip_str in line:
                    hits.append(('EXACT', line.strip()))
                else:
                    # Check covering prefix matches (161.30.123 → match 161.30.123.x blocks)
                    octets = ip_str.split('.')
                    for depth in (3, 2):   # /24 and /16 level matching
                        partial = '.'.join(octets[:depth])
                        if partial in line and any(kw in line.lower() for kw in
                           ('prefix-list', 'ip route', 'network', 'nat', 'bgp', 'permit', 'deny')):
                            hits.append(('SUBNET', line.strip()))
                            break

            if hits:
                # Group by type
                exact = [(t,l) for t,l in hits if t == 'EXACT']
                subnet = [(t,l) for t,l in hits if t == 'SUBNET']

                if exact:
                    print(f"\n  {BD}  Exact IP matches in {edge_name}:{R}")
                    for _, hl in exact[:8]:
                        print(f"  {GR}  ✅ {hl[:85]}{R}")

                if subnet:
                    print(f"\n  {BD}  Covering prefix matches (BGP/NAT/route context):{R}")
                    seen = set()
                    for _, hl in subnet:
                        if hl not in seen:
                            seen.add(hl)
                            tag = 'NAT' if 'nat' in hl.lower() else \
                                  'BGP' if 'prefix-list' in hl.lower() or 'network' in hl.lower() else \
                                  'RTE'
                            print(f"  {YL}  [{tag}] {hl[:83]}{R}")
                            if len(seen) >= 10:
                                remaining = len(subnet) - len(seen)
                                if remaining > 0:
                                    print(f"  {DM}  ... +{remaining} more lines{R}")
                                break
            else:
                print(f"  {GY}  No config context found for {ip_str} in {edge_name}{R}")

        # ── Step 4: pre-cached EDGE matches ────────────────────────────────────
        if results.get('edge'):
            print(f"\n  {BD}  LIVE EDGE ROUTER MATCHES (from backup search):{R}")
            for m in results['edge']:
                print(f"\n  {CY}{BD}{m['hostname']}{R}")
                for ctx in m.get('context', []):
                    print(f"  {BL}{ctx[:90]}{R}")

        if results.get('edge_stitched'):
            print(f"\n  {BD}  STITCHED PATH:{R}")
            for st in results['edge_stitched']:
                print(f"\n  {GR}{st['firewall']}{R} → {BD}{st['edge_router']}{R} ({st['edge_ip']})")
                print(f"  FW route: {GY}{st['fw_route'][:80]}{R}")
                for ctx in st.get('edge_context', []):
                    print(f"  EDGE:      {BL}{ctx[:80]}{R}")

        if not matched_routers and not results.get('edge') and not results.get('edge_stitched'):
            print(f"\n  {GY}No EDGE path intelligence found for this IP.{R}")

    elif k in ('N', 'NAT'):
        _print_nat(results, _fleet())
        _print_sessions(results)
        if results.get('nat_partners'):
            print(f"\n  {BD}NAT PARTNER IPs (auto-chained):{R}")
            for p in results['nat_partners']:
                print(f"  {YL}→ {p}{R}  {GY}(search this IP for full trace){R}")

    elif k == 'R':
        _print_route_section(results['routing_specific'], _fleet(), 'SPECIFIC ROUTES',
                             'one row per HA pair, longest prefix first')

    elif k == 'A':
        if results.get('pinpoint'):
            print(locator_core.render_text(results['pinpoint'], detail=True))
        if results.get('flow'):
            print(locator_core.render_flow(results['flow'], detail=True))
        for sub in ('N', 'R', 'D', 'B', 'V', 'O', 'P'):
            drill_down(sub, results, scored, ip_str)

    elif k == 'E':
        fname = f"intel_{ip_str.replace('.','_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        base_dir = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', 'results'))
        os.makedirs(base_dir, exist_ok=True)
        fpath = os.path.join(base_dir, fname)
        with open(fpath, 'w') as f:
            f.write(f"LAB Intelligence Report: {ip_str}\n")
            f.write(f"Generated: {datetime.now()}\n")
            f.write(f"Scope: {results['scope']}  Total devices: {results['total_devices']}\n\n")
            for s in scored:
                f.write(f"[{s.get('score',0):3d}] {s.get('label','')}\n")
                f.write(f"       Host: {s.get('hostname','')}\n")
                f.write(f"       Data: {s.get('line','')}\n")
                for dl in s.get('detail', []):
                    clean = re.sub(r'\033\[[0-9;]*m', '', dl)
                    f.write(f"            {clean}\n")
                f.write('\n')
        print(f"  {GR}✅ Exported: {fpath}{R}")

    elif k == 'T':
        print(f"\n{BD}{CY}  LOADING PATH TOPOLOGY TRACER...{R}")
        if not TopologyMapper:
            print(f"  {RD}Error: topology_mapper.py is missing!{R}")
            return
        # Load devices quickly for the mapper
        devices = load_device_cache(results['scope'])
        lpm = LabRoutingEngine() if LabRoutingEngine else None
        mapper = TopologyMapper(devices, lpm)
        mapper.build_and_draw_topology(ip_str)
        # no blocking prompt — menu reprints automatically after returning

# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 10 — MAIN ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════════════

SCOPE_MAP = {'1':'LAB_A','2':'LAB_B','3':'LAB_C','4':'LAB_D','5':'GLOBAL','g':'GLOBAL','':'GLOBAL'}
INTENT_MAP = {'1':'locate_ip','2':'locate_subnet','3':'full','':'full'}
INTENT_LABELS = {
    'locate_ip':      'LOCATE IP',
    'locate_subnet':  'LOCATE SUBNET',
    'policy':         'POLICY LOOKUP',
    'full':           'FULL FORENSICS',
}

def device_inventory_summary(devices, scope):
    """Count devices by category for the selected scope."""
    cats = {'firewalls': 0, 'routers': 0, 'switches': 0, 'other': 0}
    for hostname in devices:
        hl = hostname.lower()
        if any(x in hl for x in ('fw', 'asa', 'srx', 'fgt', 'forti')):
            cats['firewalls'] += 1
        elif any(x in hl for x in ('rtr', 'router', 'lab-ios', 'edge')):
            cats['routers'] += 1
        elif any(x in hl for x in ('sw', 'n9k', 'nxos', 'os10', 'tor', 'core')):
            cats['switches'] += 1
        else:
            cats['other'] += 1
    parts = []
    if cats['firewalls']: parts.append(f"{cats['firewalls']} firewalls")
    if cats['routers']:   parts.append(f"{cats['routers']} routers")
    if cats['switches']:  parts.append(f"{cats['switches']} switches")
    if cats['other']:     parts.append(f"{cats['other']} other")
    return ', '.join(parts) if parts else 'no devices'


def build_routing_context(devices, scope='GLOBAL'):
    lpm = LabRoutingEngine() if LabRoutingEngine else None
    if not lpm: return None, {}, {}
    all_routes = {}
    ip_to_dev = {}
    
    for hostname, d in devices.items():
        for line in d.get('interfaces', '').splitlines():
            try:
                parts = line.split()
                for p in parts:
                    if '.' in p and not p.endswith('.'):
                        ip = ipaddress.ip_address(p)
                        ip_to_dev[str(ip)] = hostname
            except ValueError: pass
                
        vendor = d.get('meta', {}).get('vendor', '').lower()
        fmts = ['cisco_ios', 'cisco_asa', 'fortinet']
        if 'asa' in vendor: fmts = ['cisco_asa']
        elif 'forti' in vendor: fmts = ['fortinet']
        elif 'ios' in vendor: fmts = ['cisco_ios']
        
        for fmt in fmts:
            routes = lpm.parse_table(fmt, d.get('routing', ''))
            routing_cfg = d.get('routing_cfg', '')
            if routing_cfg: routes.extend(lpm.parse_config(fmt, routing_cfg))
            if routes:
                all_routes[hostname] = routes
                break
                
    # Integrate EDGE Backups natively into the routing domain!
    edge_data = load_edge_backups(scope)
    for edge_host, cfg_text in edge_data.items():
        edge_name = f"🛑[EDGE] {edge_host}"
        routes = lpm.parse_config('cisco_ios', cfg_text)
        for line in cfg_text.splitlines():
            ls = line.strip()
            if ls.startswith('ip address ') or 'standby ' in ls or 'vrrp ' in ls:
                m = re.search(r'(?:ip address|standby \d+ ip|vrrp \d+ ip)\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3}))?', ls, re.I)
                if m:
                    ip_addr = m.group(1)
                    mask = m.group(2) if m.group(2) else '255.255.255.255'
                    try:
                        ip_obj = ipaddress.ip_address(ip_addr)
                        ip_to_dev[str(ip_obj)] = edge_name
                        net = ipaddress.ip_network(f"{ip_addr}/{mask}", strict=False)
                        routes.append({
                            'cidr': str(net), 'network': net, 'prefix_len': net.prefixlen,
                            'next_hop': 'connected', 'interface': None, 'type': 'C (EDGE)',
                            'ad': 0, 'metric': 0, 'raw': ls
                        })
                    except ValueError: pass
        if routes:
            all_routes[edge_name] = routes

    return lpm, all_routes, ip_to_dev
def pinpoint(query, scope):
    """Evidence-based verdict from shared_utils/lab_ip_locator_core (ARP + transit-aware path walk)."""
    if locator_core is None:
        return None
    try:
        return locator_core.get_fleet(quiet=False).locate(query, scope)
    except Exception as e:
        print(f"  {YL}Pinpoint engine unavailable: {e}{R}")
        return None


def print_pinpoint(res):
    if res:
        print()
        print(locator_core.render_text(res, color=True))
        print()


def run_deep_trace(ip_str, scope):
    """Hop-by-hop trace using the locator core: owner, facing firewall, every managed hop, next hop."""
    if locator_core is None:
        print(f"  {RD}shared_utils/lab_ip_locator_core.py is missing!{R}")
        return
    print(f"\n{GY}  ⟳  Loading locator index ({scope})...{R}", flush=True)
    res = pinpoint(ip_str, scope)
    if not res:
        return
    print_pinpoint(res)
    fleet = locator_core.get_fleet()
    fw = res.get('firewall') or {}
    start = fw.get('host') if fw and fw.get('hops_to_owner') else None
    if start and res.get('type') == 'ip':
        print(f"  {WH}{BD}PATH TRACE from facing firewall {start}:{R}")
        print(locator_core.render_trace(fleet.trace(ip_str.split('/')[0], start)))
        print()


def run_search(ip_str_raw, scope='GLOBAL', mode='QUICK', intent='full'):
    ip_str = ip_str_raw.split('/')[0].strip()
    try:
        ipaddress.ip_address(ip_str)
    except ValueError:
        print(f"  \033[91mInvalid IP address format: {ip_str_raw}\033[0m")
        return

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    log_dir = str(warehouse.results_dir('ip_locator'))
    log_file = os.path.join(log_dir, f"{ip_str}_{timestamp}.log")
    
    tee = TeeLogger(log_file)
    original_stdout = sys.stdout
    sys.stdout = tee
    try:
        _run_search_internal(ip_str_raw, scope, mode, intent)
    finally:
        sys.stdout = original_stdout
        tee.close()

def _run_search_internal(ip_str_raw, scope='GLOBAL', mode='QUICK', intent='full'):
    # Sanitize input: if the user passes a CIDR (e.g. 198.19.3.48/28), extract just the IP.
    ip_str = ip_str_raw.split('/')[0].strip()
    try:
        ipaddress.ip_address(ip_str)
    except ValueError:
        print(f"  \033[91mInvalid IP address format: {ip_str_raw}\033[0m")
        return

    intent_label = INTENT_LABELS.get(intent, 'FULL FORENSICS')
    t0 = time.time()
    print(f"\n{BD}{CY}  Intent: {intent_label}{R}")
    print(f"{GY}  ⟳  Loading device cache ({scope})...{R}", end='', flush=True)
    devices = load_device_cache(scope)
    total   = len(devices)

    if total == 0:
        print(f"\n  {YL}No operational device cache at: {CACHE_BASE}. Checking configuration-only evidence too.{R}")

    # Stale count (harvester writes 'harvested_at'; older caches used 'timestamp')
    stale = 0
    for d in devices.values():
        ts = d['meta'].get('harvested_at') or d['meta'].get('timestamp', '')
        if ts:
            try:
                age = (datetime.now() - datetime.fromisoformat(ts)).total_seconds() / 3600
                if age > 24: stale += 1
            except Exception: pass

    # Device inventory summary
    dev_summary = device_inventory_summary(devices, scope)
    print(f" {GR}{total} devices{R} {GY}({stale} stale) — {dev_summary}{R}")

    # ── Deep mode: offline config decryption ───────────────────────────────────
    offline_cfgs = {}
    if mode == 'DEEP':
        print(f"{GY}  ⟳  Decrypting offline configs (this may take a moment)...{R}", end='', flush=True)
        offline_cfgs = load_offline_configs(scope)
        
        # Inject offline cfgs into devices for deep routing analysis if cache is missing routing_cfg
        for h, cfg_text in offline_cfgs.items():
            if h in devices and not devices[h].get('routing_cfg'):
                devices[h]['routing_cfg'] = cfg_text
        print(f" {GR}{len(offline_cfgs)} configs decrypted{R}")

    # ══════════════════════════════════════════════════════════════════════════
    # INTENT-DRIVEN SEARCH — only run the engines relevant to the user's goal
    # ══════════════════════════════════════════════════════════════════════════

    iface, arp, l2_ports, nat = [], [], [], []
    specific, defaults, gateways = [], [], []
    pass1, pass2, pass3 = {}, {}, {}
    edge_iface, edge_matches, edge_stitched = [], [], []
    nat_partners = []
    vpn_pools = []

    if intent == 'locate_ip':
        # Focus: interface ownership, ARP, VPN, EDGE — find who OWNS this IP
        print(f"{GY}  ⟳  [{intent_label}] Searching interfaces, ARP, VPN, EDGE...{R}", end='', flush=True)
        iface   = search_interfaces(ip_str, devices)
        arp     = search_arp(ip_str, devices)
        l2_ports = search_layer2_switchports(arp, devices)
        nat     = search_nat(ip_str, devices)
        # Routing: only exact IP matches (gateway role), skip heavy LPM subnet math
        specific_raw, defaults, gateways = search_routing(ip_str, devices)
        # Only keep routes where IP appears literally (not subnet math)
        specific = [r for r in specific_raw if ip_str in r.get('line', '')]
        # Escalate connected routes to interface hits
        new_specific = []
        for r in specific:
            raw = r.get('line', '')
            if re.match(r'^C\s+', raw, re.I) or 'directly connected' in raw.lower() or '[Direct/' in raw or '[Local/' in raw:
                iface.append({'hostname': r['hostname'], 'line': f"Subnet Owner (Connected): {raw.strip()}",
                              'type': 'interface', 'source': 'cache'})
            else:
                new_specific.append(r)
        specific = new_specific
        vpn_pools = search_vpn_pools(ip_str, devices)
        pass3 = _policy_pass(ip_str, devices, offline_cfgs, mode)
        if mode == 'DEEP':
            pass2 = vpn_pass2_static_config(ip_str, offline_cfgs)
        pass1 = vpn_pass1_live_sa(ip_str, devices)
        print(f" {GR}done{R}")

        # EDGE search
        print(f"{GY}  ⟳  Searching EDGE router backups...{R}", end='', flush=True)
        edge_iface = search_edge_interfaces(ip_str)
        if edge_iface:
            iface = edge_iface + iface
            print(f" {GR}{len(edge_iface)} EDGE match(es)!{R}")
        else:
            print(f" {GY}no match{R}")
        edge_registry = load_edge_registry()
        edge_data     = load_edge_backups(scope)
        edge_matches  = search_edge(ip_str, edge_data)
        edge_stitched = stitch_edge_path(specific, ip_str, edge_data, edge_registry)

    elif intent == 'locate_subnet':
        # Focus: routing domain — LPM, prefix math, EDGE path stitching
        print(f"{GY}  ⟳  [{intent_label}] Searching routing tables, EDGE path...{R}", end='', flush=True)
        iface   = search_interfaces(ip_str, devices)
        specific, defaults, gateways = search_routing(ip_str, devices)
        # Escalate connected routes
        new_specific = []
        for r in specific:
            raw = r.get('line', '')
            if re.match(r'^C\s+', raw, re.I) or 'directly connected' in raw.lower() or '[Direct/' in raw or '[Local/' in raw:
                iface.append({'hostname': r['hostname'], 'line': f"Subnet Owner (Connected): {raw.strip()}",
                              'type': 'interface', 'source': 'cache'})
            else:
                new_specific.append(r)
        specific = new_specific
        print(f" {GR}done{R}")

        # EDGE search
        print(f"{GY}  ⟳  Searching EDGE router backups...{R}", end='', flush=True)
        edge_iface = search_edge_interfaces(ip_str)
        if edge_iface:
            iface = edge_iface + iface
            print(f" {GR}{len(edge_iface)} EDGE match(es)!{R}")
        else:
            print(f" {GY}no match{R}")
        edge_registry = load_edge_registry()
        edge_data     = load_edge_backups(scope)
        edge_matches  = search_edge(ip_str, edge_data)
        edge_stitched = stitch_edge_path(specific, ip_str, edge_data, edge_registry)
        # Skip VPN triple-check entirely for subnet locate

    elif intent == 'policy':
        # Focus: ACL/policy/NAT — find rules referencing this IP
        print(f"{GY}  ⟳  [{intent_label}] Searching NAT, ACL/policy...{R}", end='', flush=True)
        nat     = search_nat(ip_str, devices)
        nat_partners = extract_nat_partner(ip_str, nat, devices) if nat else []
        pass3 = _policy_pass(ip_str, devices, offline_cfgs, mode)

    else:
        # intent == 'full' — original behavior, run everything
        print(f"{GY}  ⟳  Searching interfaces, ARP, NAT, routing, VPN cache...{R}", end='', flush=True)
        iface   = search_interfaces(ip_str, devices)
        arp     = search_arp(ip_str, devices)
        l2_ports = search_layer2_switchports(arp, devices)
        nat     = search_nat(ip_str, devices)
        specific, defaults, gateways = search_routing(ip_str, devices)

        # Escalate Connected Routes to Interface Hits
        new_specific = []
        for r in specific:
            raw = r.get('line', '')
            if re.match(r'^C\s+', raw, re.I) or 'directly connected' in raw.lower() or '[Direct/' in raw or '[Local/' in raw:
                iface.append({'hostname': r['hostname'], 'line': f"Subnet Owner (Connected): {raw.strip()}",
                              'type': 'interface', 'source': 'cache'})
            else:
                new_specific.append(r)
        specific = new_specific
        vpn_pools = search_vpn_pools(ip_str, devices)
        pass1 = vpn_pass1_live_sa(ip_str, devices)
        print(f" {GR}done{R}")

        # EDGE router backup search
        print(f"{GY}  ⟳  Searching EDGE router backups...{R}", end='', flush=True)
        edge_iface = search_edge_interfaces(ip_str)
        if edge_iface:
            iface = edge_iface + iface
            print(f" {GR}{len(edge_iface)} EDGE match(es) found!{R}")
        else:
            print(f" {GY}no match{R}")

        edge_registry = load_edge_registry()
        edge_data     = load_edge_backups(scope)
        edge_matches  = search_edge(ip_str, edge_data)
        edge_stitched = stitch_edge_path(specific, ip_str, edge_data, edge_registry)

        nat_partners = extract_nat_partner(ip_str, nat, devices) if nat else []

        # Deep Mode VPN Triple Check
        if mode == 'DEEP':
            pass2 = vpn_pass2_static_config(ip_str, offline_cfgs)
            pass3 = vpn_pass3_acl_policy(ip_str, offline_cfgs)

        # Backfill VPN/VTI Tunnel Routes
        for r in specific:
            raw = r.get('line', '').lower()
            if 'st0.' in raw or 'tunnel' in raw or 'tun' in raw or 'vti' in raw or 'ipsec' in raw:
                h = r['hostname']
                if h not in pass2:
                    pass2[h] = {'has_static_config': True, 'vti_blocks': [], 'crypto_peers': []}
                vti_msg = f"Route to Tunnel: {r['line'].strip()}"
                if vti_msg not in pass2[h]['vti_blocks']:
                    pass2[h]['vti_blocks'].append(vti_msg)
                    pass2[h]['has_static_config'] = True

    # ══════════════════════════════════════════════════════════════════════════
    # BUILD RESULTS & RENDER
    # ══════════════════════════════════════════════════════════════════════════

    # Known hosts set
    known = set(m['hostname'] for m in specific) | set(m['hostname'] for m in defaults)
    blackhole_devs = [h for h in devices if h not in known]

    results = {
        'scope'            : scope,
        'total_devices'    : total,
        'stale_devices'    : stale,
        'device_summary'   : dev_summary,
        'interface'        : iface,
        'arp'              : arp,
        'layer2'           : l2_ports,
        'nat'              : nat,
        'routing_specific' : specific,
        'routing_default'  : defaults,
        'routing_gateway'  : gateways,
        'vpn_pools'        : vpn_pools if intent != 'locate_subnet' else [],
        'pass1_live'       : pass1,
        'pass2_static'     : pass2,
        'pass3_acl'        : pass3,
        'vpn_findings'     : [],
        'edge'              : edge_matches,
        'edge_stitched'     : edge_stitched,
        'blackhole_count'  : len(blackhole_devs),
        'blackhole_devices': blackhole_devs,
        'nat_partners'     : nat_partners,
        'sessions'         : search_sessions(ip_str) if intent in ('full', 'policy') else [],
        '_devices'         : devices,    # kept for drill-down Quick-mode policy search
    }

    for f in results['sessions']:
        for r in f['rows']:
            for e in (r['rec']['e1'], r['rec']['e2']):
                for a in (e or {}).get('ip'), (e or {}).get('map_ip'):
                    if a and a != ip_str and a not in results['nat_partners'] and len(results['nat_partners']) < 12:
                        results['nat_partners'].append(a)

    # Build VPN confidence matrix (skip for subnet/policy intents)
    if intent not in ('locate_subnet', 'policy'):
        results['vpn_findings'] = build_vpn_confidence(pass1, pass2, pass3)

    elapsed = time.time() - t0

    # ── Classify + Score + Render ──────────────────────────────────────────────
    classification, cls_desc, lens = classify_ip(results, intent)
    scored = score_all_findings(results, total, classification, lens, intent)

    # Subnet intent keeps the CIDR the user typed.
    pin = None
    if intent in ('locate_ip', 'locate_subnet', 'full'):
        pin = pinpoint(ip_str_raw.strip() if intent == 'locate_subnet' else ip_str, scope)

    # AUTO-NARROWING
    if scope == 'GLOBAL' and classification == 'ROUTED_ONLY' and not pin:
        sites = set(d['hostname'].split('_')[1] for d in specific if '_' in d['hostname'])
        if len(sites) == 1:
            site = list(sites)[0]
            print(f"\n  {CY}Auto-narrowing to site {site} for deeper trace...{R}")
            pin = pinpoint(ip_str_raw.strip() if intent == 'locate_subnet' else ip_str, site)
        elif len(sites) >= 2:
            print(f"\n  {YL}Note: Routes found in multiple sites ({', '.join(list(sites)[:3])}). Use [C] to compare.{R}")

    render_report(ip_str, scored, classification, cls_desc, results, mode, elapsed, intent, pin)

    # ── Post-render interactive drill-down ─────────────────────────────────────
    fleet = _fleet()
    while True:
        try:
            key = input(f"  {BD}>{R} ").strip().upper()
        except (EOFError, KeyboardInterrupt):
            break
        if key == 'Q' or key == '':
            break
        if key == 'S':
            return
        if key == 'W':
            print_pinpoint(pin)
            print(f"\n{_menu(results, fleet)}")
            continue
        drill_down(key, results, scored, ip_str)
        print(f"\n{_menu(results, fleet)}")


def main():
    # Support being launched with args from the hub (legacy compatibility)
    if len(sys.argv) >= 2:
        ip_arg   = sys.argv[1]
        site_arg = 'GLOBAL'
        mode_arg = 'QUICK'
        intent_arg = 'full'
        deep_trace_mode = False
        for a in sys.argv[2:]:
            if a.startswith('--site='):
                site_arg = a.split('=',1)[1].upper()
            elif a.startswith('--intent='):
                intent_arg = a.split('=',1)[1].lower()
                if intent_arg not in ('locate_ip', 'locate_subnet', 'policy', 'full'):
                    intent_arg = 'full'
            elif a == '--deep-trace':
                deep_trace_mode = True
            elif a in ('--deep', '-d'):
                mode_arg = 'DEEP'
        
        if deep_trace_mode:
            run_deep_trace(ip_arg, site_arg)
        else:
            run_search(ip_arg, site_arg, mode_arg, intent_arg)

        return

    os.system('clear')
    print(f"""
{BD}{CY}╔══════════════════════════════════════════════════════════════════╗
║  LAB Unified Intelligence Engine  v2.0                         ║
║  Signal-First · Dynamic Scoring · VPN Triple-Check              ║
╠══════════════════════════════════════════════════════════════════╣
║  {R}{GY}[Q]uick{R}{CY} — cache only, instant, zero SSH                       ║
║  {R}{GY}[D]eep {R}{CY} — + decrypt all offline configs + VPN ACL search      ║
╚══════════════════════════════════════════════════════════════════╝{R}
""")
    while True:
        try:
            ip_raw = input(f"  {BD}{WH}Enter IP address  (or q to quit):{R} ").strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{GY}  Goodbye.{R}\n"); break

        if ip_raw.lower() in ('q', 'quit', 'exit', ''):
            print(f"\n{GY}  Goodbye.{R}\n"); break

        try:
            ipaddress.ip_address(ip_raw.split('/')[0])
        except ValueError:
            print(f"  {RD}Invalid IP address.{R}"); continue

        # ── Intent selection ──────────────────────────────────────────────
        print(f"\n  {BD}{CY}What do you want to do?{R}")
        print(f"  {GR}1){R} Locate IP       — find which device owns this IP (interface, ARP, VPN, EDGE)")
        print(f"  {GR}2){R} Locate Subnet   — find where this subnet/IP belongs in the routing domain")
        print(f"  {GR}3){R} Full Forensics  — run all engines (everything at once)")
        intent_in = input(f"  {BD}Select intent [3=Full]:{R} ").strip() or '3'
        intent = INTENT_MAP.get(intent_in, 'full')

        print(f"\n  {GY}Scope: 1=LAB_A  2=LAB_B  3=LAB_C  4=LAB_D  5/G=GLOBAL{R}")
        scope_in = input(f"  {BD}Select scope [5=GLOBAL]:{R} ").strip() or '5'
        scope = SCOPE_MAP.get(scope_in.lower(), 'GLOBAL')

        mode_in = input(f"  {BD}Mode [Q=Quick / D=Deep, default=Q]:{R} ").strip().upper() or 'Q'
        mode    = 'DEEP' if mode_in == 'D' else 'QUICK'

        run_search(ip_raw, scope, mode, intent)
        print()


if __name__ == '__main__':
    main()
