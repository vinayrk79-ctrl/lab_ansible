#!/usr/bin/env python3
"""
LAB IP Locator Core — evidence-based "where does this IP live" engine
=======================================================================
Shared by the Smart IP Locator (option_3) and the ACL engine (option_8).

Answers, for any IP or subnet:
  * which device / interface OWNS it (interface IP, connected subnet + ARP,
    or the last managed hop in the routed path),
  * which FIREWALL faces it and on which interface (zone / nameif),
  * the NEXT HOP beyond that interface and who it is,
  * the full hop-by-hop path the fleet's routing tables agree on,
  * a confidence score and the evidence behind it.

Inter-device transit links are detected automatically and never treated as
"ownership":
  - segments shared by two or more managed devices (HA peers collapsed),
  - segments carrying OSPF / BGP / EIGRP / RIP adjacencies,
  - segments whose routes point at another managed device's interface IP,
  - routed point-to-point links (/30, /31),
  - interfaces named *transit* / *p2p* / *interco*.
Routes that egress into a transit segment toward another managed device are
FOLLOWED (next-hop recursion) instead of being counted as the owner.

Data source: data_warehouse/device_cache/encrypted/<host>/*.txt (vaulted).
A parsed index is cached, vault-encrypted, at
data_warehouse/device_cache/locator_index.vault and refreshed per-device when
the harvested files change.

CLI:
  python3 lab_ip_locator_core.py 198.19.37.15 [--site=LAB_A] [--json] [--rebuild]
  python3 lab_ip_locator_core.py 198.19.38.0/24
  python3 lab_ip_locator_core.py 198.19.37.15 --from=lab-device-138      # path trace
  python3 lab_ip_locator_core.py --transit [--site=LAB_A]          # list transit links
"""

import os
import re
import sys
import json
import time
import hashlib
import ipaddress
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from lab_vault_helper import read_vault_file, write_vault_text  # noqa: E402
import lab_nat_parsers as natp  # noqa: E402
import lab_cfg_parsers as cfgp  # noqa: E402
import lab_warehouse_paths as warehouse  # noqa: E402

CACHE_BASE = str(warehouse.device_cache_root())
INDEX_FILE = os.path.join(os.path.dirname(CACHE_BASE), 'locator_index.vault')
INVENTORY_FILE = os.path.join(REPO_ROOT, 'global_inventory', 'dc_inventory_tree.yaml')
EDGE_REGISTRY_FILE = str(warehouse.edge_registry_file())

# Full running-config backups (option 6, one_login collector): the only place that
# carries VPN/DHCP pools and IPsec selectors for every vendor. Read at runtime only.
RUNCFG_BASE = str(warehouse.running_configs_root())

PARSER_VERSION = 7
STALE_DAYS = 7

# Candidate file names per data kind, in preference order. "{h}" = hostname
# (console-collected devices use <host>_show_*.txt names).
SOURCES = {
    'arp':    ['arp.txt', 'arp_console.txt', '{h}_show_arp.txt'],
    'routes': ['routing_state.txt', 'route_rib.txt', 'routing_state_console.txt',
               '{h}_show_route.txt', 'routing.txt'],
    'routes_cfg': ['routing_cfg.txt'],
    'ifaces': ['interfaces_state.txt', 'interfaces.txt', 'interfaces_state_console.txt',
               '{h}_show_interfaces_terse.txt', '{h}_show_interface.txt'],
    'ifcfg':  ['interfaces_cfg.txt'],
    'vpn':    ['vpn_cfg.txt', 'vpn.txt', 'vpn_state.txt', '{h}_show_vpn.txt'],
    # NAT: nat.txt = FortiOS vip+ippool / ASA `show nat detail` / IOS translation table;
    # nat_cfg.txt = IOS `ip nat` config / Junos `security nat | display set` / FortiOS central-snat-map;
    # policy.txt = FortiOS `show firewall policy` (which policy uses which ippool).
    # Session tables (connections.txt, xlate.txt) are NOT listed: they change every harvest
    # and are read lazily per query (see Fleet.sessions_for).
    'nat':     ['nat.txt'],
    'nat_cfg': ['nat_cfg.txt'],
    'policy':  ['policy.txt'],
}

IP = r'\d{1,3}(?:\.\d{1,3}){3}'
IP_FULL = re.compile(r'^' + IP + r'$')
MAC_RE = re.compile(r'^(?:[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})$', re.I)
TIMER_RE = re.compile(r'^(?:\d+[ywdhms])+$|^\d{1,2}:\d{2}:\d{2}$')
TRANSIT_NAME_RE = re.compile(r'transit|^tran|p2p|ptp|interco|xconn|peering|backbone', re.I)
INTERNAL_IF_RE = re.compile(
    r'^(fab\d|fxp1|em\d|ha\d*$|hasync|heartbeat|failover|stateful|lo0\.163\d\d|swfab|'
    r'naf\.|l2t\.|ssl\.|npu\d|mgmt-ha)', re.I)
VIRTUAL_MAC_RE = re.compile(r'^(0000\.0c07\.ac|0000\.0c9f\.f|0000\.5e00\.01|00:00:0c:07:ac|00:00:0c:9f:f|00:00:5e:00:01)', re.I)
TUNNEL_IF_RE = re.compile(r'tunnel|^tu\d|^st0|vti|ipsec|gre|vpn', re.I)

KIND_BY_CODE = {
    'C': 'connected', 'L': 'local', 'S': 'static', 'O': 'ospf', 'B': 'bgp',
    'D': 'eigrp', 'R': 'rip', 'i': 'isis', 'V': 'vpn', 'K': 'kernel', 'U': 'static',
    'P': 'static', 'o': 'odr', 'M': 'mobile', 'H': 'nhrp', 'l': 'lisp', 'a': 'app',
}
DYNAMIC_KINDS = {'ospf', 'bgp', 'eigrp', 'rip', 'isis', 'odr'}
CISCO_CODE_TOKENS = set(KIND_BY_CODE) | {
    'EX', 'IA', 'N1', 'N2', 'E1', 'E2', 'su', 'L1', 'L2', 'ia', 'SI', 'p', 'E', 'I', 'r', 'u'}


# ═══════════════════════════════════════════════════════════════════════════
#  Small helpers
# ═══════════════════════════════════════════════════════════════════════════

def ip2int(s):
    return int(ipaddress.IPv4Address(s))


def int2ip(n):
    return str(ipaddress.IPv4Address(n))


def plen_mask(plen):
    return (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0


def mask2len(mask):
    try:
        return ipaddress.IPv4Network('0.0.0.0/' + mask).prefixlen
    except ValueError:
        return None


def net_of(ip, plen):
    return int2ip(ip2int(ip) & plen_mask(plen))


def valid_ip(s):
    if not s or not IP_FULL.match(s):
        return False
    return all(0 <= int(o) <= 255 for o in s.split('.'))


_ABBR = [('tengigabitethernet', 'te'), ('twentyfivegige', 'twe'), ('fortygigabitethernet', 'fo'),
         ('hundredgige', 'hu'), ('gigabitethernet', 'gi'), ('fastethernet', 'fa'),
         ('port-channel', 'po'), ('loopback', 'lo'), ('tunnel', 'tu'), ('vlan', 'vl'),
         ('ethernet', 'eth'), ('serial', 'se'), ('management', 'ma')]


def canon_if(name):
    """Canonical comparison key for an interface name (Gi0/1 == GigabitEthernet0/1)."""
    if not name:
        return ''
    n = name.strip().lower().replace(' ', '')
    m = re.match(r'^([a-z\-]+)(.*)$', n)
    if not m:
        return n
    alpha, rest = m.groups()
    if rest and rest[0].isdigit():
        for full, ab in _ABBR:
            if alpha == ab or alpha == full or (len(alpha) >= 2 and full.startswith(alpha)):
                return ab + rest
    return n


def _clean(text):
    """Strip console headers, CLI prompts and CRs."""
    out = []
    for line in (text or '').replace('\r', '').splitlines():
        if line.startswith('#'):
            continue
        line = re.sub(r'^[\w.\-]+(?: \([\w.\-]+\))? # ', '', line)
        if re.match(r'^[\w.\-()/]+[#>]\s*(show|get|display|terminal)\b', line):
            continue
        out.append(line)
    return out


def ha_key(host):
    h = host.lower()
    h = re.sub(r'\.example\.invalid$', '', h)
    h = re.sub(r'[-_](sec|secondary|standby)$', '', h)
    h = re.sub(r'-node[01]$', '', h)
    h = re.sub(r'-[ab]$', '', h)
    return h


def is_primary_name(host):
    h = host.lower()
    return not re.search(r'(-sec|-b|-node1|-secondary|-standby)(\.example\.invalid)?$', h)


# ═══════════════════════════════════════════════════════════════════════════
#  Parsers — interfaces
# ═══════════════════════════════════════════════════════════════════════════

def _add_if(res, name, ip, plen, src, alias=None, status=None, kind=None, standby=None, phys=None):
    if not valid_ip(ip) or ip == '0.0.0.0' or ip.startswith('127.'):
        return
    for e in res:
        if e['ip'] == ip:
            if plen is not None and e.get('plen') is None:
                e['plen'] = plen
            if standby and not e.get('standby'):
                e['standby'] = standby
            return
    res.append({'name': name, 'alias': alias, 'phys': phys, 'ip': ip, 'plen': plen,
                'standby': standby, 'status': status, 'kind': kind, 'src': src})


def parse_ifaces_fortios(lines):
    res, vips, cur, cur_vip = [], [], None, None
    for line in lines:
        s = line.strip()
        m = re.match(r'^==\s*\[\s*([^\]]+?)\s*\]', s)
        if m:
            cur = m.group(1)
            continue
        if s.startswith('name:'):
            nm = re.match(r'name:\s*(\S+)', s).group(1)
            cur = nm
            ipm = re.search(r'(?:^|\s)ip:\s*(' + IP + r')\s+(' + IP + r')', s)
            st = re.search(r'(?:^|\s)status:\s*(\w+)', s)
            ty = re.search(r'(?:^|\s)type:\s*(\w+)', s)
            if ipm:
                _add_if(res, nm, ipm.group(1), mask2len(ipm.group(2)), 'fortios',
                        status=st.group(1) if st else None, kind=ty.group(1) if ty else None)
            continue
        m = re.match(r'^ip:\s*(' + IP + r')\s+(' + IP + r')', s)
        if m and cur:
            _add_if(res, cur, m.group(1), mask2len(m.group(2)), 'fortios')
            continue
        m = re.match(r'^edit\s+"?([^"]+)"?', s)
        if m:
            cur_vip = {'name': m.group(1), 'extip': None, 'mapped': None, 'extintf': None}
            continue
        if cur_vip is not None:
            m = re.match(r'^set\s+(extip|mappedip|extintf)\s+"?([^"\s]+)"?', s)
            if m:
                key = {'extip': 'extip', 'mappedip': 'mapped', 'extintf': 'extintf'}[m.group(1)]
                cur_vip[key] = m.group(2)
            elif s == 'next':
                if cur_vip.get('extip'):
                    vips.append(cur_vip)
                cur_vip = None
    if cur_vip and cur_vip.get('extip'):
        vips.append(cur_vip)
    return res, vips


def parse_ifaces_asa(lines):
    res = []
    sys_rows, cur_rows, sec = {}, {}, None
    cur_if = None
    for line in lines:
        s = line.strip()
        if s.startswith('System IP Addresses'):
            sec = 'sys'
            continue
        if s.startswith('Current IP Addresses'):
            sec = 'cur'
            continue
        m = re.match(r'^(\S+)\s+(\S+)\s+(' + IP + r')\s+(' + IP + r')\s+\S+', s)
        if m and not s.lower().startswith('interface '):
            row = (m.group(1), m.group(2), m.group(3), mask2len(m.group(4)))
            (cur_rows if sec == 'cur' else sys_rows)[m.group(1)] = row
            continue
        # "show interface" long form (console captures)
        m = re.match(r'^Interface\s+(\S+)\s+"([^"]*)",\s+is\s+(\S+?),', s)
        if m:
            cur_if = (m.group(1), m.group(2) or m.group(1), m.group(3))
            continue
        m = re.match(r'^IP address\s+(' + IP + r'),\s+subnet mask\s+(' + IP + r')', s)
        if m and cur_if:
            _add_if(res, cur_if[1], m.group(1), mask2len(m.group(2)), 'asa',
                    status=cur_if[2], phys=cur_if[0])
    for phys, (_, nameif, ip, plen) in sys_rows.items():
        standby = None
        cur = cur_rows.get(phys)
        if cur and cur[2] != ip:
            standby = cur[2]
        _add_if(res, nameif, ip, plen, 'asa', phys=phys, standby=standby)
    if not sys_rows:
        for phys, (_, nameif, ip, plen) in cur_rows.items():
            _add_if(res, nameif, ip, plen, 'asa', phys=phys)
    return res


def parse_ifaces_ios_brief(lines):
    """show ip interface brief (IOS) / NX-OS brief — no masks."""
    res = []
    for line in lines:
        m = re.match(r'^(\S+)\s+(' + IP + r')\s+(?:YES|NO)\s+\S+\s+(.+?)\s+(up|down)\s*$', line)
        if m:
            status = 'up' if m.group(3).strip() == 'up' and m.group(4) == 'up' else 'down'
            _add_if(res, m.group(1), m.group(2), None, 'ios', status=status)
            continue
        m = re.match(r'^(\S+)\s+(' + IP + r')\s+protocol-(up|down)', line)
        if m:
            _add_if(res, m.group(1), m.group(2), None, 'nxos', status=m.group(3))
    return res


def parse_ifcfg_masks(lines):
    """'ip address A M [standby S] [secondary]' lines (no interface names) → {ip: (plen, standby, secondary)}"""
    out = {}
    for line in lines:
        m = re.search(r'ip address\s+(' + IP + r')\s+(' + IP + r')(.*)$', line)
        if m:
            sb = re.search(r'standby\s+(' + IP + r')', m.group(3))
            out[m.group(1)] = (mask2len(m.group(2)), sb.group(1) if sb else None, 'secondary' in m.group(3))
    return out


def parse_ifaces_junos(lines):
    res, cur = [], None
    for line in lines:
        m = re.match(r'^(\S+)\s+(up|down)\s+(up|down)(?:\s+(\S+)\s+(\S+))?', line)
        if m and not line.startswith('Interface'):
            cur = (m.group(1), 'up' if m.group(2) == m.group(3) == 'up' else 'down')
            if m.group(4) == 'inet':
                _junos_addr(res, cur, m.group(5))
            continue
        m = re.match(r'^\s+(?:inet\s+)?(' + IP + r'(?:/\d+)?)', line)
        if m and cur and not re.match(r'^\s+(inet6|mpls|tnp|aenet|eth-switch|iso)', line):
            _junos_addr(res, cur, m.group(1))
    return res


def _junos_addr(res, cur, addr):
    ip, _, ln = addr.partition('/')
    _add_if(res, cur[0], ip, int(ln) if ln else 32, 'junos', status=cur[1])


# ═══════════════════════════════════════════════════════════════════════════
#  Parsers — ARP
# ═══════════════════════════════════════════════════════════════════════════

_ARP_SKIP = {'internet', 'arpa', 'permanent', 'none', 'dynamic', 'static', 'incomplete',
             '(incomplete)', 'remote', 'alias', 'interface', 'address', 'hardware', 'protocol',
             'age', 'age(min)', 'flags', 'name', 'mac', 'publish', '-', 'other', 'proxy', 'local',
             'type', 'addr', '(min)', 'total', 'entries'}


def parse_arp(lines):
    out = []
    for line in lines:
        toks = line.split()
        if len(toks) < 3:
            continue
        ips = [t for t in toks if valid_ip(t)]
        macs = [t for t in toks if MAC_RE.match(t)]
        if not ips or not macs:
            continue
        cands = [t for t in toks if not valid_ip(t) and not MAC_RE.match(t)
                 and not re.match(r'^[\d:\-.]+$', t) and t.lower() not in _ARP_SKIP]
        first = toks[0]
        if not valid_ip(first) and not MAC_RE.match(first) and first.lower() != 'internet':
            iface = first                                   # ASA: nameif ip mac age
        else:
            iface = cands[-1] if cands else None            # IOS/FGT/Junos/NX-OS
        own = first.lower() == 'internet' and len(toks) > 2 and toks[2] == '-'
        out.append({'ip': ips[0], 'mac': macs[0].lower(), 'iface': iface, 'own': own})
    return out


# ═══════════════════════════════════════════════════════════════════════════
#  Parsers — routing tables
# ═══════════════════════════════════════════════════════════════════════════

def _iface_from_parts(parts, first=False):
    cands = []
    for p in parts:
        p = p.strip().rstrip(')')
        if not p or TIMER_RE.match(p) or valid_ip(p) or p.startswith('['):
            continue
        tok = p.split()[-1]
        if TIMER_RE.match(tok) or valid_ip(tok) or tok.startswith('['):
            continue
        cands.append(tok)
    if not cands:
        return None
    return cands[0] if first else cands[-1]


def _route(net, plen, code, kind, vrf):
    return {'net': net, 'plen': plen, 'code': code, 'kind': kind, 'ad': None, 'metric': None,
            'nhs': [], 'vrf': vrf}


def _cisco_kind(code):
    toks = re.findall(r'[A-Za-z0-9]+', code)
    return KIND_BY_CODE.get(toks[0], 'other') if toks else 'other'


def _classful_len(ip):
    o = int(ip.split('.')[0])
    return 8 if o < 128 else 16 if o < 192 else 24


def _fill_cisco_rest(r, rest, fortios=False):
    m = re.search(r'\[(\d+)/(\d+)\]', rest)
    if m and r['ad'] is None:
        r['ad'], r['metric'] = int(m.group(1)), int(m.group(2))
    low = rest.lower()
    if 'directly connected' in low and r['kind'] not in ('connected', 'local'):
        # static-to-interface (FortiOS "S ... is directly connected, tun")
        iface = _iface_from_parts(rest.split(',')[1:], first=True)
        r['nhs'].append({'ip': None, 'iface': iface})
        return
    if r['kind'] in ('connected', 'local') or 'connected by vpn' in low:
        iface = _iface_from_parts(rest.split(',')[1:], first=fortios)
        r['nhs'].append({'ip': None, 'iface': iface})
        if 'connected by vpn' in low:
            r['kind'] = 'vpn'
        return
    if re.search(r'\bnull0?\b|blackhole|is a summary', low):
        r['kind'] = 'blackhole' if r['kind'] in ('static', 'other') else r['kind']
        r['nhs'].append({'ip': None, 'iface': 'Null0'})
        return
    if fortios:
        mt = re.search(r'via\s+(.+?)\s+tunnel\s+(' + IP + r')', rest)
        if mt:
            r['nhs'].append({'ip': mt.group(2), 'iface': mt.group(1).strip(), 'tunnel': True})
            return
        mr = re.search(r'via\s+(' + IP + r')\s+\(recursive (?:is directly connected|via\s+' + IP + r'),\s*([^)]+)\)', rest)
        if mr:
            r['nhs'].append({'ip': mr.group(1), 'iface': mr.group(2).strip()})
            return
    mv = re.search(r'\bvia\s+(' + IP + r')', rest)
    if mv:
        after = rest[mv.end():]
        iface = _iface_from_parts(after.split(',')[1:], first=fortios)
        r['nhs'].append({'ip': mv.group(1), 'iface': iface})
        return
    mi = re.search(r'\bvia\s+([A-Za-z][\w./:\-]*)', rest)
    if mi:
        r['nhs'].append({'ip': None, 'iface': mi.group(1)})


def parse_routes_cisco(lines, fortios=False):
    """IOS / IOS-XE / ASA / FortiOS 'show route' style tables (incl. wrapped & ECMP lines)."""
    routes, last, vrf = [], None, 'default'
    subnetted = {}
    code_re = (r'^(?P<code>[A-Za-z*][A-Za-z0-9 *+%]{0,9}?)\s+(?P<net>' + IP + r')'
               r'(?:/(?P<len>\d{1,2})|\s+(?P<mask>' + IP + r'))?(?P<rest>(?:\s.*)?)$')
    line_re = re.compile(code_re)
    for line in lines:
        mv = re.match(r'^\s*Routing Table:\s*(\S+)', line) or re.match(r'^Routing table for VRF=(\S+)', line)
        if mv:
            vrf = mv.group(1) if mv.group(1) not in ('0', 'default') else 'default'
            continue
        ms = re.match(r'^\s+(' + IP + r')/(\d+)\s+is\s+(variably\s+)?subnetted', line)
        if ms:
            if not ms.group(3):
                subnetted[ms.group(1)] = int(ms.group(2))
            continue
        mc = re.match(r'^\s+\[(\d+)/(\d+)\]\s+(via\s+.*|is\s+.*)$', line)
        if mc and last is not None:
            tmp = dict(last, nhs=[], ad=None, metric=None)
            _fill_cisco_rest(tmp, line, fortios)
            if last['ad'] is None:
                last['ad'], last['metric'] = int(mc.group(1)), int(mc.group(2))
            for nh in tmp['nhs']:
                if nh not in last['nhs']:
                    last['nhs'].append(nh)
            continue
        m = line_re.match(line.lstrip())
        if not m:
            continue
        code = m.group('code').strip()
        toks = re.findall(r'[A-Za-z0-9]+', code)
        if not toks or any(t not in CISCO_CODE_TOKENS for t in toks):
            continue
        net = m.group('net')
        if not valid_ip(net):
            continue
        if m.group('len') is not None:
            plen = int(m.group('len'))
        elif m.group('mask') and mask2len(m.group('mask')) is not None:
            plen = mask2len(m.group('mask'))
        else:
            cl = _classful_len(net)
            plen = subnetted.get(net_of(net, cl), cl)
        if plen > 32:
            continue
        r = _route(net_of(net, plen), plen, code, _cisco_kind(code), vrf)
        rest = m.group('rest') or ''
        if rest.strip():
            _fill_cisco_rest(r, rest, fortios)
        routes.append(r)
        last = r
    return routes


def parse_routes_junos(lines):
    routes, cur, vrf, active, in_inet = [], None, 'default', False, False
    for line in lines:
        mt = re.match(r'^(\S+):\s+\d+ destinations', line)
        if mt:
            tbl = mt.group(1)
            in_inet = tbl == 'inet.0' or tbl.endswith('.inet.0')
            vrf = 'default' if tbl == 'inet.0' else tbl[:-len('.inet.0')]
            cur = None
            continue
        if not in_inet:
            continue
        mp = re.match(r'^(' + IP + r')/(\d+)\s+([*+\- ]*)\[([\w-]+)/(\d+)\]', line)
        if mp:
            active = '*' in mp.group(3) or '+' in mp.group(3)
            cur = None
            if active:
                proto = mp.group(4).lower()
                kind = {'direct': 'connected', 'local': 'local', 'static': 'static', 'ospf': 'ospf',
                        'ospf3': 'ospf', 'bgp': 'bgp', 'rip': 'rip', 'isis': 'isis', 'is-is': 'isis',
                        'access-internal': 'static', 'access': 'static'}.get(proto, 'other')
                plen = int(mp.group(2))
                cur = _route(net_of(mp.group(1), plen), plen, mp.group(4), kind, vrf)
                cur['ad'] = int(mp.group(5))
                routes.append(cur)
            continue
        ma = re.match(r'^\s+([*+\- ]*)\[([\w-]+)/(\d+)\]', line)
        if ma:
            if '*' in ma.group(1) and cur is None:
                pass
            active = '*' in ma.group(1) or '+' in ma.group(1)
            continue
        if cur is None or not active:
            continue
        mn = re.match(r'^\s+(>)?\s*(?:to\s+(' + IP + r')\s+)?via\s+(\S+)', line)
        if mn:
            nh = {'ip': mn.group(2), 'iface': mn.group(3)}
            if mn.group(1) or not cur['nhs']:
                if mn.group(1) and cur['nhs'] and not cur.get('_sel'):
                    cur['nhs'] = []
                cur['_sel'] = cur.get('_sel') or bool(mn.group(1))
                cur['nhs'].append(nh)
            continue
        if re.match(r'^\s+(Reject|Discard)', line):
            if cur['kind'] not in ('local',):
                cur['kind'] = 'blackhole'
            cur['nhs'].append({'ip': None, 'iface': 'discard'})
    for r in routes:
        r.pop('_sel', None)
    return routes


def parse_routes_nxos(lines):
    routes, cur, vrf = [], None, 'default'
    for line in lines:
        mv = re.match(r'^IP Route Table for VRF "([^"]+)"', line)
        if mv:
            vrf = mv.group(1)
            continue
        mp = re.match(r'^(' + IP + r')/(\d+), ubest', line)
        if mp:
            plen = int(mp.group(2))
            cur = _route(net_of(mp.group(1), plen), plen, '', 'other', vrf)
            routes.append(cur)
            continue
        mn = re.match(r'^\s+\*via\s+(' + IP + r')(?:%\S+)?,\s*(?:([A-Za-z][\w./\-]*),\s*)?\[(\d+)/(\d+)\],\s*[^,]+,\s*([\w-]+)', line)
        if mn and cur is not None:
            proto = mn.group(5).lower()
            cur['kind'] = ('connected' if proto == 'direct' else 'local' if proto in ('local', 'hsrp', 'vrrp')
                           else 'static' if proto == 'static' else proto.split('-')[0]
                           if proto.split('-')[0] in DYNAMIC_KINDS else 'other')
            cur['ad'], cur['metric'] = int(mn.group(3)), int(mn.group(4))
            if cur['kind'] == 'bgp':
                if re.search(r'\binternal\b', line, re.I):
                    cur['bgp_type'] = 'iBGP (explicit internal marker)'
                elif re.search(r'\bexternal\b', line, re.I):
                    cur['bgp_type'] = 'eBGP (explicit external marker)'
            nh_ip = None if cur['kind'] in ('connected', 'local') else mn.group(1)
            cur['nhs'].append({'ip': nh_ip, 'iface': mn.group(2)})
    return routes


def parse_routes_config_asa(text):
    routes = []
    lines = _clean(text)
    for line in lines:
        line = line.strip()
        m = re.match(r'^route\s+(\S+)\s+(' + IP + r')\s+(' + IP + r')\s+(' + IP + r')', line)
        if m:
            iface, net, mask, nh = m.groups()
            plen = mask2len(mask)
            if plen is not None:
                r = _route(net_of(net, plen), plen, 'S', 'static', 'default')
                r['nhs'].append({'ip': nh, 'iface': iface})
                toks = line.split()
                try:
                    idx = toks.index(nh)
                    if len(toks) > idx + 1 and toks[idx+1].isdigit():
                        r['ad'] = int(toks[idx+1])
                        r['metric'] = 0
                except Exception:
                    pass
                routes.append(r)
    return routes


def parse_routes(vendor, text):
    lines = _clean(text)
    blob = '\n'.join(lines[:60])
    if vendor == 'junos' or re.search(r'^inet\.0:', blob, re.M):
        return parse_routes_junos(lines)
    if vendor == 'nxos' or 'ubest/mbest' in blob:
        return parse_routes_nxos(lines)
    fortios = vendor == 'fortios' or 'K - kernel' in blob or 'Routing table for VRF' in blob
    return parse_routes_cisco(lines, fortios=fortios)


# ═══════════════════════════════════════════════════════════════════════════
#  Parsers — VPN Pools
# ═══════════════════════════════════════════════════════════════════════════

def parse_pools_asa(lines):
    pools = []
    for line in lines:
        m = re.match(r'^ip local pool\s+(\S+)\s+(' + IP + r')-(' + IP + r')(?:\s+mask\s+(' + IP + r'))?', line.strip())
        if m:
            pools.append({
                'name': m.group(1),
                'start': m.group(2),
                'end': m.group(3),
                'mask': m.group(4) if m.group(4) else None,
                'type': 'asa-local-pool'
            })
    return pools

def parse_pools_fortios(lines):
    pools = []
    in_edit = None
    start = None
    end = None
    for line in lines:
        s = line.strip()
        m_edit = re.match(r'^edit\s+"?([^"]+)"?', s)
        if m_edit:
            if in_edit and start and end:
                pools.append({'name': in_edit, 'start': start, 'end': end, 'type': 'fortios-ippool'})
            in_edit = m_edit.group(1)
            start, end = None, None
            continue
        m_set = re.match(r'^set\s+(startip|endip|ip-range)\s+(' + IP + r')(?:-(' + IP + r'))?', s)
        if m_set and in_edit:
            key = m_set.group(1)
            if key == 'startip':
                start = m_set.group(2)
            elif key == 'endip':
                end = m_set.group(2)
            elif key == 'ip-range':
                start = m_set.group(2)
                end = m_set.group(3) if m_set.group(3) else m_set.group(2)
        if s == 'next':
            if in_edit and start and end:
                pools.append({'name': in_edit, 'start': start, 'end': end, 'type': 'fortios-pool'})
            in_edit, start, end = None, None, None
    return pools

def parse_pools_junos(lines):
    pools = []
    for line in lines:
        s = line.strip()
        m = re.search(r'address-assignment pool\s+(\S+).*?network\s+(' + IP + r')/(\d+)', s)
        if m:
            pools.append({
                'name': m.group(1),
                'network': m.group(2),
                'plen': int(m.group(3)),
                'type': 'junos-pool'
            })
    return pools

def parse_pools(vendor, text):
    lines = _clean(text)
    if vendor == 'asa':
        return parse_pools_asa(lines)
    elif vendor == 'fortios':
        return parse_pools_fortios(lines)
    elif vendor == 'junos':
        return parse_pools_junos(lines)
    else:
        pools = []
        for line in lines:
            m = re.search(r'(?i)pool\s+(\S+).*?(' + IP + r')\s*-\s*(' + IP + r')', line)
            if m:
                pools.append({'name': m.group(1), 'start': m.group(2), 'end': m.group(3), 'type': 'generic-pool'})
        return pools

def normalize_pools(pools):
    out = []
    for p in pools:
        try:
            if 'network' in p and 'plen' in p:
                net = ipaddress.IPv4Network(f"{p['network']}/{p['plen']}", strict=False)
                p['start_int'] = int(net.network_address)
                p['end_int'] = int(net.broadcast_address)
            elif 'start' in p and 'end' in p:
                p['start_int'] = ip2int(p['start'])
                p['end_int'] = ip2int(p['end'])
            else:
                continue
            out.append(p)
        except Exception:
            continue
    return out


# ═══════════════════════════════════════════════════════════════════════════
#  Device loading
# ═══════════════════════════════════════════════════════════════════════════

def _norm_vendor(v, host):
    v = (v or '').lower()
    if 'forti' in v:
        return 'fortios'
    if v == 'asa' or 'asa' in v:
        return 'asa'
    if 'junos' in v or 'srx' in v or 'juniper' in v:
        return 'junos'
    if 'nxos' in v or 'nexus' in v:
        return 'nxos'
    if 'os10' in v or 'dell' in v:
        return 'os10'
    if 'ios' in v:
        return 'ios'
    if v:
        return v
    h = host.lower()
    if 'srx' in h:
        return 'junos'
    if 'asa' in h:
        return 'asa'
    return 'unknown'


_RUNCFG_IDX = {}


def _runcfg_index(base=None):
    """{lowercase name (full and first label): newest .cfg path} under <SITE>/<TYPE>/<host>.cfg."""
    base = base or RUNCFG_BASE
    if base in _RUNCFG_IDX:
        return _RUNCFG_IDX[base]
    idx, best = {}, {}
    if os.path.isdir(base):
        for root, _dirs, files in os.walk(base):
            for fn in files:
                if not fn.endswith('.cfg'):
                    continue
                path = os.path.join(root, fn)
                try:
                    mt = os.stat(path).st_mtime
                except OSError:
                    continue
                stem = fn[:-4].lower()
                if stem not in best or mt > best[stem]:
                    best[stem], idx[stem] = mt, path
    short_names = defaultdict(list)
    for stem in idx:
        short_names[stem.split('.')[0]].append(stem)
    for alias, names in short_names.items():
        if alias not in idx and len(names) == 1:
            idx[alias] = idx[names[0]]
    _RUNCFG_IDX[base] = idx
    return idx


def _runcfg_path(host):
    idx = _runcfg_index()
    h = host.lower()
    return idx.get(h) or idx.get(h.split('.')[0])


def _source_paths(dev_dir, host):
    """{kind: [existing paths]} — what this device actually has on disk."""
    out = {}
    names = set(os.listdir(dev_dir)) if os.path.isdir(dev_dir) else set()
    for kind, cands in SOURCES.items():
        out[kind] = [os.path.join(dev_dir, c.format(h=host)) for c in cands if c.format(h=host) in names]
    meta = os.path.join(dev_dir, '_meta.json')
    out['meta'] = [meta] if '_meta.json' in names else []
    rc = _runcfg_path(host)
    out['runcfg'] = [rc] if rc else []
    return out


def _signature(paths):
    h = hashlib.sha1()
    for kind in sorted(paths):
        for p in paths[kind]:
            try:
                st = os.stat(p)
                h.update(f'{p}:{st.st_mtime_ns}:{st.st_size};'.encode())
            except OSError:
                pass
    h.update(f'v{PARSER_VERSION}'.encode())
    return h.hexdigest()


def parse_device(dev_dir, host):
    paths = _source_paths(dev_dir, host)
    source_details, read_errors = {}, []

    def read_source(path, kind):
        try:
            text = read_vault_file(path) or ''
        except Exception:
            text = ''
        if not text.strip():
            read_errors.append(f'{kind}: empty or unreadable {path}')
            return ''
        try:
            stamp = os.stat(path).st_mtime
        except OSError:
            stamp = None
        source_details.setdefault(kind, []).append({'path': path, 'mtime': stamp,
            'type': 'CONFIG' if kind in ('runcfg', 'routes_cfg', 'ifcfg', 'nat_cfg', 'policy') else 'CAPTURE'})
        return text
    meta = {}
    if paths['meta']:
        try:
            meta = json.loads(read_source(paths['meta'][0], 'meta') or '{}')
        except Exception:
            meta = {}
    vendor = _norm_vendor(meta.get('vendor'), host)
    rc_text = read_source(paths['runcfg'][0], 'runcfg') if paths.get('runcfg') else ''
    if vendor == 'unknown' and rc_text:
        if re.search(r'(?m)^\s*config (?:system|firewall|vpn) ', rc_text):
            vendor = 'fortios'
        elif re.search(r'(?m)^\s*(?:ASA Version|nameif |object network |tunnel-group )', rc_text):
            vendor = 'asa'
        elif re.search(r'(?m)^\s*(?:set (?:security|system|interfaces) |security \{|system \{)', rc_text):
            vendor = 'junos'
        elif re.search(r'(?m)^\s*(?:interface |ip route |hostname )', rc_text):
            vendor = 'ios'

    def first_text(kind):
        for p in sorted(paths.get(kind, []), key=lambda x: os.stat(x).st_mtime_ns, reverse=True):
            t = read_source(p, kind)
            if t and t.strip():
                return t, os.path.basename(p)
        return '', None

    route_text, route_src = first_text('routes')
    if vendor == 'unknown' and route_text:
        if re.search(r'^inet\.0:', route_text, re.M):
            vendor = 'junos'
    routes = parse_routes(vendor, route_text) if route_text else []

    cfg_text, cfg_src = first_text('routes_cfg')
    # Configured routes are not proof that a route is installed. Do not merge
    # them into the captured RIB (which would also invent ECMP next-hops).
    configured_routes = parse_routes_config_asa(cfg_text) if cfg_text and vendor == 'asa' else []

    arp_text, arp_src = first_text('arp')
    arp = parse_arp(_clean(arp_text)) if arp_text else []

    vpn_text, vpn_src = first_text('vpn')
    pools = normalize_pools(parse_pools(vendor, vpn_text)) if vpn_text else []
    for p in pools:
        p.setdefault('kind', 'ra-vpn')

    # Full running-config: VPN/DHCP pools + IPsec selectors for every vendor
    dhcp, tunnels = [], []
    if paths.get('runcfg'):
        try:
            rc = cfgp.parse_config(vendor, rc_text)
        except Exception:
            rc = {'pools': [], 'dhcp': [], 'tunnels': []}
        seen = {(p.get('context'), p.get('name'), p.get('start_int'), p.get('end_int')) for p in pools}
        for p in normalize_pools(rc['pools']):
            if (p.get('context'), p.get('name'), p['start_int'], p['end_int']) not in seen:
                pools.append(p)
        dhcp = normalize_pools(rc['dhcp'])
        tunnels = rc['tunnels']
        read_errors.extend(rc.get('warnings', []))

    nat_texts = {k: first_text(k)[0] for k in ('nat', 'nat_cfg', 'policy')}

    ifaces, vips = [], []
    if_srcs = []
    for p in paths.get('ifaces', []):
        t = read_source(p, 'ifaces')
        if not t or not t.strip():
            continue
        lines = _clean(t)
        blob = '\n'.join(lines[:40])
        got = []
        if vendor == 'fortios' or '==[' in blob or '== [' in blob:
            got, v = parse_ifaces_fortios(lines)
            vips.extend(v)
        elif 'Admin Link Proto' in blob or (vendor == 'junos' and re.search(r'\s(up|down)\s+(up|down)', blob)):
            got = parse_ifaces_junos(lines)
        elif vendor == 'asa' or 'IP Addresses:' in blob or re.search(r'^Interface \S+ "', blob, re.M):
            got = parse_ifaces_asa(lines)
        if not got:
            got = parse_ifaces_ios_brief(lines)
        for g in got:
            _add_if(ifaces, g['name'], g['ip'], g['plen'], g['src'], alias=g.get('alias'),
                    status=g.get('status'), kind=g.get('kind'), standby=g.get('standby'), phys=g.get('phys'))
        if got:
            if_srcs.append(os.path.basename(p))

    # interfaces_cfg.txt → masks / standby / secondaries for ASA + IOS
    for p in paths.get('ifcfg', []):
        cfg = parse_ifcfg_masks(_clean(read_source(p, 'ifcfg')))
        for e in ifaces:
            if e['ip'] in cfg:
                pl, sb, _ = cfg[e['ip']]
                if e.get('plen') is None:
                    e['plen'] = pl
                if sb and not e.get('standby'):
                    e['standby'] = sb

    # Fill / complete interfaces from the routing table (C + L routes): this
    # gives exact masks for IOS brief output and covers devices that only have
    # console captures.
    conn_by_if = defaultdict(list)
    for r in routes:
        if r['kind'] == 'connected' and r['nhs'] and r['nhs'][0].get('iface'):
            conn_by_if[canon_if(r['nhs'][0]['iface'])].append(r)
    for e in ifaces:
        if e.get('plen') is None:
            for r in conn_by_if.get(canon_if(e['name']), []):
                if ip2int(e['ip']) & plen_mask(r['plen']) == ip2int(r['net']):
                    e['plen'] = r['plen']
                    break
    for r in routes:
        if r['kind'] == 'local' and r['plen'] == 32 and r['nhs'] and r['nhs'][0].get('iface'):
            ifn = r['nhs'][0]['iface']
            plen = None
            for c in conn_by_if.get(canon_if(ifn), []):
                if ip2int(r['net']) & plen_mask(c['plen']) == ip2int(c['net']):
                    plen = c['plen']
                    break
            if not any(e['ip'] == r['net'] for e in ifaces):
                _add_if(ifaces, ifn, r['net'], plen or 32, 'route-local')

    # IOS ARP '-' entries are the router's own addresses (incl. HSRP/VRRP VIPs)
    for a in arp:
        if a['own'] and not any(e['ip'] == a['ip'] for e in ifaces):
            plen = None
            for c in conn_by_if.get(canon_if(a['iface']), []):
                if ip2int(a['ip']) & plen_mask(c['plen']) == ip2int(c['net']):
                    plen = c['plen']
                    break
            kind = 'vip' if VIRTUAL_MAC_RE.match(a['mac']) else None
            _add_if(ifaces, a['iface'], a['ip'], plen, 'arp-own', kind=kind)

    if rc_text:
        try:
            declared = cfgp.parse_network_config(vendor, rc_text)
            configured_routes.extend(declared['configured_routes'])
            read_errors.extend(declared['warnings'])
            for entry in declared['interfaces']:
                if entry.get('vrf', 'default') not in ('default', '0'):
                    continue  # Do not mix configured VRF interfaces into global ownership.
                existing = next((e for e in ifaces if e['ip'] == entry['ip']), None)
                if existing:
                    if existing.get('plen') is None:
                        existing['plen'] = entry['plen']
                else:
                    _add_if(ifaces, entry['name'], entry['ip'], entry['plen'], 'config', alias=entry.get('alias'), kind=entry.get('kind'))
        except Exception as exc:
            read_errors.append(f'Interface config parser failed ({type(exc).__name__})')

    try:
        nat = natp.parse_nat(vendor, nat_texts)
    except Exception:
        nat = []
    if rc_text:
        try:
            config_nat = natp.parse_nat_config(vendor, rc_text)
            keys = {(r['kind'], r.get('g0'), r.get('g1'), r.get('l0'), r.get('l1')) for r in nat}
            nat.extend(r for r in config_nat if (r['kind'], r.get('g0'), r.get('g1'), r.get('l0'), r.get('l1')) not in keys)
        except Exception as exc:
            read_errors.append(f'NAT config parser failed ({type(exc).__name__})')
    # FortiOS VIPs also come from interfaces.txt: keep any the NAT files did not already cover
    have = {r['name'] for r in nat if r['kind'] == 'vip'}
    for v in vips:
        rng = natp.addr_range(v.get('extip'))
        if rng and v['name'] not in have:
            nat.append(natp._rec('fortios', 'vip', v['name'], rng, natp.addr_range(v.get('mapped')),
                                 extintf=v.get('extintf')))

    return {
        'host': host,
        'vendor': vendor,
        'harvested_at': meta.get('harvested_at') or meta.get('timestamp'),
        'ifaces': ifaces,
        'arp': arp,
        'routes': routes,
        'configured_routes': configured_routes,
        'vips': vips,
        'pools': pools,
        'dhcp': dhcp,
        'tunnels': tunnels,
        'nat': nat,
        'sources': {'routes': route_src, 'arp': arp_src, 'ifaces': if_srcs, 'vpn': vpn_src,
                    'runcfg': os.path.basename(paths['runcfg'][0]) if paths.get('runcfg') else None},
        'source_details': source_details,
        'read_errors': read_errors,
        'sig': _signature(paths),
    }


# ═══════════════════════════════════════════════════════════════════════════
#  Inventory (site / role / mgmt IP)
# ═══════════════════════════════════════════════════════════════════════════

def load_inventory(path=INVENTORY_FILE):
    """{host_lower: {'site','role','mgmt_ip','groups'}} from the canonical inventory tree."""
    out = {}
    try:
        import yaml
        with open(path) as f:
            inv = yaml.safe_load(f) or {}
    except Exception:
        return out

    def walk(node, trail):
        if not isinstance(node, dict):
            return
        for h, hv in (node.get('hosts') or {}).items():
            rec = out.setdefault(h.lower(), {'groups': set(), 'mgmt_ip': None})
            rec['groups'].update(trail)
            if isinstance(hv, dict) and hv.get('ansible_host'):
                rec['mgmt_ip'] = str(hv['ansible_host'])
        for g, child in (node.get('children') or {}).items():
            walk(child or {}, trail + [g])

    walk((inv.get('all') or {}), [])
    for rec in out.values():
        groups = rec['groups']
        site = None
        for g in groups:
            if re.fullmatch(r'[A-Z]{3,5}', g):
                site = g
                break
        gl = ' '.join(groups).lower()
        role = ('firewall' if 'firewall' in gl else 'router' if 'router' in gl
                else 'switch' if ('switch' in gl or 'nexus' in gl) else
                'console' if 'console' in gl else 'server' if 'log' in gl else None)
        rec['site'], rec['role'] = site, role
        rec['groups'] = sorted(groups)
    return out


def _role_fallback(host, vendor):
    h = host.lower()
    if vendor in ('fortios', 'asa', 'junos') or re.search(r'fw|asa|srx|firewall', h):
        return 'firewall'
    if vendor in ('nxos', 'os10') or re.search(r'sw|n9k|tor|switch|core|acess|access|dmz-0', h):
        return 'switch'
    if re.search(r'console|tripplite|tri_con', h):
        return 'console'
    if vendor == 'ios' or re.search(r'rtr|router', h):
        return 'router'
    return 'other'


def _site_fallback(host):
    h = host.lower()
    for s in ('lab_a', 'lab_b', 'lab_c', 'lab_d'):
        if s in h:
            return s.upper()
    return 'UNKNOWN'


# ═══════════════════════════════════════════════════════════════════════════
#  Index cache (vault-encrypted)
# ═══════════════════════════════════════════════════════════════════════════

def load_devices(cache_base=CACHE_BASE, rebuild=False, progress=None):
    """Parse every device dir, re-using the encrypted index for unchanged devices."""
    _RUNCFG_IDX.clear()  # Discover new/renamed backups on each explicit fleet load.
    index_file = os.path.join(os.path.dirname(cache_base), 'locator_index.vault')
    cached = {}
    if not rebuild and os.path.isfile(index_file):
        try:
            blob = json.loads(read_vault_file(index_file) or '{}')
            if blob.get('version') == PARSER_VERSION:
                cached = blob.get('devices', {})
        except Exception:
            cached = {}

    hosts = {h for h in os.listdir(cache_base) if os.path.isdir(os.path.join(cache_base, h))} if os.path.isdir(cache_base) else set()
    # A valid config backup is evidence even when that host has no cache folder.
    matched_paths = {_runcfg_path(h) for h in hosts}
    for path in set(_runcfg_index().values()):
        name = os.path.basename(path)[:-4]
        if path not in matched_paths and name.lower() not in {h.lower() for h in hosts}:
            hosts.add(name)
    hosts = sorted(hosts)
    devices, changed = {}, 0
    for i, host in enumerate(hosts):
        dev_dir = os.path.join(cache_base, host)
        sig = _signature(_source_paths(dev_dir, host))
        if host in cached and cached[host].get('sig') == sig:
            devices[host] = cached[host]
            continue
        if progress:
            progress(i + 1, len(hosts), host)
        try:
            devices[host] = parse_device(dev_dir, host)
        except Exception as e:
            devices[host] = {'host': host, 'vendor': 'unknown', 'ifaces': [], 'arp': [], 'routes': [],
                             'vips': [], 'pools': [], 'dhcp': [], 'tunnels': [], 'nat': [],
                             'sig': sig, 'error': str(e)}
        changed += 1
    if changed or set(cached) != set(devices):
        write_vault_text(index_file, json.dumps({'version': PARSER_VERSION, 'built': time.time(),
                                                 'devices': devices}))
    return devices


# ═══════════════════════════════════════════════════════════════════════════
#  Fleet model
# ═══════════════════════════════════════════════════════════════════════════

class Fleet:
    def __init__(self, devices, inventory=None, edge_registry=None):
        self.dev = devices
        self.inv = inventory if inventory is not None else load_inventory()
        self.edge = edge_registry if edge_registry is not None else _load_edge_registry()
        self._annotate()
        self._build_ha()
        self._build_indices()
        self._classify_segments()

    # ── annotation ──────────────────────────────────────────────────────
    def _annotate(self):
        now = time.time()
        for h, d in self.dev.items():
            rec = self.inv.get(h.lower(), {})
            d['site'] = rec.get('site') or _site_fallback(h)
            d['role'] = rec.get('role') or _role_fallback(h, d.get('vendor'))
            d['mgmt_ip'] = rec.get('mgmt_ip')
            age = None
            if d.get('harvested_at'):
                try:
                    from datetime import datetime
                    age = (now - datetime.fromisoformat(str(d['harvested_at'])).timestamp()) / 86400
                except Exception:
                    age = None
            d['age_days'] = age

    # ── HA groups (name convention + shared interface IPs + ASA standby) ──
    def _build_ha(self):
        parent = {h: h for h in self.dev}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        by_key = defaultdict(list)
        for h in self.dev:
            by_key[ha_key(h)].append(h)
        for hs in by_key.values():
            for x in hs[1:]:
                union(hs[0], x)

        ip_hosts = defaultdict(set)
        for h, d in self.dev.items():
            for e in d.get('ifaces', []):
                if self._internal_if(e):
                    continue
                ip_hosts[e['ip']].add(h)
                if e.get('standby'):
                    ip_hosts[e['standby']].add(h)
        pair_count = defaultdict(int)
        for ip, hs in ip_hosts.items():
            if 1 < len(hs) <= 3:
                hs = sorted(hs)
                for i in range(len(hs)):
                    for j in range(i + 1, len(hs)):
                        pair_count[(hs[i], hs[j])] += 1
        for (a, b), n in pair_count.items():
            if n >= 2:
                union(a, b)

        groups = defaultdict(list)
        for h in self.dev:
            groups[find(h)].append(h)
        self.ha_of, self.ha_members = {}, {}
        for members in groups.values():
            members.sort(key=lambda x: (not is_primary_name(x), -len(self.dev[x].get('routes', [])), x))
            gid = members[0]
            self.ha_members[gid] = members
            for m in members:
                self.ha_of[m] = gid

    @staticmethod
    def _internal_if(e):
        ip = e.get('ip') or ''
        name = (e.get('name') or '')
        return (ip.startswith('169.254.') or ip.startswith('127.') or INTERNAL_IF_RE.search(name) is not None
                or (e.get('plen') is not None and e['plen'] < 8))

    # ── indices ─────────────────────────────────────────────────────────
    def _build_indices(self):
        self.ip_owner = defaultdict(list)      # ip -> [(host, iface, how)]
        self.seg = defaultdict(dict)           # plen -> {net_int: {host: (iface, ifip)}}
        self.rt = {}                           # host -> {plen: {net_int: [route]}}
        self.rt_plens = {}
        self.arp_idx = {}                      # host -> {ip: entry}
        self.nh_users = defaultdict(lambda: defaultdict(int))  # nh_ip -> {host: count}
        for h, d in self.dev.items():
            for e in d.get('ifaces', []):
                internal = self._internal_if(e)
                how = 'vip' if e.get('kind') == 'vip' else 'iface'
                if not internal:
                    self.ip_owner[e['ip']].append((h, e['name'], how))
                    if e.get('standby'):
                        self.ip_owner[e['standby']].append((h, e['name'], 'standby'))
                if e.get('plen') and 8 <= e['plen'] <= 32 and not internal:
                    n = ip2int(e['ip']) & plen_mask(e['plen'])
                    self.seg[e['plen']].setdefault(n, {}).setdefault(h, (e['name'], e['ip']))
            for v in d.get('vips', []):
                ext = (v.get('extip') or '').split('-')[0]
                if valid_ip(ext):
                    self.ip_owner[ext].append((h, v.get('extintf') or 'vip', 'natvip'))
            if d.get('mgmt_ip') and valid_ip(d['mgmt_ip']) and not any(o[0] == h for o in self.ip_owner.get(d['mgmt_ip'], [])):
                self.ip_owner[d['mgmt_ip']].append((h, 'mgmt', 'mgmt'))
            tbl = defaultdict(lambda: defaultdict(list))
            for r in d.get('routes', []):
                if r['kind'] in ('connected', 'local') and r['plen'] < 8:
                    continue   # mis-masked interface (e.g. Junos st0.x "0.0.0.0/3 Direct") — never ownership
                tbl[r['plen']][ip2int(r['net'])].append(r)
                if r['kind'] == 'connected' and r['nhs'] and 8 <= r['plen'] <= 32:
                    ifn = r['nhs'][0].get('iface')
                    if ifn and not INTERNAL_IF_RE.search(ifn) and not r['net'].startswith('169.254.'):
                        self.seg[r['plen']].setdefault(ip2int(r['net']), {}).setdefault(h, (ifn, None))
                for nh in r['nhs']:
                    if nh.get('ip') and r['kind'] not in ('connected', 'local'):
                        self.nh_users[nh['ip']][h] += 1
            self.rt[h] = tbl
            self.rt_plens[h] = sorted(tbl, reverse=True)
            self.arp_idx[h] = {a['ip']: a for a in d.get('arp', [])}
        self.seg_plens = sorted(self.seg, reverse=True)
        self._build_cfg_indices()

    def _build_cfg_indices(self):
        """Tunnel selectors / peers and DHCP scopes taken from the running-config backups."""
        self.tun_remote = []                   # (start, end, host, tunnel)
        self.tun_peer = defaultdict(list)      # peer ip -> [(host, tunnel)]
        self.dhcp_rng = []                     # (start, end, host, scope)
        for h, d in self.dev.items():
            for t in d.get('tunnels') or []:
                for r in t.get('remotes') or []:
                    self.tun_remote.append((r['s'], r['e'], h, t))
                for pr in {t.get('peer'), *(t.get('peers') or [])}:
                    if pr and valid_ip(pr):
                        self.tun_peer[pr].append((h, t))
            for r in d.get('dhcp') or []:
                if 'start_int' in r:
                    self.dhcp_rng.append((r['start_int'], r['end_int'], h, r))

    def iface_entry(self, host, iface):
        c = canon_if(iface)
        for e in self.dev[host].get('ifaces', []):
            if canon_if(e['name']) == c or (e.get('phys') and canon_if(e['phys']) == c):
                return e
        return None

    # ── transit classification ─────────────────────────────────────────
    def _classify_segments(self):
        self.transit = {}       # (plen, net_int) -> [reasons]
        self.upstream = set()   # (host, canon iface) carrying a default route
        for h, d in self.dev.items():
            for r in d.get('routes', []):
                if r['plen'] == 0:
                    for nh in r['nhs']:
                        if nh.get('iface'):
                            self.upstream.add((h, canon_if(nh['iface'])))
        for plen, nets in self.seg.items():
            for n, members in nets.items():
                reasons = []
                # Same RFC1918 range reused in two DCs is not one L2 segment —
                # only count devices that share it inside one site.
                by_site = defaultdict(set)
                for h in members:
                    by_site[self.dev[h].get('site')].add(self.ha_of[h])
                groups = max(by_site.values(), key=len)
                site_members = [h for h in members if self.ha_of[h] in groups]
                if len(groups) >= 2 and any(self.dev[h]['role'] in ('firewall', 'router') for h in site_members):
                    names = sorted({self.ha_members[g][0] for g in groups})
                    reasons.append('shared by ' + ', '.join(names[:5]) + (' …' if len(names) > 5 else ''))
                mask = plen_mask(plen)
                dyn, mgd = 0, 0
                for nh_ip, users in self._nh_in_segment(n, mask):
                    for h, cnt in users.items():
                        if h not in members:
                            continue
                        kinds = self._nh_kinds(h, nh_ip)
                        if kinds & DYNAMIC_KINDS:
                            dyn += cnt
                        owners = [o for o in self.ip_owner.get(nh_ip, []) if self.ha_of[o[0]] != self.ha_of[h]]
                        if owners:
                            mgd += cnt
                if dyn:
                    reasons.append(f'dynamic-routing adjacency ({dyn} routes learned)')
                if mgd:
                    reasons.append(f'next-hop to managed device ({mgd} routes)')
                if plen >= 30 and (dyn or mgd or self._nh_in_segment(n, mask)):
                    reasons.append(f'routed point-to-point /{plen}')
                for h, (ifn, _) in members.items():
                    e = self.iface_entry(h, ifn)
                    names = [ifn] + ([e['alias']] if e and e.get('alias') else [])
                    if any(TRANSIT_NAME_RE.search(x or '') for x in names):
                        reasons.append(f'interface name "{ifn}"')
                        break
                if reasons:
                    self.transit[(plen, n)] = reasons

    def _nh_in_segment(self, net_int, mask):
        if not hasattr(self, '_nh_list'):
            self._nh_list = [(ip2int(ip), ip, users) for ip, users in self.nh_users.items()]
        return [(ip, users) for ipi, ip, users in self._nh_list if ipi & mask == net_int]

    def _nh_kinds(self, host, nh_ip):
        key = (host, nh_ip)
        if not hasattr(self, '_nhk'):
            self._nhk = {}
        if key not in self._nhk:
            ks = set()
            for r in self.dev[host].get('routes', []):
                if any(nh.get('ip') == nh_ip for nh in r['nhs']):
                    ks.add(r['kind'])
            self._nhk[key] = ks
        return self._nhk[key]

    def segment_of(self, host, iface):
        """(plen, net_int) of the connected segment behind host/iface (most specific)."""
        if not hasattr(self, '_seg_by_if'):
            self._seg_by_if = {}
            for plen in self.seg_plens:
                for n, members in self.seg[plen].items():
                    for h, (ifn, _) in members.items():
                        self._seg_by_if.setdefault((h, canon_if(ifn)), (plen, n))
        return self._seg_by_if.get((host, canon_if(iface)))

    def is_transit(self, host, iface):
        key = self.segment_of(host, iface=iface)
        return key is not None and key in self.transit

    # ── routing ────────────────────────────────────────────────────────
    def lpm(self, host, ipi, max_plen=32, min_plen=0, vrf='default'):
        tbl = self.rt.get(host)
        if not tbl:
            return None
        for plen in self.rt_plens[host]:
            if plen > max_plen:
                continue
            if plen < min_plen:
                break
            rs = [r for r in tbl[plen].get(ipi & plen_mask(plen), []) if r.get('vrf', 'default') == vrf]
            if rs:
                rs = sorted(rs, key=lambda r: (r['vrf'] != 'default', r['kind'] == 'local' and plen < 32,
                                               r['ad'] if r['ad'] is not None else 999,
                                               r['metric'] if r.get('metric') is not None else 999999999))
                return rs[0]
        return None

    def managed_owner(self, ip, exclude_group=None):
        """Managed device that owns `ip` as an interface/standby/VIP address."""
        best = None
        for h, ifn, how in self.ip_owner.get(ip, []):
            if exclude_group and self.ha_of[h] == exclude_group:
                continue
            if how in ('natvip', 'mgmt'):
                continue
            rank = (how != 'iface', not self.rt.get(h), not is_primary_name(h))
            if best is None or rank < best[0]:
                best = (rank, h, ifn, how)
        return (best[1], best[2], best[3]) if best else None

    def _egress_iface(self, host, nh_ip, depth=0, vrf='default'):
        r = self.lpm(host, ip2int(nh_ip), vrf=vrf)
        if not r or depth > 3:
            return None
        if r['kind'] in ('connected', 'local') and r['nhs']:
            return r['nhs'][0].get('iface')
        for nh in r['nhs']:
            if nh.get('iface'):
                return nh['iface']
            if nh.get('ip') and nh['ip'] != nh_ip:
                return self._egress_iface(host, nh['ip'], depth + 1, vrf)
        return None

    def walk(self, host, ipi, max_plen=32, allow_default=True, _depth=0, _seen=None, _chain=None):
        """
        Follow the routing tables hop by hop from `host` toward ipi.
        Returns a list of terminals (ECMP branches):
          {'host','iface','nh','kind','route','chain':[hop,...],'reason'}
        """
        _seen = set(_seen or ())
        _chain = list(_chain or [])
        gid = self.ha_of.get(host, host)
        _seen.add(gid)
        r = self.lpm(host, ipi, max_plen=max_plen)
        if r is None or (r['plen'] == 0 and not allow_default):
            return [{'host': host, 'iface': None, 'nh': None, 'kind': 'no-route', 'route': None,
                     'chain': _chain, 'plen': -1}]
        rsum = route_summary(r)
        terms = []
        nhs = r['nhs'] or [{'ip': None, 'iface': None}]
        for nh in nhs[:4]:
            iface = nh.get('iface')
            if not iface and nh.get('ip'):
                iface = self._egress_iface(host, nh['ip'])
            hop = {'host': host, 'out': iface, 'nh': nh.get('ip'), 'route': rsum, 'kind': r['kind'],
                   'plen': r['plen']}
            chain = _chain + [hop]
            kind = r['kind']
            if nh.get('tunnel') or (iface and TUNNEL_IF_RE.search(iface) and kind not in ('connected', 'local')):
                kind = 'vpn'
            if kind in ('connected', 'local', 'blackhole', 'vpn') or not nh.get('ip'):
                terms.append({'host': host, 'iface': iface, 'nh': nh.get('ip'), 'kind': kind,
                              'route': r, 'chain': chain, 'plen': r['plen']})
                continue
            owner = self.managed_owner(nh['ip'], exclude_group=gid)
            if owner and _depth < 12:
                nxt = owner[0]
                if self.ha_of[nxt] in _seen:
                    terms.append({'host': host, 'iface': iface, 'nh': nh['ip'], 'kind': 'loop',
                                  'route': r, 'chain': chain, 'plen': r['plen']})
                    continue
                hop['nh_owner'] = f'{nxt} ({owner[1]})'
                terms.extend(self.walk(nxt, ipi, max_plen, allow_default, _depth + 1, _seen, chain))
                continue
            terms.append({'host': host, 'iface': iface, 'nh': nh['ip'], 'kind': kind,
                          'route': r, 'chain': chain, 'plen': r['plen']})
        return terms

    # ── evidence helpers ───────────────────────────────────────────────
    def describe_nh(self, host, nh_ip, iface=None):
        """Who is the next hop? managed device / EDGE router / ARP-only neighbor."""
        if not nh_ip:
            return {'ip': None, 'identity': 'directly attached', 'mac': None}
        out = {'ip': nh_ip, 'identity': 'unmanaged L3 neighbor', 'mac': None}
        own = self.managed_owner(nh_ip)
        if own:
            out['identity'] = f'managed: {own[0]} ({own[1]})'
            out['managed_host'] = own[0]
        elif nh_ip in self.edge:
            out['identity'] = f'EDGE router {self.edge[nh_ip]}'
        a = self.arp_idx.get(host, {}).get(nh_ip)
        if a:
            out['mac'] = a['mac']
            if VIRTUAL_MAC_RE.match(a['mac']):
                out['identity'] += ' [HSRP/VRRP virtual MAC]'
        users = self.nh_users.get(nh_ip, {})
        if users:
            out['routes_via'] = sum(users.values())
        return out

    def ha_label(self, host):
        peers = [m for m in self.ha_members.get(self.ha_of.get(host, host), [host]) if m != host]
        return host + (f' (+{", ".join(peers)})' if peers else '')

    def in_scope(self, host, scope):
        return scope in (None, '', 'GLOBAL') or self.dev[host].get('site') == scope

    def iface_info(self, host, iface):
        e = self.iface_entry(host, iface) if iface else None
        info = {'iface': iface, 'alias': None, 'ip': None, 'subnet': None, 'transit': False,
                'transit_reasons': [], 'upstream': (host, canon_if(iface or '')) in self.upstream}
        key = None
        if e:
            info['alias'] = e.get('alias') or (e.get('phys') if e.get('phys') and e.get('phys') != iface else None)
            info['ip'] = e['ip']
            if e.get('plen'):
                key = (e['plen'], ip2int(e['ip']) & plen_mask(e['plen']))
        if key is None and iface:
            key = self.segment_of(host, iface=iface)
        if key:
            info['subnet'] = f'{int2ip(key[1])}/{key[0]}'
            if key in self.transit:
                info['transit'] = True
                info['transit_reasons'] = self.transit[key]
        return info

    # ═══════════════════════════════════════════════════════════════════
    #  LOCATE
    # ═══════════════════════════════════════════════════════════════════

    def locate(self, query, scope='GLOBAL', sessions=True):
        res = self._locate_dispatch(query, scope)
        if res.get('type') == 'ip':
            try:
                self._annotate_nat(res, scope)
                self._annotate_dhcp(res, scope)
                if sessions and not os.environ.get('LAB_ANSIBLE_LOCATOR_NO_CONN'):
                    self._annotate_vpn_sessions(res, scope)
                    self._annotate_sessions(res, scope)
            except Exception as e:   # evidence only — never break the locate
                res.setdefault('warnings', []).append(f'NAT/session lookup failed: {e}')
            fw = res.get('firewall') or {}
            if fw.get('also_facing'):
                res.setdefault('warnings', []).append(
                    f"{len(fw['also_facing']) + 1} firewall HA groups face this address equally well "
                    f"({fw['host']}, " + ', '.join(x['host'] for x in fw['also_facing'])
                    + ') — no ARP entry or route specificity separates them; check which one owns the L2 segment')
        self._attach_provenance(res)
        effective_scope = 'GLOBAL' if any('answer comes from the global fleet' in w for w in res.get('warnings', [])) else scope
        considered = self._scope_hosts(effective_scope)
        res['coverage'] = {'scope': effective_scope, 'devices': len(considered),
            'without_runtime_routes': [h for h in considered if not self.dev[h].get('routes')],
            'without_config_backup': [h for h in considered if not self.dev[h].get('sources', {}).get('runcfg')],
            'devices_with_input_warnings': [h for h in considered if self.dev[h].get('read_errors')]}
        return res

    def _attach_provenance(self, res):
        """Expose selected device inputs; never label config as live state."""
        hosts = {x.get('host') for x in res.get('path', [])}
        for key in ('owner', 'firewall'):
            hosts.add((res.get(key) or {}).get('host'))
        hosts.discard(None)
        references = []
        if valid_ip(res.get('query', '')):
            ipi = ip2int(res['query'])
            for h, device in self.dev.items():
                for route in device.get('configured_routes', []):
                    if route['plen'] == 0 or (hosts and h not in hosts):
                        continue
                    if ipi & plen_mask(route['plen']) == ip2int(route['net']):
                        references.append({'host': h, 'prefix': f'{route["net"]}/{route["plen"]}',
                                           'next_hops': route['nhs'], 'vrf': route.get('vrf', 'default'), 'installed': 'not verified'})
        references.sort(key=lambda r: -int(r['prefix'].split('/')[1]))
        res['config_references'] = references[:100]
        if not hosts:
            hosts.update(r['host'] for r in references[:5])
        evidence = []
        input_warnings = []
        for host in sorted(hosts - {None}):
            d = self.dev.get(host, {})
            for kind, items in d.get('source_details', {}).items():
                if kind != 'meta':
                    evidence.extend(dict(item, host=host, kind=kind) for item in items)
            for warning in d.get('read_errors', [])[:5]:
                input_warnings.append(f'{host}: {warning}')
            if not d.get('routes'):
                res.setdefault('warnings', []).append(f'{host}: no operational routing table cached; config references do not prove reachability')
            owner = res.get('owner') or {}
            if owner.get('host') == host and any(e.get('src') == 'config' and e['name'] == owner.get('iface') for e in d.get('ifaces', [])):
                res.setdefault('warnings', []).append(f'{host}: interface address is declared in config; operational state not captured')
                res['confidence'] = min(res.get('confidence', 0), 60)
            age = d.get('age_days')
            if age is None:
                res.setdefault('warnings', []).append(f'{host}: harvest timestamp unknown')
            elif age > STALE_DAYS and not any(host in w and 'days old' in w for w in res.get('warnings', [])):
                res.setdefault('warnings', []).append(f'{host}: snapshot is {age:.1f} days old')
        query = res.get('query', '')
        if valid_ip(query):
            hits = self.nat_hits(query)
            if res.get('verdict') in ('NAT_VIP', 'NAT_POOL') and hits and all(rec.get('configured_only') for _, rec, _ in hits):
                res.setdefault('warnings', []).append('NAT matches are configuration-only; active translations and policy applicability are unverified')
                if res.get('verdict') in ('NAT_VIP', 'NAT_POOL'):
                    res['confidence'] = min(res.get('confidence', 0), 60)
        res['source_evidence'] = evidence
        res['input_warnings'] = input_warnings
        res['evidence_mode'] = 'offline snapshot; no live device query'

    def _locate_dispatch(self, query, scope):
        query = query.strip()
        try:
            if '/' in query and not query.endswith('/32'):
                res = self._locate_subnet(ipaddress.IPv4Network(query, strict=False), scope)
            else:
                res = self._locate_ip(str(ipaddress.IPv4Address(query.split('/')[0])), scope)
        except ValueError:
            return {'query': query, 'verdict': 'INVALID', 'confidence': 0, 'evidence': ['not an IPv4 address/subnet']}
        if res['verdict'] in ('UNKNOWN', 'DEFAULT_ONLY') and scope not in (None, '', 'GLOBAL'):
            g = self._locate_dispatch(query, 'GLOBAL')
            if g['verdict'] not in ('UNKNOWN', 'DEFAULT_ONLY'):
                g.setdefault('warnings', []).append(f'not found inside scope {scope}; answer comes from the global fleet')
                return g
        return res

    # ── NAT / session evidence ──────────────────────────────────────────
    def _real_iface(self, host, name):
        """Resolve a NAT/session interface label (ASA nameif, FortiGate alias) to the device interface name."""
        if not name or name in ('any', 'interface'):
            return None
        if self.iface_entry(host, name):
            return self.iface_entry(host, name)['name']
        low = name.lower()
        for e in self.dev[host].get('ifaces', []):
            if (e.get('alias') or '').lower() == low:
                return e['name']
        return name

    def nat_hits(self, ip, scope='GLOBAL'):
        """NAT records whose global (translated) or local (real) range contains ip.
        Returns [(host, rec, side)], one HA member per pair, most specific first."""
        ipi = ip2int(ip)
        seen, out = set(), []
        for h in sorted(self._scope_hosts(scope), key=lambda x: (not is_primary_name(x), x)):
            for r in self.dev[h].get('nat') or []:
                for side in ('g', 'l'):
                    if side + '0' in r and r[side + '0'] <= ipi <= r[side + '1']:
                        key = (self.ha_of[h], r['kind'], r.get('name'), r.get('g0'), r.get('g1'),
                               r.get('l0'), r.get('l1'), side)
                        if key in seen:
                            continue
                        seen.add(key)
                        out.append((h, r, side))
        out.sort(key=lambda x: (x[2] != 'g', x[1][x[2] + '1'] - x[1][x[2] + '0'],
                                x[1]['kind'] not in natp.NAT_GLOBAL_KINDS))
        return out

    @staticmethod
    def _nat_mapped(rec, ipi):
        """Real address behind a global address of a VIP/static range (same-size ranges map 1:1)."""
        if 'l0' not in rec:
            return None
        if rec['l0'] == rec['l1']:
            return int2ip(rec['l0'])
        if 'g0' in rec and rec['g1'] - rec['g0'] == rec['l1'] - rec['l0']:
            return int2ip(rec['l0'] + ipi - rec['g0'])
        return None

    def _nat_step(self, res, ip, ipi, scope, depth):
        """Step 1.6 — the IP is a translated (global) address that no interface owns."""
        hits = [x for x in self.nat_hits(ip, scope) if x[2] == 'g'
                and x[1]['g1'] - x[1]['g0'] < (1 << 24)]
        if not hits:
            return None
        statics = [x for x in hits if x[1]['kind'] in natp.NAT_GLOBAL_KINDS]
        pick = statics[0] if statics else hits[0]
        h, rec, _ = pick
        extif = self._real_iface(h, rec.get('extintf'))
        if rec['kind'] in natp.NAT_GLOBAL_KINDS:
            mapped = self._nat_mapped(rec, ipi)
            res.update(verdict='NAT_VIP', confidence=92,
                       owner=self._owner_block(h, extif, {'nat_to': mapped or natp.rec_range(rec, 'l') or None,
                                                          'nat_name': rec.get('name')}))
            if mapped and valid_ip(mapped) and depth < 1:
                inner = self._locate_ip(mapped, scope, depth + 1)
                res['nat_target'] = {k: inner.get(k) for k in ('verdict', 'owner', 'firewall', 'confidence')}
        else:
            res.update(verdict='NAT_POOL', confidence=88,
                       owner=self._owner_block(h, extif, {'pool_name': rec.get('name'),
                                                          'pool_range': natp.rec_range(rec, 'g'),
                                                          'pool_type': rec.get('pool_type')}))
        res['evidence'].append(f'{h}: ' + natp.describe_nat(rec))
        if res['verdict'] == 'NAT_POOL' and 'g0' in rec:
            lines, warns = self._range_context(h, rec['g0'], rec['g1'], ipi, scope, 'translated range')
            res['evidence'].extend(lines)
            res['warnings'].extend(warns)
        if rec.get('used_by'):
            ub = rec['used_by']
            for u in (ub if isinstance(ub, list) else [ub])[:6]:
                res['evidence'].append(f'  used by {u}')
        for h2, r2, _ in hits:
            if r2 is not rec:
                res['alternates'].append({'host': h2, 'iface': r2.get('extintf'), 'why': natp.describe_nat(r2)})
        res['alternates'] = res['alternates'][:5]
        res['firewall'] = res['owner']
        if res['verdict'] == 'NAT_POOL':
            res['warnings'].append('translated (pool) address — the real hosts behind it are only visible in the session list below')
        return res

    def _annotate_nat(self, res, scope):
        """Attach every NAT rule touching the IP; local-side matches explain 'who is this inside host'."""
        ip = res['query']
        hits = self.nat_hits(ip, scope)
        if not hits:
            return
        rows = []
        for h, r, side in hits[:12]:
            rows.append({'host': h, 'side': 'translated' if side == 'g' else 'real', 'kind': r['kind'],
                         'name': r.get('name'), 'global': natp.rec_range(r, 'g'), 'local': natp.rec_range(r, 'l'),
                         'extintf': r.get('extintf'), 'text': natp.describe_nat(r)})
        res['nat'] = rows
        local_only = [x for x in rows if x['side'] == 'real']
        if local_only and res['verdict'] not in ('NAT_POOL', 'NAT_VIP'):
            x = local_only[0]
            res['evidence'].append(f"{x['host']}: address is the real/local side of NAT — {x['text']}")

    def _conn_text(self, host, fname):
        path = os.path.join(CACHE_BASE, host, fname)
        try:
            st = os.stat(path)
        except OSError:
            return ''
        cache = self.__dict__.setdefault('_conn_cache', {})
        hit = cache.get(path)
        if hit and hit[0] == st.st_mtime_ns:
            return hit[1]
        try:
            text = read_vault_file(path) or ''
        except Exception:
            text = ''
        total = sum(len(v[1]) for v in cache.values()) + len(text)
        while cache and total > CONN_CACHE_BYTES:
            old = next(iter(cache))
            total -= len(cache.pop(old)[1])
        cache[path] = (st.st_mtime_ns, text)
        return text

    def sessions_for(self, ip, scope='GLOBAL', per_host=25):
        """Live session / translation rows mentioning ip, from the harvested connection tables."""
        out = []
        for h in self._scope_hosts(scope):
            vendor = self.dev[h].get('vendor')
            files = natp.CONN_FILES.get(vendor)
            if not files:
                continue
            total, rows, used = 0, [], []
            for f in files:
                text = self._conn_text(h, f)
                if not text:
                    continue
                used.append(f)
                t, recs = natp.find_conns(vendor, text, ip, limit=per_host)
                total += t
                for r in recs:
                    ifs = [self._real_iface(h, e['iface']) if e and e.get('iface') else None for e in (r['e1'], r['e2'])]
                    rows.append({'rec': r, 'line': natp.conn_line(r), 'roles': natp.conn_roles(r, ip), 'ifaces': ifs})
            if total:
                out.append({'host': h, 'vendor': vendor, 'files': used, 'total': total, 'rows': rows[:per_host],
                            'age_days': self.dev[h].get('age_days')})
        out.sort(key=lambda x: (not is_primary_name(x['host']), -x['total']))
        return out

    def _annotate_sessions(self, res, scope):
        found = self.sessions_for(res['query'], scope)
        if not found and res['verdict'] in ('UNKNOWN', 'DEFAULT_ONLY') and scope not in (None, '', 'GLOBAL'):
            found = self.sessions_for(res['query'], 'GLOBAL')
        if not found:
            return
        res['sessions'] = [{'host': f['host'], 'vendor': f['vendor'], 'total': f['total'], 'age_days': f['age_days'],
                            'rows': [{'line': r['line'], 'roles': [f'{a}' + (f' on {b}' if b else '') for a, b in r['roles']]}
                                     for r in f['rows']]} for f in found]
        if res['verdict'] in ('UNKNOWN', 'DEFAULT_ONLY'):
            # the IP itself is an endpoint (not just a translated address) -> the ingress interface says where it lives
            for f in found:
                for r in f['rows']:
                    for e, ifn in zip((r['rec']['e1'], r['rec']['e2']), r['ifaces']):
                        if e and e['ip'] == res['query'] and ifn:
                            res.update(verdict='SESSION_SEEN', confidence=55,
                                       owner=self._owner_block(f['host'], ifn))
                            res['firewall'] = res['owner']
                            res['evidence'].insert(0, f"{f['host']}: live session seen on {ifn} — {r['line']}")
                            res['warnings'].append('located only from the connection table (no route/ARP/NAT config explains it)')
                            return
            f = found[0]
            res.update(verdict='SESSION_SEEN', confidence=40)
            roles = sorted({a for r in f['rows'] for a, _ in r['roles']})
            res['evidence'].insert(0, f"{f['host']}: {f['total']} session(s) mention this IP ({', '.join(roles)}) — "
                                      f"no interface/route/NAT config explains it")

    def _owner_block(self, host, iface, extra=None):
        d = self.dev[host]
        b = {'host': host, 'ha': self.ha_label(host), 'site': d.get('site'), 'role': d.get('role'),
             'vendor': d.get('vendor'), 'age_days': d.get('age_days')}
        b.update(self.iface_info(host, iface))
        if extra:
            b.update(extra)
        return b

    def _scope_hosts(self, scope):
        return [h for h in self.dev if self.in_scope(h, scope)]

    def _firewall_walks(self, ipi, scope, max_plen=32):
        out = []
        for h in self._scope_hosts(scope):
            if self.dev[h]['role'] != 'firewall' or self.ha_of[h] != h:
                continue
            r = self.lpm(h, ipi, max_plen=max_plen)
            if not r or r['plen'] == 0:
                continue
            out.extend(self.walk(h, ipi, max_plen=max_plen))
        return out

    def _facing_firewall(self, owner_host, owner_iface, ipi, scope, max_plen=32):
        """The firewall that faces the IP: the owner itself, or the last firewall on the path to the owner.

        Several firewall HA groups can reach the same owner (multi-firewall sites). They are ranked by
        (1) a live ARP entry for the IP on that firewall (it is L2-adjacent), (2) fewest hops to the owner,
        (3) most specific route. Groups that are equal on all three are reported in `also_facing`."""
        if self.dev[owner_host]['role'] == 'firewall':
            return self._owner_block(owner_host, owner_iface, {'hops_to_owner': 0})
        og = self.ha_of[owner_host]
        ip = int2ip(ipi)
        per_fw = {}
        for t in self._firewall_walks(ipi, scope, max_plen):
            hosts = [self.ha_of[c['host']] for c in t['chain']]
            if og not in hosts:
                continue
            idx = hosts.index(og)
            fw_hops = [(i, c) for i, c in enumerate(t['chain'][:idx]) if self.dev[c['host']]['role'] == 'firewall']
            if not fw_hops:
                continue
            i, c = fw_hops[-1]
            dist = idx - i
            g = self.ha_of[c['host']]
            arp = next((self.arp_idx[m][ip] for m in self.ha_members.get(g, [c['host']])
                        if ip in self.arp_idx.get(m, {})), None)
            rank = (arp is None, dist, -c['plen'])
            if g not in per_fw or rank < per_fw[g][0]:
                per_fw[g] = (rank, c, dist, arp)
        if not per_fw:
            return None
        ranked = sorted(per_fw.values(), key=lambda x: x[0])
        rank, c, dist, arp = ranked[0]
        extra = {'hops_to_owner': dist, 'next_hop': c['nh'], 'route': c['route']}
        if arp:
            extra['arp_mac'] = arp['mac']
            extra['facing_basis'] = 'arp'
        else:
            extra['facing_basis'] = 'path'
        ties = [x for x in ranked[1:] if x[0] == rank]
        if ties:
            extra['also_facing'] = [{'host': x[1]['host'], 'iface': x[1]['out'], 'dist': x[2]} for x in ties]
        others = [x for x in ranked[1:] if x[0] != rank][:3]
        if others:
            extra['other_firewalls'] = [{'host': x[1]['host'], 'iface': x[1]['out'], 'dist': x[2],
                                         'arp': x[3] is not None, 'route': x[1]['route']} for x in others]
        return self._owner_block(c['host'], c['out'], extra)

    # ═══════════════════════════════════════════════════════════════════
    #  VPN / pool / tunnel / DHCP evidence (running-config backups)
    # ═══════════════════════════════════════════════════════════════════

    POOL_KIND_TEXT = {
        'ssl-vpn': 'SSL-VPN client pool',
        'ipsec-modecfg': 'IPsec dial-up mode-config pool',
        'ra-vpn': 'remote-access VPN pool',
        'vpn-static-ip': 'statically assigned VPN client address',
        'address-pool': 'address pool (no VPN configuration references it)',
    }

    @staticmethod
    def _rng_plen(s, e):
        return 32 - (e - s).bit_length()

    def _pool_hits(self, ipi, scope):
        """VPN pools containing ip: one per HA group + pool, narrowest range first."""
        seen, out = set(), []
        for h in sorted(self._scope_hosts(scope), key=lambda x: (not is_primary_name(x), x)):
            for p in self.dev[h].get('pools') or []:
                if p['start_int'] <= ipi <= p['end_int']:
                    key = (self.ha_of[h], p.get('context'), p.get('name'), p['start_int'], p['end_int'])
                    if key not in seen:
                        seen.add(key)
                        out.append((h, p))
        out.sort(key=lambda x: (x[1]['end_int'] - x[1]['start_int'], not is_primary_name(x[0]), x[0]))
        return out

    def _route_check(self, h, ipi, scope, cap=40):
        """Do the other same-site devices route `ipi` toward firewall/router h (HA group)? ->
        (reach, via_default, misses, total)"""
        g = self.ha_of[h]
        site = self.dev[h].get('site')
        reach, via_default, misses, total = [], [], [], 0
        for st in self.dev:
            if self.ha_of[st] != st or st == g or not self.rt.get(st):
                continue
            if self.dev[st].get('site') != site or self.dev[st]['role'] not in ('firewall', 'router', 'switch'):
                continue
            total += 1
            if total > cap:
                total -= 1
                break
            terms = self.walk(st, ipi)
            hit = None
            for t in terms:
                hs = [self.ha_of[c['host']] for c in t['chain']]
                if g in hs:
                    hit = (t, hs.index(g))
                    break
            if hit:
                t, idx = hit
                if idx > 0 and t['chain'][idx - 1]['plen'] <= 1:
                    via_default.append(st)
                reach.append(st)
            elif terms:
                t = terms[0]
                misses.append({'host': st, 'ends': t['host'], 'kind': t['kind'], 'plen': t['plen']})
        return reach, via_default, misses, total

    def _range_context(self, h, s, e, ipi, scope, label):
        """Where does an address range (VPN pool / NAT pool) live relative to firewall h?
        Returns (evidence lines, warnings)."""
        lines, warns = [], []
        inside, partial = None, None
        for ent in self.dev[h].get('ifaces', []):
            if self._internal_if(ent) or not ent.get('plen') or ent['plen'] < 8:
                continue
            m = plen_mask(ent['plen'])
            n = ip2int(ent['ip']) & m
            top = n | (~m & 0xFFFFFFFF)
            if n <= s and e <= top:
                inside = (ent, n)
                break
            if s <= top and e >= n and partial is None:
                partial = (ent, n)
        if inside:
            ent, n = inside
            lines.append(f"{h}: {label} sits inside connected subnet {int2ip(n)}/{ent['plen']} on {ent['name']} "
                         f"(same-segment range — the firewall answers ARP for it, neighbours reach it at L2)")
        elif partial:
            ent, n = partial
            lines.append(f"{h}: {label} partly overlaps connected subnet {int2ip(n)}/{ent['plen']} on {ent['name']}")
            warns.append(f'{label} overlaps an interface subnet only partially — check for address conflicts')
        else:
            lines.append(f'{h}: {label} is NOT part of any connected subnet on {h} — it is a routed range, '
                         f'so upstream/downstream devices must route it to {h}')
            reach, via_default, misses, total = self._route_check(h, ipi, scope)
            if total:
                msg = f'route check: {len(reach)}/{total} same-site device(s) route {int2ip(ipi)} toward {self.ha_label(h)}'
                if via_default:
                    msg += f' ({len(via_default)} only via a default route)'
                lines.append(msg)
                bad = [m for m in misses if m['plen'] > 1]
                for m in bad[:3]:
                    warns.append(f"{m['host']} has a more specific {m['kind']} /{m['plen']} route for {int2ip(ipi)} "
                                 f"that ends at {m['ends']}, not at {h} — return traffic may bypass the firewall "
                                 f"that owns the range")
                if reach and len(via_default) == len(reach):
                    warns.append(f'no device has a specific route for this range — it only works because of '
                                 f'default routes toward {h}')
                if total and not reach:
                    warns.append(f'no managed device routes this range to {h}; only the upstream (unmanaged) '
                                 f'side can be delivering traffic to it')
        return lines, warns

    def _vpn_sessions(self, ip, scope, hosts=None):
        out = []
        for h in (hosts or self._scope_hosts(scope)):
            if self.dev[h].get('vendor') != 'asa':
                continue
            text = self._conn_text(h, 'vpn_anyconnect.txt')
            if not text:
                continue
            for r in cfgp.find_anyconnect(text, ip):
                r['host'] = h
                out.append(r)
        return out

    def _vpn_pool_step(self, res, ip, ipi, scope):
        hits = self._pool_hits(ipi, scope)
        if not hits:
            return None
        h, p = hits[0]
        kind = p.get('kind') or 'ra-vpn'
        desc = cfgp.fmt_range(p['start_int'], p['end_int'])
        iface = self._real_iface(h, p.get('iface')) if p.get('iface') else None
        extra = {'pool_name': p['name'], 'pool_range': desc, 'pool_kind': kind, 'pool_via': p.get('via') or [],
                 'pool_policy': p.get('policy') or []}
        if p.get('user'):
            extra['pool_user'] = p['user']
        res.update(verdict='VPN_POOL', confidence=95, owner=self._owner_block(h, iface, extra))
        what = self.POOL_KIND_TEXT.get(kind, 'VPN pool')
        if kind == 'vpn-static-ip':
            res['evidence'].append(f'{h}: {ip} is the fixed address of VPN user "{p.get("user")}" ({what})')
        else:
            res['evidence'].append(f'{h}: IP is within {what} "{p["name"]}" ({desc})')
        via = []
        if p.get('via'):
            via.append('via ' + ', '.join(p['via']))
        if p.get('policy'):
            via.append('policy/portal ' + ', '.join(p['policy']))
        if iface:
            via.append(f'terminating on {iface}')
        if via:
            res['evidence'].append(f'{h}: ' + '; '.join(via))
        lines, warns = self._range_context(h, p['start_int'], p['end_int'], ipi, scope, 'VPN pool')
        res['evidence'].extend(lines)
        res['warnings'].extend(warns)
        sess = self._vpn_sessions(ip, scope, [m for m in self.ha_members.get(self.ha_of[h], [h])])
        if sess:
            r = sess[0]
            res['vpn_session'] = sess
            res['evidence'].append(f"{r['host']}: live AnyConnect session — user {r.get('user')} from public IP "
                                   f"{r.get('public')} (tunnel-group {r.get('tunnel_group')}, "
                                   f"policy {r.get('group_policy')}, since {r.get('login')})")
        for h2, p2 in hits[1:]:
            res['alternates'].append({'host': h2, 'iface': p2.get('iface'),
                                      'why': f'also in {self.POOL_KIND_TEXT.get(p2.get("kind"), "VPN pool")} '
                                             f'"{p2["name"]}" ({cfgp.fmt_range(p2["start_int"], p2["end_int"])})'})
            if self.ha_of[h2] != self.ha_of[h]:
                res['warnings'].append(f'pool range also configured on {h2} ("{p2["name"]}") — overlapping VPN pools')
        res['alternates'] = res['alternates'][:5]
        res['firewall'] = self._facing_firewall(h, iface, ipi, scope)
        if res['firewall'] and res['firewall']['host'] == h:
            res['firewall']['next_hop'] = None
        who = f'VPN user {p["user"]}' if p.get('user') else 'VPN client / remote access'
        res['next_hop'] = {'ip': None, 'identity': who}
        return res

    PEER_UPGRADE = ('UNKNOWN', 'DEFAULT_ONLY', 'ROUTED', 'SESSION_SEEN')

    def _tunnel_hits(self, ipi, scope):
        seen, out = set(), []
        for s_, e_, h, t in self.tun_remote:
            if s_ <= ipi <= e_ and self.in_scope(h, scope):
                key = (self.ha_of[h], t['name'], s_, e_)
                if key not in seen:
                    seen.add(key)
                    out.append((h, t, s_, e_))
        out.sort(key=lambda x: (x[3] - x[2], not is_primary_name(x[0]), x[0]))
        return out

    def _tunnel_iface(self, h, t):
        return self._real_iface(h, t.get('iface') or t.get('tun_if')) if (t.get('iface') or t.get('tun_if')) else None

    def _tunnel_step(self, res, ip, ipi, scope):
        """Step 4 — IPsec peers and policy-based / selector-defined remote networks."""
        v = res['verdict']
        peers = {}
        for h, t in self.tun_peer.get(ip, []):
            if self.in_scope(h, scope):
                peers.setdefault((self.ha_of[h], t['name']), (h, t))
        if peers:
            h, t = sorted(peers.values(), key=lambda x: (not is_primary_name(x[0]), x[0]))[0]
            iface = self._real_iface(h, t.get('iface')) if t.get('iface') else None
            rem = ', '.join(r['txt'] for r in (t.get('remotes') or [])[:4]) or 'route-based / dynamic (no static selector)'
            names = sorted({x[1]['name'] for x in peers.values() if self.ha_of[x[0]] == self.ha_of[h]})
            line = (f'{h}: {ip} is the configured IPsec peer of tunnel {", ".join(chr(34) + n + chr(34) for n in names)} '
                    f'({t.get("kind")}) — encrypted traffic leaves {h}' + (f' on {iface}' if iface else '')
                    + f'; remote networks: {rem}')
            if v in self.PEER_UPGRADE:
                if res.get('owner'):
                    res['alternates'].insert(0, {'host': res['owner']['host'], 'iface': res['owner'].get('iface'),
                                                 'why': f'{v} answer from routing'})
                res.update(verdict='VPN_PEER', confidence=90,
                           owner=self._owner_block(h, iface, {'tunnel': t['name'], 'peer': ip,
                                                              'tunnel_kind': t.get('kind')}))
                res['evidence'].insert(0, line)
                res['firewall'] = self._facing_firewall(h, iface, ipi, scope) if \
                    self.dev[h]['role'] != 'firewall' else res['owner']
                res['next_hop'] = {'ip': ip, 'identity': 'remote IPsec gateway'}
                res['path'] = []
                res['alternates'] = res['alternates'][:5]
                return res
            res['evidence'].append(line)
            res['tunnel_peer'] = [{'host': x[0], 'tunnel': x[1]['name'], 'kind': x[1].get('kind')}
                                  for x in peers.values()][:6]

        if v == 'VPN_REMOTE' and res.get('owner'):
            self._enrich_vpn_remote(res, ipi, scope)
            return res
        if v not in ('UNKNOWN', 'DEFAULT_ONLY', 'ROUTED'):
            return res
        hits = self._tunnel_hits(ipi, scope)
        if not hits:
            return res
        routed_plen = -1
        if v == 'ROUTED' and res.get('best_prefix'):
            routed_plen = int(res['best_prefix'].split('/')[1])
        elif v == 'DEFAULT_ONLY':
            routed_plen = 0
        h, t, s_, e_ = hits[0]
        sel_plen = self._rng_plen(s_, e_)
        if v == 'ROUTED' and sel_plen < routed_plen:
            res['evidence'].append(f'{h}: a tunnel selector for tunnel "{t["name"]}" '
                                   f'({cfgp.fmt_range(s_, e_)}) also matches, but the routed prefix is more specific')
            return res
        iface = self._tunnel_iface(h, t)
        peer = t.get('peer')
        if res.get('owner'):
            res['alternates'].insert(0, {'host': res['owner']['host'], 'iface': res['owner'].get('iface'),
                                         'why': f'{v} answer from routing ({res.get("best_prefix") or "no specific route"})'})
        res.update(verdict='VPN_REMOTE', confidence=88 if v != 'UNKNOWN' else 85,
                   owner=self._owner_block(h, iface, {'tunnel': t['name'], 'peer': peer,
                                                      'tunnel_kind': t.get('kind'),
                                                      'remote_selector': cfgp.fmt_range(s_, e_)}))
        res['evidence'].insert(0, f'{h}: {ip} is inside the remote selector {cfgp.fmt_range(s_, e_)} of IPsec tunnel '
                                  f'"{t["name"]}" ({t.get("kind")}, peer {peer or "?"}'
                                  + (f', via {iface}' if iface else '') + ')')
        res['next_hop'] = {'ip': peer if peer and valid_ip(peer) else None,
                           'identity': f'IPsec peer {peer or "?"} via tunnel {t["name"]}'}
        res['path'] = []
        res['best_device'] = h
        res['firewall'] = res['owner'] if self.dev[h]['role'] == 'firewall' else self._facing_firewall(h, iface, ipi, scope)
        for h2, t2, a2, b2 in hits[1:]:
            if self.ha_of[h2] == self.ha_of[h] and t2['name'] == t['name']:
                continue
            res['alternates'].append({'host': h2, 'iface': self._tunnel_iface(h2, t2),
                                      'why': f'selector {cfgp.fmt_range(a2, b2)} of tunnel "{t2["name"]}" '
                                             f'(peer {t2.get("peer") or "?"})'})
            res['warnings'].append(f'remote selectors of several tunnels match ({h2} "{t2["name"]}") — overlapping VPN networks')
        res['alternates'] = res['alternates'][:5]
        if res.get('best_prefix') is None and v in ('UNKNOWN', 'DEFAULT_ONLY'):
            res['warnings'].append('no routing-table entry — reachability relies on the crypto-map / selector '
                                   '(policy-based VPN); verify the tunnel is up')
        return res

    def _enrich_vpn_remote(self, res, ipi, scope):
        o = res['owner']
        h, iface = o['host'], o.get('iface')
        c = canon_if(iface or '')
        for t in self.dev[h].get('tunnels') or []:
            if c and (canon_if(t.get('tun_if') or '') == c or canon_if(t['name']) == c):
                rem = ', '.join(r['txt'] for r in (t.get('remotes') or [])[:4]) or 'dynamic / 0.0.0.0'
                res['evidence'].append(f'{h}: egress {iface} is IPsec tunnel "{t["name"]}" ({t.get("kind")}, '
                                       f'peer {t.get("peer") or "?"}); remote networks: {rem}')
                o.update(tunnel=t['name'], peer=t.get('peer'), tunnel_kind=t.get('kind'))
                if t.get('peer') and valid_ip(t['peer']):
                    res['next_hop'] = {'ip': t['peer'], 'identity': f'IPsec peer {t["peer"]} via tunnel {t["name"]}'}
                return
        res['warnings'].append(f'{iface} is a tunnel interface but no IPsec tunnel with that name was found in the '
                               f'{h} running-config backup')

    def _annotate_dhcp(self, res, scope):
        ip = res['query']
        ipi = ip2int(ip)
        rows = []
        for s_, e_, h, r in self.dhcp_rng:
            if s_ <= ipi <= e_ and self.in_scope(h, scope):
                row = {'host': h, 'name': r.get('name'), 'range': cfgp.fmt_range(s_, e_),
                       'iface': r.get('iface') or ', '.join(r.get('ifaces') or []) or None, 'gw': r.get('gw')}
                same = next((x for x in rows if (x['name'], x['range'], x['iface'], x['gw']) ==
                             (row['name'], row['range'], row['iface'], row['gw'])), None)
                if same:
                    same['host'] += f" (+{h})"   # HA mate carrying the identical scope
                else:
                    rows.append(row)
        if not rows:
            return
        res['dhcp'] = rows[:4]
        r = rows[0]
        res['evidence'].append(f"{r['host']}: address is inside DHCP scope \"{r['name']}\" ({r['range']})"
                               + (f" on {r['iface']}" if r['iface'] else ''))
        res['warnings'].append('dynamic DHCP address — the holder can change; use the ARP/MAC entry and the DHCP '
                               'lease table to identify the current host')

    def _annotate_vpn_sessions(self, res, scope):
        if res['verdict'] == 'VPN_POOL' or res.get('vpn_session'):
            return
        sess = self._vpn_sessions(res['query'], scope)
        if not sess:
            return
        r = sess[0]
        res['vpn_session'] = sess
        line = (f"{r['host']}: live AnyConnect session — user {r.get('user')} from public IP {r.get('public')} "
                f"(tunnel-group {r.get('tunnel_group')}, policy {r.get('group_policy')})")
        if res['verdict'] in ('UNKNOWN', 'DEFAULT_ONLY', 'SESSION_SEEN'):
            res.update(verdict='VPN_POOL', confidence=85, owner=self._owner_block(r['host'], None, {
                'pool_name': r.get('tunnel_group'), 'pool_range': None, 'pool_kind': 'ra-vpn'}))
            res['firewall'] = res['owner']
            res['next_hop'] = {'ip': None, 'identity': f"VPN user {r.get('user')}"}
            res['warnings'].append('the pool is not in the cached config — located from the live VPN session table only')
            res['evidence'].insert(0, line)
        else:
            res['evidence'].append(line)

    def _locate_ip(self, ip, scope, _depth=0):
        res = self._locate_ip_base(ip, scope, _depth)
        # IPsec peer / selector-defined remote networks (policy-based VPN has no route to follow)
        return self._tunnel_step(res, ip, ip2int(ip), scope)

    def _locate_ip_base(self, ip, scope, _depth=0):
        ipi = ip2int(ip)
        res = {'query': ip, 'type': 'ip', 'verdict': 'UNKNOWN', 'owner': None, 'firewall': None,
               'next_hop': None, 'path': [], 'confidence': 0, 'evidence': [], 'alternates': [], 'warnings': []}

        # ── 1. Interface / VIP ownership ──────────────────────────────────
        owners = [o for o in self.ip_owner.get(ip, []) if self.in_scope(o[0], scope)]
        if owners:
            order = {'iface': 0, 'vip': 1, 'standby': 2, 'natvip': 3, 'mgmt': 4}
            owners.sort(key=lambda o: (order.get(o[2], 9), self.dev[o[0]]['role'] != 'firewall',
                                       not is_primary_name(o[0])))
            h, ifn, how = owners[0]
            if how == 'natvip':
                vip = next((v for v in self.dev[h].get('vips', []) if (v.get('extip') or '').split('-')[0] == ip), {})
                res.update(verdict='NAT_VIP', confidence=95,
                           owner=self._owner_block(h, ifn if ifn != 'any' else None, {'nat_to': vip.get('mapped')}))
                res['evidence'].append(f'{h}: firewall VIP "{vip.get("name")}" {ip} → {vip.get("mapped")} (extintf {ifn})')
                mapped = (vip.get('mapped') or '').split('-')[0]
                if valid_ip(mapped):
                    inner = self._locate_ip(mapped, scope, _depth + 1) if _depth < 1 else {}
                    res['nat_target'] = {k: inner.get(k) for k in ('verdict', 'owner', 'firewall', 'confidence')}
                res['firewall'] = res['owner']
                return res
            label = {'iface': 'interface IP', 'vip': 'HSRP/VRRP virtual IP', 'standby': 'HA standby IP',
                     'mgmt': 'management IP (inventory)'}[how]
            res.update(verdict='INTERFACE_IP', confidence=100 if how in ('iface', 'vip', 'standby') else 90,
                       owner=self._owner_block(h, ifn if how != 'mgmt' else None))
            res['evidence'].append(f'{h}: {label} on {ifn}')
            for o in owners[1:4]:
                if self.ha_of[o[0]] != self.ha_of[h]:
                    res['alternates'].append({'host': o[0], 'iface': o[1], 'why': f'also configured ({o[2]})'})
                    res['warnings'].append(f'{ip} is also configured on {o[0]} {o[1]} — duplicate address?')
                    res['confidence'] = 80
            res['firewall'] = self._facing_firewall(h, ifn, ipi, scope)
            return res

        # ── 1.5. VPN client pools (SSL-VPN / IPsec mode-cfg / AnyConnect / EzVPN / Junos RA) ──
        vpn_res = self._vpn_pool_step(res, ip, ipi, scope)
        if vpn_res:
            return vpn_res

        # ── 1.6. NAT pools / VIP ranges / static NAT (translated addresses) ──
        nat_res = self._nat_step(res, ip, ipi, scope, _depth)
        if nat_res:
            return nat_res

        # ── 2. Connected segment (+ ARP) ──────────────────────────────────
        cands = []
        for plen in self.seg_plens:
            n = ipi & plen_mask(plen)
            members = self.seg[plen].get(n)
            if not members:
                continue
            for h, (ifn, ifip) in members.items():
                if not self.in_scope(h, scope):
                    continue
                if plen < 31 and (ipi == n or ipi == n | (~plen_mask(plen) & 0xFFFFFFFF)):
                    continue  # network / broadcast address
                a = self.arp_idx.get(h, {}).get(ip)
                arp_ok = bool(a) and (not a.get('iface') or canon_if(a['iface']) == canon_if(ifn))
                cands.append({'host': h, 'iface': ifn, 'plen': plen, 'net': n, 'arp': a if arp_ok else None,
                              'transit': (plen, n) in self.transit})
        if cands:
            best_per_group = {}
            for c in cands:
                g = self.ha_of[c['host']]
                cur = best_per_group.get(g)
                rank = (c['arp'] is not None, c['plen'], is_primary_name(c['host']))
                if cur is None or rank > cur[0]:
                    best_per_group[g] = (rank, c)
            pool = [v[1] for v in best_per_group.values()]
            pool.sort(key=lambda c: (c['arp'] is not None, c['plen'], self.dev[c['host']]['role'] == 'firewall',
                                     not c['transit'], -(self.dev[c['host']].get('age_days') or 0)), reverse=True)
            top = pool[0]
            h = top['host']
            seg_key = (top['plen'], top['net'])
            conf = 80 + (15 if top['arp'] else 0) + (3 if self.dev[h]['role'] == 'firewall' else 0)
            ev = [f'{h}: {int2ip(top["net"])}/{top["plen"]} is directly connected on {top["iface"]}']
            if top['arp']:
                ev.append(f'{h}: ARP {ip} → {top["arp"]["mac"]} on {top["arp"].get("iface") or top["iface"]}'
                          + (' (HSRP/VRRP virtual MAC)' if VIRTUAL_MAC_RE.match(top['arp']['mac']) else ''))
            else:
                ev.append('no ARP entry for this IP in the cache (host idle, down, or unused address)')
            verdict = 'CONNECTED_HOST'
            if top['transit']:
                users = self.nh_users.get(ip, {})
                attached = sorted({self.ha_members[self.ha_of[c['host']]][0] for c in pool})
                if users:
                    verdict = 'TRANSIT_PEER'
                    conf -= 12
                    ev.append(f'{ip} is used as a routing next-hop by '
                              + ', '.join(f'{u} ({n} routes)' for u, n in sorted(users.items(), key=lambda x: -x[1])[:4]))
                elif top['arp']:
                    # live end-host on a segment that is ALSO used between devices (shared server LAN)
                    conf -= 5
                    res['warnings'].append(f'segment is shared by {len(attached)} managed device(s) ('
                                           + ', '.join(attached[:5]) + ') and also carries inter-device routing')
                else:
                    verdict = 'TRANSIT_SEGMENT'
                    conf -= 12
                ev.append('segment is a transit link: ' + '; '.join(self.transit[seg_key]))
            same = [c for c in pool[1:] if c['plen'] == top['plen'] and c['net'] == top['net']]
            if same and not top['arp']:
                conf -= 8
            for c in pool[1:6]:
                res['alternates'].append({'host': c['host'], 'iface': c['iface'],
                                          'why': f'{int2ip(c["net"])}/{c["plen"]} connected'
                                                 + (' + ARP' if c['arp'] else '')})
            if top['arp'] and VIRTUAL_MAC_RE.match(top['arp']['mac']):
                res['warnings'].append('ARP MAC is an HSRP/VRRP virtual MAC — this IP is a gateway VIP of an unmanaged router pair')
            if (self.dev[h].get('age_days') or 0) > STALE_DAYS:
                res['warnings'].append(f'{h} cache is {self.dev[h]["age_days"]:.0f} days old')
                conf -= 5
            res.update(verdict=verdict, confidence=max(5, min(99, conf)),
                       owner=self._owner_block(h, top['iface'], {'mac': top['arp']['mac'] if top['arp'] else None}))
            res['evidence'] = ev
            res['next_hop'] = {'ip': None, 'identity': f'directly attached on {top["iface"]} (L2 adjacent)'}
            res['firewall'] = self._facing_firewall(h, top['iface'], ipi, scope)
            return res

        # ── 3. Routed: walk every device's tables, find the last managed hop ──
        return self._routed(res, ipi, 32, scope)

    def _score_terminal(self, t):
        """
        Score where a walk ended. Prefix specificity dominates (a /24 learned at
        one site beats a /8 summary elsewhere); route kind adds trust. Exiting
        through a transit segment toward an UNMANAGED peer is not penalised —
        that peer is simply the edge of what the cache can see.
        """
        kind = t['kind']
        iface = t.get('iface')
        transit = bool(iface) and self.is_transit(t['host'], iface)
        base = {'connected': 90, 'local': 90, 'vpn': 86, 'static': 80, 'blackhole': 35,
                'loop': 10, 'no-route': 10}
        s = base.get(kind, 80 if kind in DYNAMIC_KINDS else 70)
        if t['plen'] == 0:
            return min(s, 25), transit
        s += round(min(24, max(0, t['plen'] - 8)) * 0.6)
        return s, transit

    def _routed(self, res, ipi, max_plen, scope):
        terms, default_only = [], []
        for h in self._scope_hosts(scope):
            if self.ha_of[h] != h and self.rt.get(self.ha_of[h]):
                continue   # walk each HA pair once (primary)
            r = self.lpm(h, ipi, max_plen=max_plen)
            if not r:
                continue
            if r['plen'] <= 1:
                default_only.append((h, r))
                continue
            for t in self.walk(h, ipi, max_plen=max_plen):
                t['start'] = h
                terms.append(t)
        if not terms:
            res['verdict'] = 'DEFAULT_ONLY' if default_only else 'UNKNOWN'
            res['confidence'] = 20 if default_only else 0
            fws = [(h, r) for h, r in default_only if self.dev[h]['role'] == 'firewall'][:6]
            for h, r in fws or default_only[:6]:
                nh = r['nhs'][0] if r['nhs'] else {}
                res['alternates'].append({'host': h, 'iface': nh.get('iface'),
                                          'why': f'default route via {nh.get("ip")}'})
            res['evidence'].append('no managed device has a specific route — the address is outside the managed '
                                   'domain (internet / partner / unrouted) and follows the default route'
                                   if default_only else 'no device in scope has any route to this address')
            return res

        groups = {}
        for t in terms:
            s, transit = self._score_terminal(t)
            key = (self.ha_of[t['host']], canon_if(t.get('iface') or ''), t.get('nh'))
            g = groups.setdefault(key, {'t': t, 'score': s, 'transit': transit, 'starts': set(), 'best_plen': t['plen']})
            g['starts'].add(self.ha_of[t['start']])
            if s > g['score'] or (s == g['score'] and len(t['chain']) < len(g['t']['chain'])):
                g['t'], g['score'] = t, s
        for g in groups.values():
            g['total'] = g['score'] + min(10, 3 * (len(g['starts']) - 1))
        ranked = sorted(groups.values(), key=lambda g: (g['total'], g['best_plen']), reverse=True)
        top = ranked[0]
        t = top['t']
        h, iface = t['host'], t.get('iface')
        res['owner'] = self._owner_block(h, iface)
        res['next_hop'] = self.describe_nh(h, t.get('nh'), iface)
        res['path'] = t['chain']
        verdict = {'vpn': 'VPN_REMOTE', 'blackhole': 'BLACKHOLE', 'connected': 'ROUTED_CONNECTED',
                   'loop': 'ROUTING_LOOP'}.get(t['kind'], 'ROUTED')
        conf = top['total']
        if len(ranked) > 1 and ranked[1]['total'] >= top['total'] - 3 and \
                self.ha_of[ranked[1]['t']['host']] != self.ha_of[h]:
            conf -= 10
            res['warnings'].append('another device is an almost equally good candidate — see alternates')
        if top['transit']:
            res['evidence'].append(f'{iface} is a shared/transit segment; the address lives beyond the '
                                   f'unmanaged next hop {t.get("nh")}')
        res['verdict'] = verdict
        res['confidence'] = max(5, min(97, conf))
        r = t['route']
        res['best_device'] = h
        res['best_prefix'] = f"{r['net']}/{r['plen']}"
        res['evidence'].append(f'{h}: {route_summary(r)}')
        res['evidence'].append(f'{len(top["starts"])} device(s)/HA-pair(s) converge on this exit '
                               f'(walked from {len(set(x["start"] for x in terms))} starting devices)')
        if len(t['chain']) > 1:
            res['evidence'].append('path: ' + ' → '.join(f'{c["host"]}[{c["out"]}]' for c in t['chain']))
        for g in ranked[1:6]:
            gt = g['t']
            res['alternates'].append({'host': gt['host'], 'iface': gt.get('iface'),
                                      'why': f'{gt["kind"]} /{gt["plen"]} via {gt.get("nh") or "-"} '
                                             f'(score {g["total"]}, {len(g["starts"])} start(s))'})
        res['firewall'] = self._facing_firewall(h, iface, ipi, scope, max_plen)
        if res['firewall'] and res['firewall']['host'] == h:
            res['firewall']['next_hop'] = t.get('nh')
        return res

    def _locate_subnet(self, net, scope):
        n, plen = int(net.network_address), net.prefixlen
        res = {'query': str(net), 'type': 'subnet', 'verdict': 'UNKNOWN', 'owner': None, 'firewall': None,
               'next_hop': None, 'path': [], 'confidence': 0, 'evidence': [], 'alternates': [],
               'fragments': [], 'warnings': []}
        exact, covering, inside = [], [], []
        for sp in self.seg_plens:
            for sn, members in self.seg[sp].items():
                if sp == plen and sn == n:
                    exact += [(h, m[0], sp, sn) for h, m in members.items()]
                elif sp < plen and n & plen_mask(sp) == sn:
                    covering += [(h, m[0], sp, sn) for h, m in members.items()]
                elif sp > plen and sn & plen_mask(plen) == n:
                    inside += [(h, m[0], sp, sn) for h, m in members.items()]
        exact = [x for x in exact if self.in_scope(x[0], scope)]
        covering = [x for x in covering if self.in_scope(x[0], scope)]
        inside = [x for x in inside if self.in_scope(x[0], scope)]

        def pick(lst):
            lst = sorted(lst, key=lambda x: (x[2], self.dev[x[0]]['role'] == 'firewall',
                                             (x[2], x[3]) not in self.transit, is_primary_name(x[0])), reverse=True)
            return lst[0]

        def arp_count(h, sp, sn):
            m = plen_mask(sp)
            return sum(1 for a in self.dev[h].get('arp', []) if ip2int(a['ip']) & m == sn)

        if exact or covering:
            h, ifn, sp, sn = pick(exact or covering)
            transit = (sp, sn) in self.transit
            res['verdict'] = ('TRANSIT_SEGMENT' if transit else 'CONNECTED_SUBNET') if exact else 'PART_OF_SEGMENT'
            res['confidence'] = 95 if exact and not transit else 85 if exact else 80
            res['owner'] = self._owner_block(h, ifn)
            res['evidence'].append(f'{h}: {int2ip(sn)}/{sp} directly connected on {ifn}'
                                   + ('' if exact else f' (covers {net})'))
            arps = arp_count(h, sp, sn)
            res['evidence'].append(f'{arps} live ARP entr{"y" if arps == 1 else "ies"} in that segment on {h}')
            if transit:
                res['evidence'].append('transit link: ' + '; '.join(self.transit[(sp, sn)]))
            for x in (exact or covering):
                if self.ha_of[x[0]] != self.ha_of[h]:
                    res['alternates'].append({'host': x[0], 'iface': x[1], 'why': f'{int2ip(x[3])}/{x[2]} connected'})
            res['next_hop'] = {'ip': None, 'identity': f'directly attached on {ifn}'}
            res['firewall'] = self._facing_firewall(h, ifn, n, scope, plen)
        else:
            self._routed(res, n, plen, scope)
            if res['verdict'] == 'ROUTED':
                res['verdict'] = 'ROUTED_SUBNET'

        # fragments: connected pieces + more-specific routes inside the subnet
        seen = set()
        for h, ifn, sp, sn in sorted(inside, key=lambda x: (x[3], x[2])):
            g = (self.ha_of[h], sp, sn)
            if g in seen:
                continue
            seen.add(g)
            res['fragments'].append({'subnet': f'{int2ip(sn)}/{sp}', 'host': h, 'iface': ifn, 'how': 'connected',
                                     'transit': (sp, sn) in self.transit})
        frag_routes = defaultdict(list)
        for h in self._scope_hosts(scope):
            if self.ha_of[h] != h:
                continue
            for rp in self.rt_plens.get(h, []):
                if rp <= plen:
                    break
                for rn, rs in self.rt[h][rp].items():
                    if rn & plen_mask(plen) == n:
                        r = rs[0]
                        if r['kind'] not in ('connected', 'local'):
                            frag_routes[h].append(r)
        for h, rs in sorted(frag_routes.items(), key=lambda x: -len(x[1]))[:8]:
            ex = ', '.join(f'{r["net"]}/{r["plen"]}' for r in rs[:3])
            res['fragments'].append({'subnet': f'{len(rs)} more-specific route(s): {ex}' + (' …' if len(rs) > 3 else ''),
                                     'host': h, 'iface': (rs[0]['nhs'][0].get('iface') if rs[0]['nhs'] else None),
                                     'how': rs[0]['kind'], 'transit': False})
        if res['verdict'] in ('UNKNOWN', 'DEFAULT_ONLY') and res['fragments']:
            res['verdict'] = 'SPLIT_SUBNET'
            res['confidence'] = 60
            res['evidence'].append('no single owner — the subnet is split into the fragments below')
        return res

    # ── path trace from a chosen device ─────────────────────────────────
    def trace(self, ip, start):
        host = self.resolve_host(start)
        if not host:
            return {'error': f'unknown device {start}'}
        ipi = ip2int(ip)
        terms = self.walk(host, ipi)
        out = []
        for t in terms:
            out.append({'terminal': {'host': t['host'], 'iface': t.get('iface'), 'kind': t['kind'],
                                     'next_hop': self.describe_nh(t['host'], t.get('nh'), t.get('iface'))},
                        'chain': t['chain']})
        return {'query': ip, 'start': host, 'branches': out}

    def flow(self, source, destination, scope='GLOBAL', start=None, vrf='default'):
        """Offline, VRF-scoped route walk in both directions. No device commands.

        This is a route prediction, not a firewall permit/deny or delivery test.
        BGP session type is only reported when the capture explicitly names it.
        """
        try:
            source, destination = str(ipaddress.IPv4Address(source)), str(ipaddress.IPv4Address(destination))
        except ValueError:
            return {'error': 'Flow requires a source and destination IPv4 address.'}
        src = self.locate(source, scope, sessions=False)
        dst = self.locate(destination, scope, sessions=False)
        inferred = (src.get('owner') or {}).get('host')
        host = self.resolve_host(start) if start else inferred
        if not host:
            return {'error': 'Source gateway is unknown or ambiguous. Supply a starting device.',
                    'source': source, 'destination': destination, 'source_location': src}
        if not start and any('equally' in w or 'duplicate' in w or 'overlapping' in w for w in src.get('warnings', [])):
            return {'error': 'Source has competing owners. Select a starting device explicitly.'}
        warnings = [
            'Offline route prediction from saved snapshots; not a live traceroute or delivery test.',
            'Firewall policy, PBR, NAT transformations, tunnel SA state and remote networks are not proven by the RIB.',
            'BGP is labelled iBGP/eBGP only when explicitly present in the captured route; distance alone is not proof.',
            'VRF names are kept unchanged across devices; inter-VRF leaking is not inferred.',
        ]
        warnings.extend(dict.fromkeys(src.get('warnings', []) + dst.get('warnings', [])))
        forward = self._flow_walk(host, source, destination, vrf)
        reverse_host = (dst.get('owner') or {}).get('host')
        if any('equally' in w or 'duplicate' in w or 'overlapping' in w for w in dst.get('warnings', [])):
            reverse_host = None
            warnings.append('Destination has competing owners; reverse gateway was not guessed.')
        reverse = self._flow_walk(reverse_host, destination, source, vrf) if reverse_host else []
        if not reverse_host:
            warnings.append('Return-path gateway is unknown; reverse routing could not be checked.')
        return {'source': source, 'destination': destination, 'start': host, 'vrf': vrf,
                'source_location': src, 'destination_location': dst,
                'forward': forward, 'reverse': reverse, 'warnings': list(dict.fromkeys(warnings)),
                'router_coverage': {'considered': sum(d.get('role') == 'router' for d in self.dev.values()),
                    'with_routes': sum(d.get('role') == 'router' and bool(d.get('routes')) for d in self.dev.values())}}

    def _flow_walk(self, start, source, destination, vrf):
        target, src_ip = ip2int(destination), ip2int(source)
        branches = []

        def finish(chain, reason):
            if len(branches) < 32:
                branches.append({'chain': chain, 'terminal': reason})

        def visit(host, seen, chain):
            if len(branches) >= 32:
                return
            gid = self.ha_of.get(host, host)
            if gid in seen:
                finish(chain, 'routing loop'); return
            if len(chain) >= 16:
                finish(chain, 'hop limit reached; incomplete'); return
            route = self.lpm(host, target, vrf=vrf)
            if route is None:
                finish(chain + [{'host': host, 'route_missing': True, 'age_days': self.dev[host].get('age_days')}],
                       f'{host}: no captured route in VRF {vrf}'); return
            candidates = [r for r in self.rt[host][route['plen']][ip2int(route['net'])]
                          if r.get('vrf', 'default') == vrf and r.get('ad') == route.get('ad')
                          and r.get('metric') == route.get('metric')]
            choices = []
            for r in candidates:
                for nh in r.get('nhs') or [{'ip': None, 'iface': None}]:
                    if (r, nh) not in choices:
                        choices.append((r, nh))
            for r, nh in choices[:16]:
                iface = nh.get('iface') or (self._egress_iface(host, nh['ip'], vrf=vrf) if nh.get('ip') else None)
                kind = r['kind']
                protocol = kind.upper()
                if kind == 'bgp':
                    protocol = r.get('bgp_type', 'BGP (iBGP/eBGP unknown)')
                d = self.dev[host]
                hop = {'host': host, 'out': iface, 'next_hop': nh.get('ip'), 'protocol': protocol,
                       'route_code': r.get('code'), 'prefix': f'{r["net"]}/{r["plen"]}',
                       'distance': r.get('ad'), 'metric': r.get('metric'), 'vrf': vrf,
                       'age_days': d.get('age_days'), 'sources': d.get('source_details', {}).get('routes', []),
                       'vpn': [], 'nat': [{'host': h, 'side': side, 'text': natp.describe_nat(rec)}
                           for query in (source, destination) for h, rec, side in self.nat_hits(query) if h == host]}
                for tunnel in d.get('tunnels', []):
                    if tunnel.get('context') and tunnel['context'] != vrf:
                        continue
                    pairs = tunnel.get('selector_pairs', [])
                    pair_match = any(any(a['s'] <= src_ip <= a['e'] for a in p['locals']) and
                                     any(a['s'] <= target <= a['e'] for a in p['remotes']) for p in pairs)
                    routed_tunnel = bool(iface and tunnel.get('tun_if') == iface)
                    policy_tunnel = bool(pair_match and tunnel.get('kind') == 'policy-based' and
                                         iface and tunnel.get('iface') == iface)
                    if pair_match or routed_tunnel:
                        hop['vpn'].append({'name': tunnel['name'], 'peer': tunnel.get('peer'),
                            'basis': 'configured selector pair' if pair_match else 'configured tunnel interface',
                            'applies_to_route': routed_tunnel or policy_tunnel, 'state': 'SA state not verified'})
                next_chain = chain + [hop]
                if len(choices) > 16:
                    hop['warning'] = 'More than 16 next-hop choices; additional branches omitted.'
                if kind == 'blackhole':
                    finish(next_chain, 'explicit discard/blackhole route'); continue
                if kind in ('connected', 'local'):
                    finish(next_chain, 'connected segment; endpoint presence/delivery not proven'); continue
                if any(v['applies_to_route'] for v in hop['vpn']) or nh.get('tunnel') or (iface and TUNNEL_IF_RE.search(iface)):
                    finish(next_chain, 'VPN boundary; configured path only, remote hops/SA state unknown'); continue
                if not nh.get('ip'):
                    finish(next_chain, 'next-hop address absent from cached route'); continue
                owners = {}
                for h, ifn, how in self.ip_owner.get(nh['ip'], []):
                    group = self.ha_of[h]
                    if how not in ('natvip', 'mgmt', 'standby') and group != gid:
                        owners.setdefault(group, []).append((h, ifn, how))
                if len(owners) != 1:
                    reason = (f'next-hop {nh["ip"]} ownership missing from cache; interface or virtual gateway may be uncaptured'
                              if not owners else 'ambiguous next-hop owner')
                    finish(next_chain, reason); continue
                members = next(iter(owners.values()))
                if len({x[0] for x in members}) > 1:
                    hop['next_candidates'] = sorted({x[0] for x in members})
                    finish(next_chain, f'next-hop {nh["ip"]} is shared; active member unknown: ' + ', '.join(hop['next_candidates']))
                    continue
                nxt, ingress, how = members[0]
                if how == 'vip':
                    hop['warning'] = 'Virtual gateway from cached configuration; active state unverified.'
                hop['next_device'], hop['next_ingress'] = nxt, ingress
                visit(nxt, seen | {gid}, next_chain)

        visit(start, set(), [])
        if len(branches) >= 32:
            branches[-1]['warning'] = 'Branch limit reached; more paths may exist.'
        return branches

    def resolve_host(self, name):
        if name in self.dev:
            return name
        low = name.lower()
        for h in self.dev:
            if h.lower() == low or h.lower().split('.')[0] == low:
                return h
        return None

    def transit_report(self, scope='GLOBAL'):
        rows = []
        for (plen, n), reasons in sorted(self.transit.items(), key=lambda x: (x[0][1], x[0][0])):
            members = self.seg[plen][(n)]
            if not any(self.in_scope(h, scope) for h in members):
                continue
            rows.append({'subnet': f'{int2ip(n)}/{plen}',
                         'members': [f'{h}:{m[0]}' for h, m in sorted(members.items())],
                         'reasons': reasons})
        return rows


def route_summary(r):
    if not r:
        return '-'
    nh = r['nhs'][0] if r['nhs'] else {}
    via = ('directly connected' if r['kind'] in ('connected', 'local')
           else f'via {nh.get("ip")}' if nh.get('ip') else 'via interface')
    extra = f' (+{len(r["nhs"]) - 1} ECMP)' if len(r['nhs']) > 1 else ''
    ad = f' [{r["ad"]}/{r["metric"]}]' if r.get('ad') is not None else ''
    vrf = f' vrf {r["vrf"]}' if r.get('vrf') not in (None, 'default') else ''
    return f'{r["kind"].upper()} {r["net"]}/{r["plen"]}{ad} {via}, {nh.get("iface") or "-"}{extra}{vrf}'


def _load_edge_registry():
    out = {}
    if not os.path.isfile(EDGE_REGISTRY_FILE):
        return out
    try:
        import yaml
        with open(EDGE_REGISTRY_FILE) as f:
            data = yaml.safe_load(f) or {}
        for routers in data.values():
            for r in routers or []:
                if isinstance(r, dict) and r.get('ip') and r.get('name'):
                    out[str(r['ip'])] = r['name']
    except Exception:
        pass
    return out


# ═══════════════════════════════════════════════════════════════════════════
#  Singleton + adapters for other engines (option_8)
# ═══════════════════════════════════════════════════════════════════════════

_FLEET = None


def get_fleet(rebuild=False, quiet=True):
    global _FLEET
    if _FLEET is None or rebuild:
        drew = []
        prog = None
        if not quiet and sys.stderr.isatty():
            def prog(i, n, h):
                drew.append(1)
                print(f'\r  ⟳  indexing device cache {i}/{n} {h[:40]:<40}', end='', file=sys.stderr, flush=True)
        devs = load_devices(rebuild=rebuild, progress=prog)
        if drew:
            print('\r' + ' ' * 80 + '\r', end='', file=sys.stderr, flush=True)
        _FLEET = Fleet(devs)
    return _FLEET


CONNECTED_VERDICTS = {'INTERFACE_IP', 'CONNECTED_HOST', 'TRANSIT_PEER', 'TRANSIT_SEGMENT',
                      'CONNECTED_SUBNET', 'PART_OF_SEGMENT'}


def owner_in_device_map(ip, device_map, min_confidence=70, connected_only=True, exclude=None,
                        facing_firewall=False):
    """
    Adapter for option_8 (ACL engine) device maps.

    Returns {'host','iface','plen','confidence','verdict'} using the device_map's
    own hostname + interface key (ASA nameif / IOS full name / FortiGate port),
    or None when the core is not confident or the answer is not in the map —
    callers then fall back to their own logic.

    connected_only   only answer when the IP sits on a managed segment
                     (option_8's notion of "internal").
    facing_firewall  return the firewall in front of the owner instead of the owner.
    """
    if os.environ.get('LAB_ANSIBLE_LOCATOR_DISABLE') or not device_map:
        return None
    try:
        fleet = get_fleet()
        res = fleet.locate(str(ip), sessions=False)
    except Exception:
        return None
    if res.get('confidence', 0) < min_confidence:
        return None
    if connected_only and res.get('verdict') not in CONNECTED_VERDICTS:
        return None
    blk = (res.get('firewall') if facing_firewall else None) or res.get('owner')
    if not blk:
        return None
    gid = fleet.ha_of.get(blk['host'], blk['host'])
    hosts = [blk['host']] + [m for m in fleet.ha_members.get(gid, []) if m != blk['host']]
    hosts = [h for h in hosts if h in device_map and h != exclude]
    if not hosts:
        return None
    host = hosts[0]
    iface = blk.get('iface')
    keys = list((device_map[host].get('interfaces') or {}).keys())
    wanted = {canon_if(x) for x in (iface, blk.get('alias')) if x}
    key = next((k for k in keys if k == iface), None) or \
        next((k for k in keys if canon_if(k) in wanted), None)
    if key is None:
        # map by the interface IP (covers nameif vs physical-name mismatches)
        ifip = blk.get('ip')
        key = next((k for k, v in device_map[host]['interfaces'].items()
                    if isinstance(v, dict) and ifip and v.get('ip') == ifip), iface)
    plen = int(blk['subnet'].split('/')[1]) if blk.get('subnet') else 32
    ties = [t.get('host') for t in ((res.get('firewall') or {}).get('also_facing') or []) if t.get('host')]
    return {'host': host, 'iface': key, 'plen': plen, 'confidence': res['confidence'],
            'verdict': res['verdict'], 'also_facing': [t for t in ties if t in device_map and t != host],
            'facing_basis': (res.get('firewall') or {}).get('facing_basis')}


def firewall_for_ip(ip, allowed_hosts=None, min_confidence=60, scope='GLOBAL'):
    """
    Adapter for the ACL engine. Returns
      {'host','iface','plen','confidence','verdict','owner_host','next_hop'}  or None.
    `host`/`iface` is the firewall that faces the IP and its interface toward it.
    If allowed_hosts is given, the HA peer present in that set is returned.
    """
    try:
        fleet = get_fleet()
        res = fleet.locate(ip, scope, sessions=False)
    except Exception:
        return None
    fw = res.get('firewall')
    if not fw or res.get('confidence', 0) < min_confidence:
        return None
    host = fw['host']
    if allowed_hosts is not None and host not in allowed_hosts:
        peers = [m for m in fleet.ha_members.get(fleet.ha_of.get(host, host), []) if m in allowed_hosts]
        if not peers:
            return None
        host = peers[0]
    plen = int(fw['subnet'].split('/')[1]) if fw.get('subnet') else (res['owner'] or {}).get('plen', 32)
    return {'host': host, 'iface': fw.get('iface'), 'plen': plen, 'confidence': res['confidence'],
            'verdict': res['verdict'], 'owner_host': (res.get('owner') or {}).get('host'),
            'next_hop': fw.get('next_hop')}


# ═══════════════════════════════════════════════════════════════════════════
#  Rendering
# ═══════════════════════════════════════════════════════════════════════════

CONN_CACHE_BYTES = 256 * 1024 * 1024

VERDICT_TEXT = {
    'NAT_POOL': 'Inside a firewall NAT pool / translated range',
    'SESSION_SEEN': 'Seen only in a firewall connection table',
    'INTERFACE_IP': 'Configured on a managed device interface',
    'NAT_VIP': 'Firewall NAT / VIP address',
    'CONNECTED_HOST': 'Host on a directly-connected segment',
    'TRANSIT_PEER': 'L3 peer on an inter-device transit link',
    'TRANSIT_SEGMENT': 'Inter-device transit link (not an end-host segment)',
    'ROUTED': 'Routed — lives behind the last managed hop',
    'ROUTED_CONNECTED': 'Routed to a connected segment',
    'VPN_REMOTE': 'Behind an IPsec / VPN tunnel',
    'VPN_PEER': 'Remote IPsec peer (tunnel gateway)',
    'VPN_POOL': 'Remote-access VPN client address (pool)',
    'BLACKHOLE': 'Black-holed (Null / discard route)',
    'ROUTING_LOOP': 'Routing loop detected',
    'DEFAULT_ONLY': 'No specific route — outside the managed domain',
    'CONNECTED_SUBNET': 'Subnet is directly connected',
    'PART_OF_SEGMENT': 'Part of a larger connected segment',
    'ROUTED_SUBNET': 'Subnet routed — lives behind the last managed hop',
    'SPLIT_SUBNET': 'Subnet split across several owners',
    'UNKNOWN': 'Not found in the device cache',
    'INVALID': 'Invalid input',
}


def render_text(res, color=True, detail=False):
    if not color:
        C = dict(R='', B='', G='', Y='', C='', M='', D='', RED='')
    else:
        C = dict(R='\033[0m', B='\033[1m', G='\033[92m', Y='\033[93m', C='\033[96m', M='\033[95m',
                 D='\033[90m', RED='\033[91m')
    conf = res.get('confidence', 0)
    cc = C['G'] if conf >= 85 else C['Y'] if conf >= 60 else C['RED']
    bar = '█' * (conf // 10) + '░' * (10 - conf // 10)
    L = []
    L.append(f"{C['B']}{C['C']}  ╔═ PINPOINT ═══════════════════════════════════════════════════════{C['R']}")
    L.append(f"{C['B']}  ║ {res.get('query')}  →  {VERDICT_TEXT.get(res.get('verdict'), res.get('verdict'))}{C['R']}")
    L.append(f"  ║ Confidence: {cc}{bar} {conf}%{C['R']}")
    o = res.get('owner')
    if o:
        alias = f" ({o['alias']})" if o.get('alias') else ''
        L.append(f"  ║ {C['B']}Owner     :{C['R']} {C['B']}{o['ha']}{C['R']}  [{o.get('site')}/{o.get('role')}/{o.get('vendor')}]")
        L.append(f"  ║ {C['B']}Interface :{C['R']} {o.get('iface') or '-'}{alias}  ip {o.get('ip') or '-'}  subnet {o.get('subnet') or '-'}")
        if o.get('mac'):
            L.append(f"  ║ {C['B']}MAC (ARP) :{C['R']} {o['mac']}")
        if o.get('transit'):
            L.append(f"  ║ {C['Y']}Transit   : yes — {'; '.join(o.get('transit_reasons', []))}{C['R']}")
        if o.get('nat_to'):
            L.append(f"  ║ {C['B']}NAT to    :{C['R']} {o['nat_to']}")
        if o.get('pool_name'):
            if o.get('pool_kind'):
                L.append(f"  ║ {C['B']}VPN pool  :{C['R']} {o['pool_name']}  {o.get('pool_range') or ''}  "
                         f"[{o['pool_kind']}]" + (f"  user {o['pool_user']}" if o.get('pool_user') else ''))
                if o.get('pool_via') or o.get('pool_policy'):
                    L.append(f"  ║ {C['B']}VPN via   :{C['R']} " + '; '.join(
                        x for x in (', '.join(o.get('pool_via') or []),
                                    'policy ' + ', '.join(o['pool_policy']) if o.get('pool_policy') else '') if x))
            else:
                L.append(f"  ║ {C['B']}NAT pool  :{C['R']} {o['pool_name']}  {o.get('pool_range') or ''}"
                         + (f"  ({o['pool_type']})" if o.get('pool_type') else ''))
        if o.get('tunnel'):
            L.append(f"  ║ {C['B']}Tunnel    :{C['R']} {o['tunnel']}  peer {o.get('peer') or '-'}  "
                     f"({o.get('tunnel_kind') or '-'})"
                     + (f"  remote net {o['remote_selector']}" if o.get('remote_selector') else ''))
    fw = res.get('firewall')
    if fw and (not o or fw['host'] != o['host'] or fw.get('iface') != o.get('iface')):
        alias = f" ({fw['alias']})" if fw.get('alias') else ''
        L.append(f"  ║ {C['B']}Firewall  :{C['R']} {C['M']}{fw['ha']}{C['R']}  iface {fw.get('iface') or '-'}{alias}"
                 f"  subnet {fw.get('subnet') or '-'}  ({fw.get('hops_to_owner', 0)} hop(s) before owner"
                 + (', confirmed by ARP' if fw.get('facing_basis') == 'arp' else '') + ')')
        for x in fw.get('also_facing') or []:
            L.append(f"  ║ {C['Y']}Firewall  : tie — {x['host']} iface {x.get('iface') or '-'} ({x['dist']} hop(s)) faces it equally{C['R']}")
        for x in (fw.get('other_firewalls') or []) if detail else []:
            L.append(f"  ║ {C['D']}Also reach: {x['host']} iface {x.get('iface') or '-'} ({x['dist']} hop(s)"
                     + (', ARP' if x.get('arp') else '') + f"){C['R']}")
    elif not fw and o and o.get('role') != 'firewall':
        L.append(f"  ║ {C['D']}Firewall  : no managed firewall found in front of this owner{C['R']}")
    nh = res.get('next_hop')
    if nh:
        if nh.get('ip'):
            mac = f"  mac {nh['mac']}" if nh.get('mac') else ''
            L.append(f"  ║ {C['B']}Next hop  :{C['R']} {nh['ip']} — {nh.get('identity')}{mac}")
        else:
            L.append(f"  ║ {C['B']}Next hop  :{C['R']} {nh.get('identity')}")
    if res.get('nat_target') and res['nat_target'].get('owner'):
        no = res['nat_target']['owner']
        L.append(f"  ║ {C['B']}Real host :{C['R']} {no.get('host')} {no.get('iface')} ({res['nat_target']['verdict']})")
    path = res.get('path') or []
    if len(path) > 1:
        L.append(f"  ║ {C['B']}Path      :{C['R']}")
        for i, c in enumerate(path, 1):
            L.append(f"  ║    {i}. {c['host']:<34} out {str(c['out']):<18} nh {str(c['nh'] or '-'):<16} {C['D']}{c['route']}{C['R']}")
    if res.get('evidence'):
        L.append(f"  ║ {C['B']}Evidence  :{C['R']}")
        for e in res['evidence'] if detail else res['evidence'][:4]:
            L.append(f"  ║    • {e}")
    if res.get('fragments'):
        L.append(f"  ║ {C['B']}Fragments :{C['R']}")
        for f in res['fragments'][:15]:
            t = ' [transit]' if f.get('transit') else ''
            L.append(f"  ║    ◦ {f['subnet']:<40} {f['host']} {f.get('iface') or ''} ({f['how']}){t}")
    for d in res.get('dhcp') or []:
        L.append(f"  ║ {C['B']}DHCP scope:{C['R']} {d['name']} {d['range']} on {d['host']}"
                 + (f" iface {d['iface']}" if d.get('iface') else '') + (f" gw {d['gw']}" if d.get('gw') else ''))
    for v in (res.get('vpn_session') or [])[:3]:
        L.append(f"  ║ {C['B']}VPN user  :{C['R']} {v.get('user')} from {v.get('public')} on {v['host']} "
                 f"(tunnel-group {v.get('tunnel_group')})")
    if res.get('nat') and (detail or res.get('verdict') in ('NAT_VIP', 'NAT_POOL')):
        L.append(f"  ║ {C['B']}NAT rules :{C['R']}")
        for n in res['nat'][:6]:
            L.append(f"  ║    ◦ {n['host']}: [{n['side']}] {n['text']}")
    if res.get('sessions'):
        tot = sum(f['total'] for f in res['sessions'])
        L.append(f"  ║ {C['B']}Sessions  :{C['R']} {tot} in connection tables of {len(res['sessions'])} device(s)")
        shown = 0
        for f in res['sessions'] if detail else []:
            age = f" (cache {f['age_days']:.0f}d old)" if f.get('age_days') and f['age_days'] > STALE_DAYS else ''
            L.append(f"  ║    {C['M']}{f['host']}{C['R']} — {f['total']} row(s){age}")
            for r in f['rows'][:5]:
                if shown >= 12:
                    break
                shown += 1
                L.append(f"  ║      {r['line']}  {C['D']}[{'; '.join(r['roles'])}]{C['R']}")
    sources = res.get('source_evidence', [])
    if res.get('config_references') and (detail or not o):
        L.append(f"  ║ {C['B']}Config refs:{C['R']} declared routes; installation/reachability not verified")
        for ref in res['config_references'][:10 if detail else 3]:
            L.append(f"  ║    {ref['host']}: {ref['prefix']} VRF={ref['vrf']} via {ref['next_hops']}")
    if sources and not detail:
        primary = {o.get('host')} if o else {x.get('host') for x in path}
        kinds = ('arp', 'routes', 'ifaces') if res.get('verdict') in CONNECTED_VERDICTS | {'INTERFACE_IP'} else ('routes', 'vpn', 'nat', 'nat_cfg', 'runcfg')
        chosen = {}
        for s in sources:
            if (not primary or s['host'] in primary) and s['kind'] in kinds:
                key = (s['host'], s['kind'])
                if key not in chosen or (s.get('mtime') or 0) > (chosen[key].get('mtime') or 0):
                    chosen[key] = s
        selected = list(chosen.values()) or sources[:1]
        L.append(f"  ║ {C['B']}Inputs    :{C['R']}")
        for s in selected[:4]:
            stamp = time.strftime('%Y-%m-%d', time.gmtime(s['mtime'])) if s.get('mtime') else 'date unknown'
            L.append(f"  ║    [{s['type']}] {os.path.basename(s['path'])} ({stamp})")
    elif sources:
        L.append(f"  ║ {C['B']}Source inputs:{C['R']} selected device files used for inference (not all literal IP matches)")
        for s in sources[:24]:
            stamp = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(s['mtime'])) if s.get('mtime') else 'timestamp unknown'
            L.append(f"  ║    [{s['type']}/{s['kind']}] {s['host']}: {s['path']} ({stamp})")
        if len(sources) > 24:
            L.append(f"  ║    {len(sources) - 24} more source inputs in structured result")
    L.append(f"  ║ {C['D']}Evidence is from saved snapshots; session/ARP entries are not a live query.{C['R']}")
    coverage = res.get('coverage')
    if coverage and detail:
        L.append(f"  ║ Coverage  : {coverage['devices']} device(s) in {coverage['scope']}; "
                 f"missing RIB {len(coverage['without_runtime_routes'])}; missing config {len(coverage['without_config_backup'])}; "
                 f"input warnings {len(coverage['devices_with_input_warnings'])}")
    if res.get('alternates') and detail:
        L.append(f"  ║ {C['D']}Alternates:{C['R']}")
        for a in res['alternates'][:5]:
            L.append(f"  ║ {C['D']}   - {a['host']} {a.get('iface') or ''}: {a['why']}{C['R']}")
    warnings = list(dict.fromkeys(res.get('warnings', [])))
    if detail:
        warnings.extend(res.get('input_warnings', []))
    for w in warnings if detail else warnings[:5]:
        L.append(f"  ║ {C['Y']}⚠ {w}{C['R']}")
    if not detail:
        L.append(f"  ║ {C['D']}[A] All: source paths, sessions and diagnostic details.{C['R']}")
    L.append(f"{C['B']}{C['C']}  ╚══════════════════════════════════════════════════════════════════{C['R']}")
    return '\n'.join(L)


def render_flow(flow, detail=False):
    if flow.get('error'):
        return '  FLOW: ' + flow['error']
    lines = [f"  CACHED FLOW: {flow['source']} → {flow['destination']}  VRF={flow['vrf']}"]
    routers = flow.get('router_coverage')
    if routers:
        lines.append(f"  Routers considered: {routers['considered']} ({routers['with_routes']} with captured routes)")
    for direction in ('forward', 'reverse'):
        lines.append(f"  {direction.upper()}")
        if not flow[direction]:
            lines.append('    No gateway/path can be established from the available cache.')
        for i, branch in enumerate(flow[direction], 1):
            lines.append(f'    Branch {i}:')
            for n, hop in enumerate(branch['chain'], 1):
                if hop.get('route_missing'):
                    lines.append(f"      {n}. {hop['host']} — route data unavailable; forwarding hop not established")
                    continue
                age = f"{hop['age_days']:.1f}d" if hop.get('age_days') is not None else 'unknown'
                lines.append(f"      {n}. {hop['host']}  {hop['protocol']} [{hop.get('route_code') or '-'}] "
                             f"{hop['prefix']} [{hop['distance']}/{hop['metric']}] "
                             f"out {hop['out'] or '?'} → {hop['next_hop'] or 'connected'}  cache age {age}")
                for s in hop.get('sources', []):
                    lines.append(f"         Source: {s['path']}")
                for v in hop.get('vpn', []):
                    if not detail and not v.get('applies_to_route'):
                        continue
                    lines.append(f"         VPN config: {v['name']} peer {v.get('peer') or '?'}; "
                                 f"{v['basis']}; {v['state']}; applies to route={v['applies_to_route']}")
                if hop.get('nat'):
                    lines.append('         NAT references exist; policy-dependent translation is not simulated.')
                if hop.get('warning'):
                    lines.append('         WARNING: ' + hop['warning'])
            lines.append('      STOP: ' + branch['terminal'])
            if branch.get('warning'):
                lines.append('      WARNING: ' + branch['warning'])
    warnings = list(dict.fromkeys(flow['warnings']))
    for warning in warnings if detail else warnings[:8]:
        lines.append('  NOTE: ' + warning)
    return '\n'.join(lines)


def render_trace(tr, color=True):
    if tr.get('error'):
        return tr['error']
    L = [f"  Path trace {tr['start']} → {tr['query']}"]
    for bi, b in enumerate(tr['branches'], 1):
        if len(tr['branches']) > 1:
            L.append(f"  Branch {bi}:")
        for i, c in enumerate(b['chain'], 1):
            own = f"  → {c['nh_owner']}" if c.get('nh_owner') else ''
            L.append(f"    {i}. {c['host']:<34} out {str(c['out']):<18} nh {str(c['nh'] or '-'):<16} {c['route']}{own}")
        t = b['terminal']
        L.append(f"    ⇒ ends at {t['host']} {t['iface']} ({t['kind']}); next hop: "
                 f"{t['next_hop'].get('ip') or ''} {t['next_hop'].get('identity')}")
    return '\n'.join(L)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description='LAB IP Locator Core')
    ap.add_argument('query', nargs='?', help='IP or CIDR')
    ap.add_argument('--site', default='GLOBAL')
    ap.add_argument('--from', dest='start', help='trace the path from this device')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--rebuild', action='store_true', help='re-parse every device (ignore index cache)')
    ap.add_argument('--transit', action='store_true', help='list detected transit links')
    ap.add_argument('--no-color', action='store_true')
    a = ap.parse_args(argv)
    t0 = time.time()
    fleet = get_fleet(rebuild=a.rebuild, quiet=a.json)
    scope = a.site.upper()
    if a.transit:
        rows = fleet.transit_report(scope)
        if a.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(f"{r['subnet']:<20} {', '.join(r['members'])}\n{'':<20} ↳ {'; '.join(r['reasons'])}")
            print(f'{len(rows)} transit segment(s)')
        return 0
    if not a.query:
        ap.print_help()
        return 1
    if a.start:
        tr = fleet.trace(a.query.split('/')[0], a.start)
        print(json.dumps(tr, indent=2, default=str) if a.json else render_trace(tr))
        return 0
    res = fleet.locate(a.query, scope)
    if a.json:
        out = dict(res)
        for t in ('path',):
            out[t] = res.get(t)
        print(json.dumps(out, indent=2, default=str))
    else:
        print(render_text(res, color=not a.no_color and sys.stdout.isatty()))
        print(f"  ({len(fleet.dev)} devices, {time.time() - t0:.1f}s)")
    return 0


if __name__ == '__main__':
    sys.exit(main())
