#!/usr/bin/env python3
"""
LAB NAT + session parsers for the IP locator (FortiOS, Cisco ASA, Cisco IOS, Junos SRX).

Pure functions: text in, plain dicts out. No vault access, no file I/O.

NAT records (parse_nat):
    {'vendor', 'kind', 'name', 'g0','g1' (translated / global side, ints),
     'l0','l1' (real / local side, ints), 'note', 'extintf', 'pool_type', 'used_by'}
  kind: pool      address range used for dynamic source NAT / PAT
        proxyarp  range the device answers ARP for (Junos proxy-arp)
        dynamic   rule that sends a local range into a pool (or interface PAT)
        static    one-to-one / static NAT (global <-> local)
        vip       destination NAT / virtual IP (global -> local)

Session records (find_conns):
    {'type': 'session'|'xlate', 'proto', 'e1': ep, 'e2': ep|None, 'ordered': bool,
     'policy', 'extra', 'raw'}
  ep = {'ip', 'port', 'map_ip', 'map_port', 'iface'}; e1 is the initiator when
  ordered is True (ASA prints both endpoints without saying who started it).
"""

import re
import ipaddress

IP = r'\d{1,3}(?:\.\d{1,3}){3}'

NAT_GLOBAL_KINDS = ('vip', 'static')
NAT_POOL_KINDS = ('pool', 'dynamic', 'proxyarp')


# ═══════════════════════════════════════════════════════════════════════════
#  helpers
# ═══════════════════════════════════════════════════════════════════════════

def _ip2int(s):
    return int(ipaddress.IPv4Address(s))


def _lines(text):
    return [l.rstrip('\r') for l in (text or '').splitlines()]


def _words(rest):
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', rest or '')]


def addr_range(txt):
    """'a' | 'a/len' | 'a/dotted-mask' | 'a-b' | 'a-N'  ->  (lo, hi) ints, or None."""
    if not txt:
        return None
    t = txt.strip().strip('"').strip(',').strip()
    try:
        m = re.fullmatch(r'(%s)\s*-\s*(%s)' % (IP, IP), t)
        if m:
            lo, hi = _ip2int(m.group(1)), _ip2int(m.group(2))
            return (lo, hi) if lo <= hi else (hi, lo)
        m = re.fullmatch(r'(%s)\s*-\s*(\d{1,3})' % IP, t)
        if m:
            lo = _ip2int(m.group(1))
            hi = (lo & ~0xFF) | int(m.group(2))
            return (lo, hi) if lo <= hi else None
        if re.fullmatch(IP, t):
            v = _ip2int(t)
            return (v, v)
        m = re.fullmatch(r'(%s)/(\d{1,2})' % IP, t)
        if m:
            n = ipaddress.IPv4Network('%s/%s' % (m.group(1), m.group(2)), strict=False)
            return int(n.network_address), int(n.broadcast_address)
        m = re.fullmatch(r'(%s)/(%s)' % (IP, IP), t)
        if m:
            n = ipaddress.IPv4Network('%s/%s' % (m.group(1), m.group(2)), strict=False)
            return int(n.network_address), int(n.broadcast_address)
    except ValueError:
        return None
    return None


def fmt_range(lo, hi):
    a = str(ipaddress.IPv4Address(lo))
    return a if lo == hi else '%s-%s' % (a, ipaddress.IPv4Address(hi))


def rec_range(rec, side):
    """'g' or 'l' side of a NAT record as text, or ''."""
    if side + '0' in rec:
        return fmt_range(rec[side + '0'], rec[side + '1'])
    return ''


def _union(ranges):
    ranges = [r for r in ranges if r]
    if not ranges:
        return None
    return min(r[0] for r in ranges), max(r[1] for r in ranges)


def _rec(vendor, kind, name, glob=None, loc=None, **kw):
    r = {'vendor': vendor, 'kind': kind, 'name': name}
    if glob:
        r['g0'], r['g1'] = glob
    if loc:
        r['l0'], r['l1'] = loc
    for k, v in kw.items():
        if v not in (None, '', []):
            r[k] = v
    return r


# ═══════════════════════════════════════════════════════════════════════════
#  FortiOS
# ═══════════════════════════════════════════════════════════════════════════

def forti_blocks(lines):
    """`config ... / edit X / set k v / next / end` -> [{'section','name','kv':{k:[words]}}]."""
    blocks, section, cur, depth = [], None, None, 0
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        if cur is None:
            m = re.match(r'^config\s+(.+)$', s)
            if m:
                section = m.group(1).strip()
                continue
            m = re.match(r'^edit\s+(.+)$', s)
            if m:
                w = _words(m.group(1))
                cur = {'section': section, 'name': w[0] if w else '', 'kv': {}}
                depth = 0
                continue
            if s == 'end':
                section = None
            continue
        if re.match(r'^config\s', s):
            depth += 1
            continue
        if depth:
            if s == 'end':
                depth -= 1
            continue
        if s == 'next':
            blocks.append(cur)
            cur = None
            continue
        if s == 'end':
            blocks.append(cur)
            cur = None
            section = None
            continue
        m = re.match(r'^set\s+(\S+)\s*(.*)$', s)
        if m:
            cur['kv'][m.group(1)] = _words(m.group(2))
    if cur is not None:
        blocks.append(cur)
    return blocks


def _first(kv, key):
    v = kv.get(key)
    return v[0] if v else None


def parse_nat_fortios(texts):
    """texts: list of text blobs (vip + ippool, central-snat-map, policy). Returns NAT records."""
    recs, pools, central, policies = [], {}, [], []
    for text in texts:
        for b in forti_blocks(_lines(text)):
            sec, kv, name = (b['section'] or ''), b['kv'], b['name']
            if 'extip' in kv or sec.endswith('firewall vip'):
                ext = _first(kv, 'extip')
                glob = addr_range(ext)
                if not glob:
                    continue
                loc = _union([addr_range(x) for x in kv.get('mappedip', [])])
                ports = ''
                if _first(kv, 'extport') or _first(kv, 'mappedport'):
                    ports = '%s %s->%s' % (_first(kv, 'protocol') or 'tcp',
                                           _first(kv, 'extport') or 'any', _first(kv, 'mappedport') or 'any')
                recs.append(_rec('fortios', 'vip', name, glob, loc, extintf=_first(kv, 'extintf'),
                                 note=ports, pool_type=_first(kv, 'type') or 'static-nat'))
            elif 'startip' in kv or 'endip' in kv or sec.endswith('firewall ippool'):
                s0, e0 = _first(kv, 'startip'), _first(kv, 'endip')
                glob = addr_range('%s-%s' % (s0, e0)) if s0 and e0 else addr_range(s0 or e0)
                if not glob:
                    continue
                src = None
                if _first(kv, 'source-startip') and _first(kv, 'source-endip'):
                    src = addr_range('%s-%s' % (_first(kv, 'source-startip'), _first(kv, 'source-endip')))
                r = _rec('fortios', 'pool', name, glob, src, pool_type=_first(kv, 'type') or 'overload',
                         note=('arp-reply' if _first(kv, 'arp-reply') == 'enable' else ''))
                recs.append(r)
                pools[name] = r
            elif sec.endswith('central-snat-map') or 'nat-ippool' in kv or 'orig-addr' in kv:
                central.append(b)
            elif sec.endswith('firewall policy') or ('srcintf' in kv and 'dstintf' in kv):
                policies.append(b)

    def link(pool_names, text):
        for pn in pool_names:
            p = pools.get(pn)
            if p is not None and len(p.setdefault('used_by', [])) < 6:
                p['used_by'].append(text)

    for b in policies:
        kv = b['kv']
        if _first(kv, 'ippool') == 'enable' or kv.get('poolname'):
            tag = 'policy %s' % b['name']
            if _first(kv, 'name'):
                tag += ' (%s)' % _first(kv, 'name')
            if _first(kv, 'status') == 'disable':
                tag += ' [disabled]'
            link(kv.get('poolname', []), '%s: %s -> %s, src %s, dst %s' % (
                tag, ','.join(kv.get('srcintf', [])), ','.join(kv.get('dstintf', [])),
                ','.join(kv.get('srcaddr', [])), ','.join(kv.get('dstaddr', []))))
    for b in central:
        kv = b['kv']
        link(kv.get('nat-ippool', []), 'central-snat %s: %s -> %s, src %s, dst %s' % (
            b['name'], ','.join(kv.get('srcintf', [])), ','.join(kv.get('dstintf', [])),
            ','.join(kv.get('orig-addr', [])), ','.join(kv.get('dst-addr', []))))
    return recs


# ═══════════════════════════════════════════════════════════════════════════
#  Cisco ASA  (show nat detail)
# ═══════════════════════════════════════════════════════════════════════════

def _asa_old_loc(m):
    spec = m.group(2).strip()
    if spec == 'any':
        return None
    mh = re.match(r'host\s+(%s)' % IP, spec)
    if mh:
        return addr_range(mh.group(1))
    mm = re.match(r'(%s)\s+(%s)' % (IP, IP), spec)
    if mm:
        return addr_range('%s/%s' % (mm.group(1), mm.group(2)))
    return None


def parse_nat_asa(lines):
    recs, cur, old = [], None, None
    for raw in lines:
        s = raw.strip()
        m = re.match(r'^(\d+)\s+\(([^)]*)\)\s+to\s+\(([^)]*)\)\s+(.*)$', s)
        if m:
            cur = {'ifin': m.group(2), 'ifout': m.group(3), 'rest': ' '.join(m.group(4).split())}
            old = None
            continue
        m = re.match(r'^match ip\s+(\S+)\s+(host\s+%s|%s\s+%s|any)\s+(\S+)\s+(.*)$' % (IP, IP, IP), s)
        if m:
            old = {'ifin': m.group(1), 'loc': _asa_old_loc(m), 'ifout': m.group(3)}
            cur = None
            continue
        if old is not None:
            m = re.match(r'^(dynamic|static) translation to pool \d+ \(([^)]*)\)', s)
            ips = re.findall(IP, m.group(2)) if m else []
            if m and ips:
                glob = addr_range('%s-%s' % (ips[0], ips[1])) if len(ips) > 1 else addr_range(ips[0])
                recs.append(_rec('asa', 'dynamic' if m.group(1) == 'dynamic' else 'static',
                                 'pool %s->%s' % (old['ifin'], old['ifout']), glob, old['loc'],
                                 extintf=old['ifout'], note=m.group(2)))
                continue
            m = re.match(r'^static translation to (%s)' % IP, s)
            if m:
                recs.append(_rec('asa', 'static', 'static %s->%s' % (old['ifin'], old['ifout']),
                                 addr_range(m.group(1)), old['loc'], extintf=old['ifout']))
                continue
        if cur is None:
            continue
        m = re.match(r'^(Source|Destination)\s*-\s*Origin:\s*(.+?),\s*Translated(?:\s*\(([^)]*)\))?:\s*(.+?)\s*$', s)
        if not m:
            continue
        which, origin, how, trans = m.group(1), m.group(2).strip(), m.group(3), m.group(4).strip()
        o, t = addr_range(origin), addr_range(trans)
        if o and t and o == t:
            continue                       # identity NAT, nothing translated
        if not o and not t:
            continue
        static = 'source static' in cur['rest'] if which == 'Source' else 'destination static' in cur['rest']
        if which == 'Source':
            kind = 'static' if static else 'dynamic'
            recs.append(_rec('asa', kind, cur['rest'].split(' ', 2)[-1][:60] if cur['rest'] else '', t, o,
                             extintf=cur['ifout'], ifin=cur['ifin'],
                             pool_type='PAT' if how and 'PAT' in how else ('' if static else 'dynamic'),
                             raw_translated=None if t else trans))
        else:
            recs.append(_rec('asa', 'vip', cur['rest'][:60], o, t, extintf=cur['ifout'], ifin=cur['ifin'],
                             note='destination NAT'))
    return recs


# ═══════════════════════════════════════════════════════════════════════════
#  Cisco IOS  (running-config | include ip nat)
# ═══════════════════════════════════════════════════════════════════════════

def parse_nat_ios(lines):
    recs, pools = [], {}
    stripped = [' '.join(l.split()) for l in lines]
    for s in stripped:
        m = re.match(r'^ip nat pool (\S+) (%s) (%s)(?: (.*))?$' % (IP, IP), s)
        if m:
            lo, hi = addr_range('%s-%s' % (m.group(2), m.group(3)))
            rest = m.group(4) or ''
            pools[m.group(1)] = (lo, hi)
            recs.append(_rec('ios', 'pool', m.group(1), (lo, hi), None,
                             pool_type='rotary' if 'rotary' in rest else 'overload/dynamic', note=rest))
    for s in stripped:
        t = s.split()
        if len(t) < 6 or t[:2] != ['ip', 'nat'] or t[3] != 'source':
            continue
        side = t[2]
        if t[4] == 'static':
            i, proto, net = 5, None, False
            if i < len(t) and t[i] in ('tcp', 'udp'):
                proto = t[i]
                i += 1
            if i < len(t) and t[i] == 'network':
                net = True
                i += 1
            if i >= len(t):
                continue
            a = t[i]
            i += 1
            p1 = p2 = None
            if proto and i < len(t):
                p1 = t[i]
                i += 1
            b = t[i] if i < len(t) else ''
            i += 1
            if proto and i < len(t) and t[i].isdigit():
                p2 = t[i]
                i += 1
            tail = ' '.join(t[i:])
            plen = None
            mm = re.search(r'(?:^|\s)/(\d+)', tail)
            if mm:
                plen = int(mm.group(1))
            else:
                mm = re.search(r'netmask\s+(%s)' % IP, tail)
                if mm:
                    plen = bin(_ip2int(mm.group(1))).count('1')
            if b == 'interface':
                loc = addr_range(a)
                if loc:
                    recs.append(_rec('ios', 'dynamic', 'static %s %s' % (proto or 'ip', a), None, loc,
                                     note='interface PAT port-forward ' + ' '.join(t[i - 1:i + 2])))
                continue
            if net and plen is not None:
                la, ga = addr_range('%s/%d' % (a, plen)), addr_range('%s/%d' % (b, plen))
            else:
                la, ga = addr_range(a), addr_range(b)
            if not la or not ga:
                continue
            ports = (' %s %s->%s' % (proto, p1, p2)) if proto else ''
            if side == 'outside':
                recs.append(_rec('ios', 'static', 'outside static', ga, la, note='outside source static' + ports))
            else:
                recs.append(_rec('ios', 'static', 'inside static', ga, la, note=('inside source static' + ports)))
        elif t[4] in ('list', 'route-map') and 'pool' in t:
            pn = t[t.index('pool') + 1] if t.index('pool') + 1 < len(t) else ''
            if pn in pools:
                recs.append(_rec('ios', 'dynamic', pn, pools[pn], None,
                                 note='%s %s%s' % (t[4], t[5], ' overload' if 'overload' in t else ''),
                                 pool_type='overload' if 'overload' in t else 'dynamic'))
    return recs


# ═══════════════════════════════════════════════════════════════════════════
#  Junos SRX  (show configuration security nat | display set)
# ═══════════════════════════════════════════════════════════════════════════

def _junos_addr(tok):
    return addr_range(tok) if tok else None


def parse_nat_junos(lines):
    recs, src_pools, dst_pools = [], {}, {}
    src_rules, static_rules, dst_rules = {}, {}, {}
    for raw in lines:
        s = ' '.join(raw.split())
        if not s.startswith('set security nat '):
            continue
        m = re.match(r'^set security nat source pool (\S+) address (\S+)(?: to (\S+))?', s)
        if m:
            a, b = _junos_addr(m.group(2)), _junos_addr(m.group(3))
            rng = (a[0], b[1]) if (a and b) else a
            if rng:
                src_pools.setdefault(m.group(1), []).append(rng)
            continue
        m = re.match(r'^set security nat destination pool (\S+) address (\S+)', s)
        if m:
            r = _junos_addr(m.group(2))
            if r:
                dst_pools.setdefault(m.group(1), []).append(r)
            continue
        m = re.match(r'^set security nat proxy-arp interface (\S+) address (\S+)(?: to (\S+))?', s)
        if m:
            a, b = _junos_addr(m.group(2)), _junos_addr(m.group(3))
            rng = (a[0], b[1]) if (a and b) else a
            if rng:
                recs.append(_rec('junos', 'proxyarp', 'proxy-arp ' + m.group(1), rng, None,
                                 extintf=m.group(1), note='device answers ARP for this range'))
            continue
        m = re.match(r'^set security nat (source|static|destination) rule-set (\S+) rule (\S+) (.*)$', s)
        if m:
            kind, rs, rule, rest = m.groups()
            store = {'source': src_rules, 'static': static_rules, 'destination': dst_rules}[kind]
            d = store.setdefault((rs, rule), {'src': [], 'dst': [], 'then': None})
            mm = re.match(r'^match source-address (\S+)', rest)
            if mm:
                d['src'].append(mm.group(1))
            mm = re.match(r'^match destination-address (\S+)', rest)
            if mm:
                d['dst'].append(mm.group(1))
            mm = re.match(r'^then source-nat (pool (\S+)|interface|off)', rest)
            if mm:
                d['then'] = ('pool', mm.group(2)) if mm.group(2) else (mm.group(1), None)
            mm = re.match(r'^then static-nat prefix (\S+)', rest)
            if mm:
                d['then'] = ('prefix', mm.group(1))
            mm = re.match(r'^then destination-nat pool (\S+)', rest)
            if mm:
                d['then'] = ('pool', mm.group(1))
            continue
        m = re.match(r'^set security nat (source|static|destination) rule-set (\S+) (from|to) (\S+) (\S+)', s)
        if m:
            kind, rs, ft, kind2, val = m.groups()
            src_rules.setdefault(('__rs__', rs), {})[ft] = (val if kind2 == 'zone' else '%s %s' % (kind2, val)) if kind == 'source' else None
    for name, rngs in src_pools.items():
        for rng in rngs:
            recs.append(_rec('junos', 'pool', name, rng, None, pool_type='source-nat pool'))
    for (rs, rule), d in src_rules.items():
        if rs == '__rs__' or not d.get('then'):
            continue
        how, pname = d['then']
        loc = _union([_junos_addr(x) for x in d['src']])
        note = 'rule-set %s rule %s' % (rs, rule)
        fz = src_rules.get(('__rs__', rs), {})
        if fz.get('from') or fz.get('to'):
            note += ' (%s -> %s)' % (fz.get('from', '?'), fz.get('to', '?'))
        if how == 'pool':
            for rng in src_pools.get(pname, []) or [None]:
                recs.append(_rec('junos', 'dynamic', pname, rng, loc, note=note))
        elif how == 'interface' and loc:
            recs.append(_rec('junos', 'dynamic', 'interface PAT', None, loc, note=note + ' source-nat interface'))
    for (rs, rule), d in static_rules.items():
        if not d.get('then') or d['then'][0] != 'prefix':
            continue
        glob = _union([_junos_addr(x) for x in d['dst']])
        loc = _junos_addr(d['then'][1])
        if glob:
            recs.append(_rec('junos', 'static', 'rule-set %s rule %s' % (rs, rule), glob, loc,
                             note='static-nat prefix ' + d['then'][1]))
    for (rs, rule), d in dst_rules.items():
        if not d.get('then') or d['then'][0] != 'pool':
            continue
        glob = _union([_junos_addr(x) for x in d['dst']])
        loc = _union(dst_pools.get(d['then'][1], []))
        if glob:
            recs.append(_rec('junos', 'vip', 'rule-set %s rule %s' % (rs, rule), glob, loc,
                             note='destination-nat pool ' + d['then'][1]))
    return recs


# ═══════════════════════════════════════════════════════════════════════════
#  NAT dispatch
# ═══════════════════════════════════════════════════════════════════════════

def parse_nat(vendor, texts):
    """texts: {'nat': str, 'nat_cfg': str, 'policy': str} (missing keys = ''). Returns NAT records."""
    nat, cfg, pol = texts.get('nat', ''), texts.get('nat_cfg', ''), texts.get('policy', '')
    if vendor == 'fortios':
        return parse_nat_fortios([t for t in (nat, cfg, pol) if t])
    if vendor == 'asa':
        return parse_nat_asa(_lines(nat))
    if vendor == 'ios':
        return parse_nat_ios(_lines(cfg))
    if vendor == 'junos':
        return parse_nat_junos(_lines(cfg))
    return []


# ═══════════════════════════════════════════════════════════════════════════
#  Sessions  (lazy, per query)
# ═══════════════════════════════════════════════════════════════════════════

def parse_nat_config(vendor, text):
    """Configured NAT references only; never evidence of an active translation."""
    import lab_cfg_parsers as cfgp
    if vendor == 'fortios' and cfgp._forti_cfgs(cfgp.forti_tree(text), 'vdom'):
        return []  # Do not merge same-named NAT objects from different VDOMs.
    if vendor == 'junos':
        text = '\n'.join(cfgp._junos_lines(text))
    if vendor != 'asa':
        rows = parse_nat(vendor, {'nat': text, 'nat_cfg': text})
    else:
        blocks = cfgp._blocks(text)
        objects = cfgp._asa_objects(blocks)
        rows = []

        def ranges(name):
            direct = addr_range(name)
            return [direct] if direct else objects(name)

        def add(kind, name, mapped, real, outside, **extra):
            # Preserve disjoint object ranges rather than spanning gaps.
            for glob in ranges(mapped):
                for local in ranges(real):
                    if glob != local:
                        rows.append(_rec('asa', kind, name, glob, local, extintf=outside, **extra))

        for head, kids in blocks:
            if head.startswith('object network '):
                name = head.split()[2]
                for child in kids:
                    m = re.match(r'nat \(([^,]+),([^)]+)\) (static|dynamic) (\S+)(.*)', child)
                    if m:
                        add('static' if m[3] == 'static' else 'dynamic', name, m[4], name, m[2],
                            note='configured object NAT' + ('; service/port constrained' if 'service ' in m[5] else ''))
            m = re.match(r'nat \(([^,]+),([^)]+)\)(?: after-auto)? source (static|dynamic) (\S+) (\S+)(.*)', head)
            if m:
                add('static' if m[3] == 'static' else 'dynamic', f'{m[4]} -> {m[5]}', m[5], m[4], m[2],
                    note='configured twice NAT; destination/service constraints may apply')
    for row in rows:
        row['configured_only'] = True
    return rows


# vendor -> cache files that hold sessions / translation tables
CONN_FILES = {
    'fortios': ['connections.txt'],
    'asa': ['connections.txt', 'xlate.txt'],
    'ios': ['nat.txt'],
    'junos': ['connections.txt'],
}

PROTO_NUM = {'1': 'icmp', '6': 'tcp', '17': 'udp', '47': 'gre', '50': 'esp', '58': 'icmp6', '89': 'ospf'}


def _ep(ip=None, port=None, map_ip=None, map_port=None, iface=None):
    return {'ip': ip, 'port': port, 'map_ip': map_ip, 'map_port': map_port, 'iface': iface}


def _hp(tok):
    if not tok or tok == '-' or tok == '---':
        return None, None
    if ':' in tok:
        a, p = tok.rsplit(':', 1)
        return a, p
    return tok, None


def _ip_re(ip):
    return re.compile(r'(?<![\d.])' + re.escape(ip) + r'(?!\d)')


def _line_spans(text, ip_re):
    seen, out = set(), []
    for m in ip_re.finditer(text):
        a = text.rfind('\n', 0, m.start()) + 1
        if a in seen:
            continue
        seen.add(a)
        b = text.find('\n', m.end())
        out.append(text[a:b if b >= 0 else len(text)])
    return out


def _block_spans(text, ip_re, marker):
    seen, out = set(), []
    for m in ip_re.finditer(text):
        a = text.rfind(marker, 0, m.start())
        a = 0 if a < 0 else a
        if a in seen:
            continue
        seen.add(a)
        b = text.find(marker, m.end())
        out.append(text[a:b if b >= 0 else len(text)])
    return out


FT_ROW = re.compile(r'^\s*(?P<pro>[a-z][a-z0-9-]*)\s+(?P<exp>\d+)\s+(?P<src>%s(?::\d+)?)\s+(?P<snat>-|%s(?::\d+)?)'
                    r'\s+(?P<dst>%s(?::\d+)?)\s+(?P<dnat>-|%s(?::\d+)?)\s*$' % (IP, IP, IP, IP))
FT_HOOK = re.compile(r'hook=(\w+)\s+dir=(\w+)\s+act=(\w+)\s+(%s):(\d+)->(%s):(\d+)\((%s):(\d+)\)' % (IP, IP, IP))


def _forti_row(line):
    m = FT_ROW.match(line)
    if not m:
        return None
    sip, sp = _hp(m.group('src'))
    dip, dp = _hp(m.group('dst'))
    nip, nsp = _hp(m.group('snat'))
    dnip, dnp = _hp(m.group('dnat'))
    return {'type': 'session', 'proto': m.group('pro'), 'ordered': True, 'policy': None,
            'e1': _ep(sip, sp, nip, nsp), 'e2': _ep(dip, dp, dnip, dnp),
            'extra': 'expire %ss' % m.group('exp'), 'raw': line.strip()[:200]}


def _forti_block(block):
    org = [FT_HOOK.search(l) for l in block.splitlines() if 'dir=org' in l and FT_HOOK.search(l)]
    if not org:
        return None
    first = org[0]
    e1 = _ep(first.group(4), first.group(5))
    e2 = _ep(first.group(6), first.group(7))
    for m in org:
        act = m.group(3)
        if act == 'snat' and (m.group(8), m.group(9)) != (m.group(4), m.group(5)):
            e1['map_ip'], e1['map_port'] = m.group(8), m.group(9)
        elif act == 'dnat' and (m.group(8), m.group(9)) != (m.group(6), m.group(7)):
            e2['map_ip'], e2['map_port'] = m.group(8), m.group(9)
    pm = re.search(r'proto=(\d+)', block)
    pid = re.search(r'policy_id=(\d+)', block)
    ex = re.search(r'expire=(\d+)', block)
    st = re.search(r'proto_state=(\w+)', block)
    return {'type': 'session', 'proto': PROTO_NUM.get(pm.group(1), pm.group(1)) if pm else '?', 'ordered': True,
            'policy': pid.group(1) if pid else None, 'e1': e1, 'e2': e2,
            'extra': ' '.join(x for x in ('expire %ss' % ex.group(1) if ex else '',
                                           'state %s' % st.group(1) if st else '') if x),
            'raw': block.strip().splitlines()[0][:200]}


ASA_CONN = re.compile(
    r'^\s*(?P<pro>[A-Za-z0-9-]+)\s+(?:(?P<if1>[\w\-./]+):\s*|(?P<if1b>[\w\-./]+)\s+)(?P<a1>%s)[/:](?P<p1>\d+)'
    r'(?:\s*\((?P<m1>%s)[/:](?P<mp1>\d+)\))?\s+(?:(?P<if2>[\w\-./]+):\s*|(?P<if2b>[\w\-./]+)\s+)'
    r'(?P<a2>%s)[/:](?P<p2>\d+)(?:\s*\((?P<m2>%s)[/:](?P<mp2>\d+)\))?(?P<rest>.*)$' % (IP, IP, IP, IP))
ASA_XLATE = re.compile(
    r'^\s*(?:(?P<pro>TCP|UDP|ICMP)\s+)?(?P<kind>PAT|NAT)\s+from\s+(?P<if1>[\w\-./]+):(?P<a1>%s)(?:[/:](?P<p1>\d+))?'
    r'(?:\s*\([^)]*\))?\s+to\s+(?P<if2>[\w\-./]+):(?P<a2>%s)(?:[/:](?P<p2>\d+))?(?P<rest>.*)$' % (IP, IP))
ASA_XLATE_OLD = re.compile(
    r'^\s*(?:(?P<kind>PAT)\s+)?Global\s+(?P<g>%s)(?:\((?P<gp>\d+)\))?\s+Local\s+(?P<l>%s)(?:\((?P<lp>\d+)\))?(?P<rest>.*)$'
    % (IP, IP))


def _asa_row(line):
    m = ASA_CONN.match(line)
    if m:
        rest = m.group('rest')
        bits = []
        for key in ('flags', 'idle', 'bytes'):
            mm = re.search(r'%s\s+([^,\s]+)' % key, rest)
            if mm:
                bits.append('%s %s' % (key, mm.group(1)))
        return {'type': 'session', 'proto': m.group('pro').lower(), 'ordered': False, 'policy': None,
                'e1': _ep(m.group('a1'), m.group('p1'), m.group('m1'), m.group('mp1'), m.group('if1') or m.group('if1b')),
                'e2': _ep(m.group('a2'), m.group('p2'), m.group('m2'), m.group('mp2'), m.group('if2') or m.group('if2b')),
                'extra': ', '.join(bits), 'raw': line.strip()[:200]}
    m = ASA_XLATE.match(line)
    if m:
        pat = m.group('kind') == 'PAT'
        return {'type': 'xlate', 'proto': (m.group('pro') or '').lower(), 'ordered': True, 'policy': None,
                'e1': _ep(m.group('a1'), m.group('p1') if pat else None, m.group('a2'),
                          m.group('p2') if pat else None, m.group('if1')),
                'e2': None, 'extra': ('%s to %s ' % (m.group('kind'), m.group('if2'))
                                      + ' '.join(m.group('rest').split()))[:90],
                'raw': line.strip()[:200]}
    m = ASA_XLATE_OLD.match(line)
    if m:
        return {'type': 'xlate', 'proto': '', 'ordered': True, 'policy': None,
                'e1': _ep(m.group('l'), m.group('lp'), m.group('g'), m.group('gp')), 'e2': None,
                'extra': ((m.group('kind') or 'NAT') + ' ' + ' '.join(m.group('rest').split()))[:90],
                'raw': line.strip()[:200]}
    return None


IOS_XL = re.compile(r'^\s*(?P<pro>---|[A-Za-z]+)\s+(?P<ig>%s(?::\d+)?)\s+(?P<il>%s(?::\d+)?)\s+(?P<ol>---|%s(?::\d+)?)'
                    r'\s+(?P<og>---|%s(?::\d+)?)\s*$' % (IP, IP, IP, IP))


def _ios_row(line):
    m = IOS_XL.match(line)
    if not m:
        return None
    il, ig = _hp(m.group('il')), _hp(m.group('ig'))
    ol, og = _hp(m.group('ol')), _hp(m.group('og'))
    e2 = _ep(og[0], og[1], ol[0], ol[1]) if og[0] else None
    if e2 and e2['map_ip'] == e2['ip'] and e2['map_port'] == e2['port']:
        e2['map_ip'] = e2['map_port'] = None
    return {'type': 'xlate', 'proto': '' if m.group('pro') == '---' else m.group('pro').lower(), 'ordered': True,
            'policy': None, 'e1': _ep(il[0], il[1], ig[0], ig[1]), 'e2': e2,
            'extra': 'NAT translation table', 'raw': line.strip()[:200]}


SRX_IN = re.compile(r'In:\s*(%s)/(\d+)\s*-->\s*(%s)/(\d+);([\w-]+)' % (IP, IP))
SRX_OUT = re.compile(r'Out:\s*(%s)/(\d+)\s*-->\s*(%s)/(\d+);([\w-]+)' % (IP, IP))
SRX_IF = re.compile(r'If:\s*([^,\s]+)')


def _srx_block(block):
    i_m = o_m = i_if = o_if = None
    for l in block.splitlines():
        ls = l.strip()
        if ls.startswith('In:') and i_m is None:
            i_m, i_if = SRX_IN.search(ls), SRX_IF.search(ls)
        elif ls.startswith('Out:') and o_m is None:
            o_m, o_if = SRX_OUT.search(ls), SRX_IF.search(ls)
    if not i_m:
        return None
    e1 = _ep(i_m.group(1), i_m.group(2), iface=i_if.group(1) if i_if else None)
    e2 = _ep(i_m.group(3), i_m.group(4), iface=o_if.group(1) if o_if else None)
    if o_m:
        if (o_m.group(3), o_m.group(4)) != (e1['ip'], e1['port']):
            e1['map_ip'], e1['map_port'] = o_m.group(3), o_m.group(4)
        if (o_m.group(1), o_m.group(2)) != (e2['ip'], e2['port']):
            e2['map_ip'], e2['map_port'] = o_m.group(1), o_m.group(2)
    pol = re.search(r'Policy name:\s*([^,\n]+)', block)
    sid = re.search(r'Session ID:\s*(\d+)', block)
    tmo = re.search(r'Timeout:\s*(\d+)', block)
    return {'type': 'session', 'proto': i_m.group(5), 'ordered': True,
            'policy': pol.group(1).strip() if pol else None, 'e1': e1, 'e2': e2,
            'extra': ' '.join(x for x in ('session %s' % sid.group(1) if sid else '',
                                           'timeout %ss' % tmo.group(1) if tmo else '') if x),
            'raw': block.strip().splitlines()[0][:200]}


def find_conns(vendor, text, ip, limit=200):
    """Session / translation rows that mention `ip` (as an endpoint or a translated address).

    Returns (total_matches, [records, at most `limit`]). The literal-IP prefilter means a
    CIDR-style xlate row (ASA static NAT shown as 198.19.4.0/24) is only found by its network address.
    """
    if not text or not ip or ip not in text:
        return 0, []
    rx = _ip_re(ip)
    recs, total = [], 0

    def take(rec):
        nonlocal total
        if rec is None:
            return
        eps = [rec['e1'], rec['e2']]
        if not any(e and ip in (e['ip'], e['map_ip']) for e in eps):
            return
        total += 1
        if len(recs) < limit:
            recs.append(rec)

    if vendor == 'fortios':
        if 'session info:' in text:
            for b in _block_spans(text, rx, 'session info:'):
                take(_forti_block(b))
        else:
            for l in _line_spans(text, rx):
                take(_forti_row(l))
    elif vendor == 'asa':
        for l in _line_spans(text, rx):
            take(_asa_row(l))
    elif vendor == 'ios':
        for l in _line_spans(text, rx):
            take(_ios_row(l))
    elif vendor == 'junos':
        for b in _block_spans(text, rx, 'Session ID:'):
            take(_srx_block(b))
    return total, recs


def conn_roles(rec, ip):
    """How `ip` appears in a session record: list of (role, iface)."""
    out = []
    for n, e in (('1', rec['e1']), ('2', rec['e2'])):
        if not e:
            continue
        if e['ip'] == ip:
            if rec['ordered']:
                out.append(('source' if n == '1' else 'destination', e['iface']))
            else:
                out.append(('endpoint', e['iface']))
        if e['map_ip'] == ip:
            if rec['ordered']:
                out.append(('translated source' if n == '1' else 'translated destination', e['iface']))
            else:
                out.append(('translated endpoint', e['iface']))
    return out


def _fmt_ep(e):
    if not e or not e['ip']:
        return ''
    s = e['ip'] + (':%s' % e['port'] if e['port'] else '')
    if e['map_ip']:
        s += ' (%s%s)' % (e['map_ip'], ':%s' % e['map_port'] if e['map_port'] else '')
    if e['iface']:
        s += ' @%s' % e['iface']
    return s


def conn_line(rec):
    sep = '->' if rec['ordered'] else '<->'
    bits = [rec['proto'] or rec['type'], _fmt_ep(rec['e1'])]
    if rec['e2']:
        bits += [sep, _fmt_ep(rec['e2'])]
    s = ' '.join(b for b in bits if b)
    if rec.get('policy'):
        s += '  policy %s' % rec['policy']
    if rec.get('extra'):
        s += '  [%s]' % rec['extra']
    return s


def describe_nat(rec):
    """One-line summary of a NAT record for evidence lines."""
    g, l = rec_range(rec, 'g'), rec_range(rec, 'l')
    kind = rec['kind']
    nm = rec.get('name') or ''
    if kind in ('static', 'vip'):
        head = '%s "%s" %s -> %s' % ('VIP' if kind == 'vip' else 'static NAT', nm, g or '?', l or rec.get('note') or '?')
    elif kind == 'proxyarp':
        head = '%s %s' % (nm, g)
    elif kind == 'dynamic':
        head = 'dynamic NAT "%s" local %s -> %s' % (nm, l or 'any', g or 'interface address')
    else:
        head = 'NAT pool "%s" %s' % (nm, g)
    extra = [rec.get('pool_type')] if kind == 'pool' and rec.get('pool_type') else []
    if rec.get('extintf'):
        extra.append('if ' + rec['extintf'])
    if kind != 'pool' and rec.get('note'):
        extra.append(rec['note'])
    return head + (' [%s]' % ', '.join(x for x in extra if x) if extra else '')
