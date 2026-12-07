"""
lab_cfg_parsers — pure parsers that turn a FULL running-config backup into the
address facts an IP locator needs and the per-command device cache does not carry:

  pools    remote-access VPN address pools (FortiOS SSL-VPN / IPsec mode-cfg, ASA
           ip local pool + tunnel-group/group-policy, IOS ip local pool / EzVPN /
           IKEv2 authorization, Junos access address-assignment + IKE aaa profile)
           and statically framed VPN client IPs (ASA username vpn-framed-ip-address)
  dhcp     DHCP server scopes (FortiOS dhcp server, ASA dhcpd, IOS ip dhcp pool,
           Junos address-assignment used by dhcp-local-server)
  tunnels  IPsec / VTI / GRE tunnels with peer, local interface and the remote
           (and local) selector subnets (crypto-map ACLs, FortiOS phase2 selectors,
           Junos traffic-selectors)

No vault, no file I/O here: callers pass text (decrypted at runtime by the locator)
and get plain dicts back. Ranges are inclusive integers (start_int/end_int).
"""
import re
import ipaddress

IP = r'(?:\d{1,3}\.){3}\d{1,3}'
FULL = (0, 0xFFFFFFFF)


# ── small helpers ─────────────────────────────────────────────────────────

def ip2int(s):
    return int(ipaddress.IPv4Address(s))


def int2ip(i):
    return str(ipaddress.IPv4Address(i))


def _valid(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except Exception:
        return False


def mask_plen(m):
    """dotted mask OR '/24' OR '24' -> prefix length (None if not a mask)."""
    m = str(m).lstrip('/')
    if m.isdigit():
        return int(m) if 0 <= int(m) <= 32 else None
    if not _valid(m):
        return None
    v = ip2int(m)
    if v == 0:
        return 0
    inv = (~v) & 0xFFFFFFFF
    return 32 - inv.bit_length() if (inv & (inv + 1)) == 0 else None


def wild_plen(w):
    if not _valid(w):
        return None
    v = ip2int(w)
    return 32 - v.bit_length() if (v & (v + 1)) == 0 else None


def net_range(ip, plen):
    try:
        n = ipaddress.IPv4Network(f'{ip}/{plen}', strict=False)
        return int(n.network_address), int(n.broadcast_address)
    except Exception:
        return None


def fmt_range(s, e):
    size = e - s + 1
    if size & (size - 1) == 0 and s % size == 0:
        return f'{int2ip(s)}/{32 - (size.bit_length() - 1)}'
    return f'{int2ip(s)}-{int2ip(e)}'


def _rng_rec(rng):
    return {'s': rng[0], 'e': rng[1], 'txt': fmt_range(*rng)}


def _uniq(seq):
    out = []
    for x in seq:
        if x not in out:
            out.append(x)
    return out


def _tok(v):
    """Split a FortiOS value into tokens, honouring double quotes."""
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', v or '')]


def _unq(v):
    v = (v or '').strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


def _is_default_net(rng):
    return rng == FULL


# ═══════════════════════════════════════════════════════════════════════════
#  FortiOS
# ═══════════════════════════════════════════════════════════════════════════

class _N:
    __slots__ = ('kind', 'name', 'sets', 'kids')

    def __init__(self, kind, name=''):
        self.kind, self.name, self.sets, self.kids = kind, name, {}, []


def forti_tree(text):
    root = _N('root')
    stack = [root]
    for raw in text.splitlines():
        s = raw.strip().replace('\r', '')
        if not s or s[0] == '#':
            continue
        if s.startswith('config '):
            n = _N('config', s[7:].strip())
            stack[-1].kids.append(n)
            stack.append(n)
        elif s.startswith('edit '):
            n = _N('edit', _unq(s[5:]))
            stack[-1].kids.append(n)
            stack.append(n)
        elif s in ('next', 'end'):
            if len(stack) > 1:
                stack.pop()
        elif s.startswith(('set ', 'append ')):
            parts = s.split(None, 2)
            if len(parts) >= 2:
                value = parts[2] if len(parts) > 2 else ''
                if parts[0] == 'append' and parts[1] in stack[-1].sets:
                    value = stack[-1].sets[parts[1]] + ' ' + value
                stack[-1].sets[parts[1]] = value
    return root


def _forti_cfgs(node, path, out=None):
    out = [] if out is None else out
    for k in node.kids:
        if k.kind == 'config':
            if k.name == path:
                out.append(k)
            _forti_cfgs(k, path, out)
        else:
            _forti_cfgs(k, path, out)
    return out


def _forti_edits(root, path):
    return [e for c in _forti_cfgs(root, path) for e in c.kids if e.kind == 'edit']


def _forti_addr_table(root):
    """{name: [(start,end), ...]} from firewall address + addrgrp (groups resolved recursively)."""
    addr, grp = {}, {}
    for e in _forti_edits(root, 'firewall address'):
        t = (e.sets.get('type') or 'ipmask').strip()
        rng = None
        if t == 'iprange' and _valid(_unq(e.sets.get('start-ip', ''))) and _valid(_unq(e.sets.get('end-ip', ''))):
            rng = (ip2int(_unq(e.sets['start-ip'])), ip2int(_unq(e.sets['end-ip'])))
        elif t == 'ipmask':
            p = _tok(e.sets.get('subnet', ''))
            if len(p) >= 2 and _valid(p[0]) and mask_plen(p[1]) is not None:
                rng = net_range(p[0], mask_plen(p[1]))
        if rng:
            addr[e.name] = [rng]
    for e in _forti_edits(root, 'firewall addrgrp'):
        grp[e.name] = _tok(e.sets.get('member', ''))

    def resolve(name, depth=0):
        if name in addr:
            return addr[name]
        if name in grp and depth < 6:
            out = []
            for m in grp[name]:
                out.extend(resolve(m, depth + 1))
            return out
        return []
    return resolve


def _forti_sel(e, side, resolve):
    """Phase2 selector ranges for side 'src'|'dst'."""
    typ = (e.sets.get(f'{side}-addr-type') or 'subnet').strip()
    if typ == 'name':
        out = []
        for nm in _tok(e.sets.get(f'{side}-name', '')):
            out.extend(resolve(nm))
        return out
    if typ == 'range':
        a, b = _unq(e.sets.get(f'{side}-start-ip', '')), _unq(e.sets.get(f'{side}-end-ip', ''))
        return [(ip2int(a), ip2int(b))] if _valid(a) and _valid(b) else []
    if typ == 'ip':
        a = _tok(e.sets.get(f'{side}-start-ip') or e.sets.get(f'{side}-subnet', ''))
        return [net_range(a[0], 32)] if a and _valid(a[0]) else []
    a = _tok(e.sets.get(f'{side}-subnet', ''))
    if len(a) >= 2 and _valid(a[0]) and mask_plen(a[1]) is not None:
        return [net_range(a[0], mask_plen(a[1]))]
    return []


def parse_fortios(text, root=None):
    root = forti_tree(text) if root is None else root
    contexts = _forti_cfgs(root, 'vdom')
    if contexts:
        result = {'pools': [], 'dhcp': [], 'tunnels': [], 'warnings': [
            'VDOM-specific VPN objects retained separately; a scoped operational capture is required for flow validation.']}
        for section in contexts:
            for entry in section.kids:
                if entry.kind != 'edit':
                    continue
                part = parse_fortios('', root=entry)
                for key in ('pools', 'dhcp', 'tunnels'):
                    result[key].extend(dict(item, context=entry.name) for item in part[key])
        return result
    resolve = _forti_addr_table(root)
    pools, dhcp, tunnels = [], [], []

    # SSL-VPN pools (settings default + per-portal override)
    for st in _forti_cfgs(root, 'vpn ssl settings'):
        src_if = _tok(st.sets.get('source-interface', ''))
        default_portal = _unq(st.sets.get('default-portal', ''))
        portals = [default_portal] if default_portal else []
        for ar in _forti_cfgs(st, 'authentication-rule'):
            for e in ar.kids:
                p = _unq(e.sets.get('portal', ''))
                if p:
                    portals.append(p)
        for nm in _tok(st.sets.get('tunnel-ip-pools', '')):
            for rng in resolve(nm):
                pools.append({'name': nm, 'start': int2ip(rng[0]), 'end': int2ip(rng[1]), 'kind': 'ssl-vpn',
                              'via': ['ssl.root'], 'iface': src_if[0] if src_if else None, 'ifaces': src_if,
                              'policy': _uniq(portals), 'type': 'fortios-sslvpn-pool'})
    for e in _forti_edits(root, 'vpn ssl web portal'):
        for nm in _tok(e.sets.get('ip-pools', '')):
            for rng in resolve(nm):
                pools.append({'name': nm, 'start': int2ip(rng[0]), 'end': int2ip(rng[1]), 'kind': 'ssl-vpn',
                              'via': ['ssl.root'], 'iface': None, 'ifaces': [], 'policy': [f'portal {e.name}'],
                              'type': 'fortios-sslvpn-pool'})

    # IPsec phase1: dial-up mode-cfg pools + tunnel records
    p1 = {}
    for path in ('vpn ipsec phase1-interface', 'vpn ipsec phase1'):
        for e in _forti_edits(root, path):
            p1[e.name] = e
            iface = _unq(e.sets.get('interface', ''))
            start = _unq(e.sets.get('ipv4-start-ip', ''))
            end = _unq(e.sets.get('ipv4-end-ip', ''))
            ranges = []
            if _valid(start) and _valid(end):
                ranges.append((ip2int(start), ip2int(end)))
            for nm in _tok(e.sets.get('ipv4-name', '')):
                ranges.extend(resolve(nm))
            modecfg = (e.sets.get('mode-cfg') or '').strip() == 'enable' or \
                      (e.sets.get('assign-ip') or '').strip() == 'enable' or bool(ranges)
            if modecfg:
                for rng in _uniq(ranges):
                    pools.append({'name': f'{e.name} mode-cfg', 'start': int2ip(rng[0]), 'end': int2ip(rng[1]),
                                  'kind': 'ipsec-modecfg', 'via': [e.name], 'iface': iface or None,
                                  'ifaces': [iface] if iface else [], 'policy': [], 'type': 'fortios-modecfg-pool'})
            gw = _unq(e.sets.get('remote-gw', ''))
            ttype = (e.sets.get('type') or 'static').strip()
            tunnels.append({'name': e.name, 'kind': 'dialup' if ttype == 'dynamic' else 'route-based',
                            'peer': gw if _valid(gw) else ('dynamic' if ttype == 'dynamic' else
                                                           (_unq(e.sets.get('remotegw-ddns', '')) or None)),
                            'iface': iface or None, 'tun_if': e.name, 'remotes': [], 'locals': [],
                            'type': 'ipsec', 'mode_cfg_pool': bool(modecfg and ranges)})
    tmap = {t['name']: t for t in tunnels}
    for path in ('vpn ipsec phase2-interface', 'vpn ipsec phase2'):
        for e in _forti_edits(root, path):
            t = tmap.get(_unq(e.sets.get('phase1name', '')))
            if not t:
                continue
            t.setdefault('selectors', []).append(e.name)
            t.setdefault('selector_pairs', []).append({'name': e.name,
                'locals': [_rng_rec(r) for r in _forti_sel(e, 'src', resolve) if r],
                'remotes': [_rng_rec(r) for r in _forti_sel(e, 'dst', resolve) if r]})
            for rng in _forti_sel(e, 'dst', resolve):
                if rng and not _is_default_net(rng):
                    t['remotes'].append(_rng_rec(rng))
            for rng in _forti_sel(e, 'src', resolve):
                if rng and not _is_default_net(rng):
                    t['locals'].append(_rng_rec(rng))
    for t in tunnels:
        t['remotes'] = [dict(x) for x in {(r['s'], r['e']): r for r in t['remotes']}.values()]
        t['locals'] = [dict(x) for x in {(r['s'], r['e']): r for r in t['locals']}.values()]

    # DHCP servers
    for e in _forti_edits(root, 'system dhcp server'):
        iface = _unq(e.sets.get('interface', ''))
        gw = _unq(e.sets.get('default-gateway', ''))
        nm = _tok(e.sets.get('netmask', ''))
        plen = mask_plen(nm[0]) if nm else None
        for rc in _forti_cfgs(e, 'ip-range'):
            for r in rc.kids:
                a, b = _unq(r.sets.get('start-ip', '')), _unq(r.sets.get('end-ip', ''))
                if _valid(a) and _valid(b):
                    dhcp.append({'name': f'dhcp-{e.name}', 'start': a, 'end': b, 'iface': iface or None,
                                 'gw': gw if _valid(gw) else None, 'plen': plen, 'vendor': 'fortios'})
    return {'pools': pools, 'dhcp': dhcp, 'tunnels': tunnels}


# ═══════════════════════════════════════════════════════════════════════════
#  Block-structured CLI (ASA / IOS)
# ═══════════════════════════════════════════════════════════════════════════

def _blocks(text):
    """[(head, [child lines stripped])] — a child line starts with whitespace."""
    out = []
    for raw in text.splitlines():
        raw = raw.rstrip('\r\n')
        if not raw.strip() or raw.lstrip().startswith(('!', '#', ':')):
            continue
        if raw[0] in ' \t':
            if out:
                out[-1][1].append(raw.strip())
        else:
            out.append((raw.strip(), []))
    return out


def _acl_spec(tok, i, objs):
    """ASA/IOS-extended ACL address spec at tok[i]; returns (ranges, next_i)."""
    if i >= len(tok):
        return [], i
    t = tok[i]
    if t in ('any', 'any4'):
        return [FULL], i + 1
    if t == 'host' and i + 1 < len(tok) and _valid(tok[i + 1]):
        return [(ip2int(tok[i + 1]),) * 2], i + 2
    if t in ('object', 'object-group') and i + 1 < len(tok):
        return list(objs(tok[i + 1])), i + 2
    if _valid(t) and i + 1 < len(tok) and _valid(tok[i + 1]):
        pl = mask_plen(tok[i + 1])
        if pl is not None:
            return [net_range(t, pl)], i + 2
    if _valid(t):
        return [(ip2int(t),) * 2], i + 1
    return [], i + 1


def _asa_objects(blocks):
    nets, groups = {}, {}
    for head, kids in blocks:
        m = re.match(r'object network (\S+)', head)
        if m:
            for k in kids:
                p = k.split()
                if p[0] == 'subnet' and len(p) >= 3 and _valid(p[1]) and mask_plen(p[2]) is not None:
                    nets[m.group(1)] = [net_range(p[1], mask_plen(p[2]))]
                elif p[0] == 'host' and len(p) >= 2 and _valid(p[1]):
                    nets[m.group(1)] = [(ip2int(p[1]),) * 2]
                elif p[0] == 'range' and len(p) >= 3 and _valid(p[1]) and _valid(p[2]):
                    nets[m.group(1)] = [(ip2int(p[1]), ip2int(p[2]))]
            continue
        m = re.match(r'object-group network (\S+)', head)
        if m:
            groups[m.group(1)] = kids

    def resolve(name, depth=0):
        if name in nets:
            return nets[name]
        out = []
        if name in groups and depth < 6:
            for k in groups[name]:
                p = k.split()
                if p[0] == 'network-object':
                    if len(p) >= 3 and p[1] == 'host' and _valid(p[2]):
                        out.append((ip2int(p[2]),) * 2)
                    elif len(p) >= 3 and p[1] == 'object':
                        out.extend(resolve(p[2], depth + 1))
                    elif len(p) >= 3 and _valid(p[1]) and mask_plen(p[2]) is not None:
                        out.append(net_range(p[1], mask_plen(p[2])))
                elif p[0] == 'group-object' and len(p) >= 2:
                    out.extend(resolve(p[1], depth + 1))
        return out
    return resolve


def _acl_pairs(blocks, kind, objs):
    """{acl_name: [(src_ranges, dst_ranges)]} for permit ip lines (ASA 'extended', IOS named/numbered)."""
    acls = {}

    def add(name, toks):
        # toks: after 'permit <proto>'
        s, i = _acl_spec(toks, 0, objs)
        d, _ = _acl_spec(toks, i, objs)
        if s and d:
            acls.setdefault(name, []).append((s, d))

    for head, kids in blocks:
        if kind == 'asa':
            m = re.match(r'access-list (\S+) extended permit (\S+) (.*)', head)
            if m and m.group(2) in ('ip', 'ipv4', 'tcp', 'udp', 'icmp', 'esp'):
                add(m.group(1), m.group(3).split())
        else:
            if head.startswith('ip access-list extended '):
                name = head.split()[3]
                for k in kids:
                    k = re.sub(r'^\d+\s+', '', k)
                    mm = re.match(r'permit (\S+) (.*)', k)
                    if mm:
                        add(name, _ios_wild_to_mask(mm.group(2).split()))
                continue
            m = re.match(r'access-list (\d+) permit (\S+) (.*)', head)
            if m:
                add(m.group(1), _ios_wild_to_mask(m.group(3).split()))
    return acls


def _ios_wild_to_mask(tok):
    """Rewrite 'A WILD' pairs into 'A MASK' so _acl_spec can read them."""
    out, i = [], 0
    while i < len(tok):
        t = tok[i]
        if _valid(t) and i + 1 < len(tok) and _valid(tok[i + 1]) and wild_plen(tok[i + 1]) is not None:
            out += [t, int2ip((0xFFFFFFFF << (32 - wild_plen(tok[i + 1]))) & 0xFFFFFFFF)]
            i += 2
        else:
            out.append(t)
            i += 1
    return out


def parse_asa(text):
    bl = _blocks(text)
    objs = _asa_objects(bl)
    pools_def, pools, dhcp, tunnels = {}, [], [], []
    tg_pools, tg_gp, gp_pools = {}, {}, {}
    ra_ifaces, framed = [], []
    crypto = {}          # (map, seq) -> {'acl','peers'}
    crypto_if = {}       # map -> iface
    acls = _acl_pairs(bl, 'asa', objs)

    for head, kids in bl:
        m = re.match(r'ip local pool (\S+) (' + IP + r')-(' + IP + r')(?: mask (' + IP + r'))?', head)
        if m and _valid(m.group(2)) and _valid(m.group(3)):
            pools_def[m.group(1)] = (m.group(2), m.group(3), m.group(4))
            continue
        m = re.match(r'dhcpd address (' + IP + r')-(' + IP + r') (\S+)', head)
        if m:
            dhcp.append({'name': f'dhcpd-{m.group(3)}', 'start': m.group(1), 'end': m.group(2),
                         'iface': m.group(3), 'gw': None, 'plen': None, 'vendor': 'asa'})
            continue
        m = re.match(r'tunnel-group (\S+) general-attributes', head)
        if m:
            for k in kids:
                mm = re.match(r'address-pool (?:\((\S+)\) )?(.+)', k)
                if mm:
                    tg_pools.setdefault(m.group(1), []).extend(mm.group(2).split())
                mm = re.match(r'default-group-policy (\S+)', k)
                if mm:
                    tg_gp[m.group(1)] = mm.group(1)
            continue
        m = re.match(r'group-policy (\S+) attributes', head)
        if m:
            for k in kids:
                mm = re.match(r'address-pools value (.+)', k)
                if mm:
                    gp_pools.setdefault(m.group(1), []).extend(mm.group(1).split())
            continue
        m = re.match(r'username (\S+) attributes', head)
        if m:
            for k in kids:
                mm = re.match(r'vpn-framed-ip-address (' + IP + r')(?: (' + IP + r'))?', k)
                if mm:
                    framed.append({'name': f'user {m.group(1)}', 'start': mm.group(1), 'end': mm.group(1),
                                   'kind': 'vpn-static-ip', 'via': [], 'iface': None, 'ifaces': [],
                                   'policy': [], 'type': 'asa-framed-ip', 'user': m.group(1)})
            continue
        if head == 'webvpn':
            for k in kids:
                mm = re.match(r'enable (\S+)', k)
                if mm:
                    ra_ifaces.append(mm.group(1))
            continue
        m = re.match(r'crypto (?:ikev1|ikev2|isakmp) enable (\S+)', head)
        if m:
            ra_ifaces.append(m.group(1))
            continue
        m = re.match(r'crypto map (\S+) (\d+) match address (\S+)', head)
        if m:
            crypto.setdefault((m.group(1), int(m.group(2))), {})['acl'] = m.group(3)
            continue
        m = re.match(r'crypto map (\S+) (\d+) set peer (.+)', head)
        if m:
            crypto.setdefault((m.group(1), int(m.group(2))), {})['peers'] = [p for p in m.group(3).split() if _valid(p)]
            continue
        m = re.match(r'crypto map (\S+) interface (\S+)', head)
        if m:
            crypto_if[m.group(1)] = m.group(2)
            continue
        m = re.match(r'interface (Tunnel\S+)', head)
        if m:
            t = {'name': m.group(1), 'kind': 'vti', 'peer': None, 'iface': None, 'tun_if': m.group(1),
                 'remotes': [], 'locals': [], 'type': 'ipsec'}
            for k in kids:
                mm = re.match(r'nameif (\S+)', k)
                if mm:
                    t['tun_if'] = mm.group(1)
                mm = re.match(r'tunnel destination (' + IP + r')', k)
                if mm:
                    t['peer'] = mm.group(1)
                mm = re.match(r'tunnel source interface (\S+)', k)
                if mm:
                    t['iface'] = mm.group(1)
            if t['peer']:
                tunnels.append(t)

    ra_ifaces = _uniq(ra_ifaces)
    # pool -> tunnel-groups / group-policies referencing it
    for name, (a, b, mask) in pools_def.items():
        via, pol = [], []
        for tg, plist in tg_pools.items():
            if name in plist:
                via.append(tg)
        for gp, plist in gp_pools.items():
            if name in plist:
                pol.append(gp)
                via += [tg for tg, g in tg_gp.items() if g == gp]
        pools.append({'name': name, 'start': a, 'end': b, 'kind': 'ra-vpn' if via or pol else 'address-pool', 'via': _uniq(via), 'iface': ra_ifaces[0] if ra_ifaces else None,
                      'ifaces': ra_ifaces, 'policy': _uniq(pol), 'type': 'asa-local-pool', 'mask': mask,
                      'unreferenced': not (via or pol)})
    pools += framed

    for (mp, seq), c in sorted(crypto.items()):
        if not c.get('peers'):
            continue
        t = {'name': f'crypto-map {mp} {seq}', 'kind': 'policy-based', 'peer': c['peers'][0], 'peers': c['peers'],
             'iface': crypto_if.get(mp), 'tun_if': None, 'remotes': [], 'locals': [], 'type': 'ipsec', 'acl': c.get('acl')}
        for s, d in acls.get(c.get('acl'), []):
            t.setdefault('selector_pairs', []).append({'name': c.get('acl'),
                'locals': [_rng_rec(r) for r in s if r], 'remotes': [_rng_rec(r) for r in d if r]})
            t['locals'] += [_rng_rec(r) for r in s if r and not _is_default_net(r)]
            t['remotes'] += [_rng_rec(r) for r in d if r and not _is_default_net(r)]
        tunnels.append(t)
    return {'pools': pools, 'dhcp': dhcp, 'tunnels': tunnels}


def parse_ios(text):
    bl = _blocks(text)
    pools_def, pools, dhcp, tunnels = {}, [], [], []
    refs = {}              # pool -> [group/policy names]
    crypto, crypto_if = {}, {}
    acls = _acl_pairs(bl, 'ios', lambda n: [])
    for head, kids in bl:
        m = re.match(r'ip local pool (?:group \S+ )?(\S+) (' + IP + r')(?: (' + IP + r'))?\s*$', head)
        if m and _valid(m.group(2)):
            pools_def[m.group(1)] = (m.group(2), m.group(3) or m.group(2))
            continue
        m = re.match(r'ip dhcp pool (\S+)', head)
        if m:
            net, gw = None, None
            for k in kids:
                mm = re.match(r'network (' + IP + r') (?:(' + IP + r')|/(\d+))', k)
                if mm:
                    pl = mask_plen(mm.group(2) or mm.group(3))
                    if pl is not None:
                        net = (mm.group(1), pl)
                mm = re.match(r'default-router (' + IP + r')', k)
                if mm:
                    gw = mm.group(1)
            if net:
                rng = net_range(*net)
                dhcp.append({'name': f'dhcp {m.group(1)}', 'start': int2ip(rng[0]), 'end': int2ip(rng[1]),
                             'iface': None, 'gw': gw, 'plen': net[1], 'vendor': 'ios'})
            continue
        m = re.match(r'crypto (?:isakmp client configuration group|ikev2 authorization policy) (\S+)', head)
        if m:
            for k in kids:
                mm = re.match(r'pool (\S+)', k)
                if mm:
                    refs.setdefault(mm.group(1), []).append(m.group(1))
            continue
        if head.startswith('webvpn context') or head.startswith('webvpn gateway'):
            for k in kids:
                mm = re.match(r'svc address-pool "?(\S+?)"?(?: |$)', k)
                if mm:
                    refs.setdefault(mm.group(1), []).append('webvpn')
            continue
        m = re.match(r'crypto map (\S+) (\d+) ipsec-isakmp', head)
        if m:
            c = crypto.setdefault((m.group(1), int(m.group(2))), {'peers': []})
            for k in kids:
                mm = re.match(r'set peer (' + IP + r')', k)
                if mm:
                    c['peers'].append(mm.group(1))
                mm = re.match(r'match address (\S+)', k)
                if mm:
                    c['acl'] = mm.group(1)
            continue
        m = re.match(r'interface (\S+)', head)
        if m:
            t = {'name': m.group(1), 'kind': 'gre', 'peer': None, 'iface': None, 'tun_if': m.group(1),
                 'remotes': [], 'locals': [], 'type': 'gre'}
            for k in kids:
                mm = re.match(r'crypto map (\S+)', k)
                if mm:
                    crypto_if[mm.group(1)] = m.group(1)
                mm = re.match(r'tunnel destination (' + IP + r')', k)
                if mm:
                    t['peer'] = mm.group(1)
                mm = re.match(r'tunnel source (\S+)', k)
                if mm:
                    t['iface'] = mm.group(1)
                if k.startswith('tunnel protection ipsec') or re.match(r'tunnel mode ipsec', k):
                    t['kind'], t['type'] = 'vti', 'ipsec'
            if t['peer'] and m.group(1).lower().startswith('tunnel'):
                tunnels.append(t)
    for name, (a, b) in pools_def.items():
        r = refs.get(name, [])
        pools.append({'name': name, 'start': a, 'end': b, 'kind': 'ra-vpn' if r else 'address-pool',
                      'via': _uniq(r), 'iface': None, 'ifaces': [], 'policy': [], 'type': 'ios-local-pool',
                      'unreferenced': not r})
    for (mp, seq), c in sorted(crypto.items()):
        if not c['peers']:
            continue
        t = {'name': f'crypto-map {mp} {seq}', 'kind': 'policy-based', 'peer': c['peers'][0], 'peers': c['peers'],
             'iface': crypto_if.get(mp), 'tun_if': None, 'remotes': [], 'locals': [], 'type': 'ipsec', 'acl': c.get('acl')}
        for s, d in acls.get(c.get('acl'), []):
            t.setdefault('selector_pairs', []).append({'name': c.get('acl'),
                'locals': [_rng_rec(r) for r in s if r], 'remotes': [_rng_rec(r) for r in d if r]})
            t['locals'] += [_rng_rec(r) for r in s if r and not _is_default_net(r)]
            t['remotes'] += [_rng_rec(r) for r in d if r and not _is_default_net(r)]
        tunnels.append(t)
    return {'pools': pools, 'dhcp': dhcp, 'tunnels': tunnels}


# ═══════════════════════════════════════════════════════════════════════════
#  Junos
# ═══════════════════════════════════════════════════════════════════════════

def junos_to_set(text):
    """Hierarchical `show configuration` -> flat `set ...` lines."""
    out, path, inactive = [], [], []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(('#', '/*', '*', '##')):
            continue
        disabled = s.startswith('inactive:')
        s = re.sub(r'^inactive:\s*', '', s)
        if s.endswith('{'):
            path.append(s[:-1].strip())
            inactive.append(disabled or any(inactive))
        elif s == '}':
            if path:
                path.pop()
                inactive.pop()
        elif s.endswith(';'):
            if not disabled and not any(inactive):
                out.append('set ' + ' '.join(path + [s[:-1].strip()]))
    return out


def _junos_lines(text):
    marker = re.search(r'===\s*SHOW CONFIGURATION\s*\|\s*DISPLAY SET\s*===', text)
    if marker:
        text = text[marker.end():]
    lines = [l.strip() for l in text.splitlines() if l.strip().startswith('set ')]
    if lines:
        disabled = [l.strip().split()[1:] for l in text.splitlines() if l.strip().startswith('deactivate ')]
        return [l for l in lines if not any(l.split()[1:1 + len(p)] == p for p in disabled)]
    return junos_to_set(text)


def parse_junos(text):
    lines = _junos_lines(text)
    pool_net, pool_rng = {}, {}
    prof_pool = {}                      # access profile -> pools
    gw = {}                              # ike gateway -> attrs
    vpn = {}                             # ipsec vpn -> attrs
    dyn_pool = {}                        # dynamic-vpn client -> pool
    dhcp_groups = {}                     # group -> [interfaces]
    for s in lines:
        p = s.split()
        if len(p) < 3:
            continue
        m = re.match(r'set access address-assignment pool (\S+) family inet network (' + IP + r')/(\d+)', s)
        if m:
            pool_net[m.group(1)] = (m.group(2), int(m.group(3)))
            continue
        m = re.match(r'set access address-assignment pool (\S+) family inet range (\S+) (low|high) (' + IP + r')', s)
        if m:
            pool_rng.setdefault(m.group(1), {}).setdefault(m.group(2), {})[m.group(3)] = m.group(4)
            continue
        m = re.match(r'set access profile (\S+) address-assignment pool (\S+)', s)
        if m:
            prof_pool.setdefault(m.group(1), []).append(m.group(2))
            continue
        m = re.match(r'set security ike gateway (\S+) (address|external-interface|dynamic|aaa access-profile) ?(\S*)', s)
        if m:
            g = gw.setdefault(m.group(1), {'peers': [], 'dynamic': False})
            if m.group(2) == 'address' and _valid(m.group(3)):
                g['peers'].append(m.group(3))
            elif m.group(2) == 'external-interface':
                g['iface'] = m.group(3)
            elif m.group(2) == 'dynamic':
                g['dynamic'] = True
            elif m.group(2).startswith('aaa'):
                g['profile'] = m.group(3)
            continue
        m = re.match(r'set security ipsec vpn (\S+) ike gateway (\S+)', s)
        if m:
            vpn.setdefault(m.group(1), {'ts': {}})['gw'] = m.group(2)
            continue
        m = re.match(r'set security ipsec vpn (\S+) bind-interface (\S+)', s)
        if m:
            vpn.setdefault(m.group(1), {'ts': {}})['bind'] = m.group(2)
            continue
        m = re.match(r'set security ipsec vpn (\S+) traffic-selector (\S+) (local-ip|remote-ip) (' + IP + r')/(\d+)', s)
        if m:
            vpn.setdefault(m.group(1), {'ts': {}})['ts'].setdefault(m.group(2), {})[m.group(3)] = (m.group(4), int(m.group(5)))
            continue
        m = re.match(r'set security ipsec vpn (\S+) ike proxy-identity (local|remote) (' + IP + r')/(\d+)', s)
        if m:
            vpn.setdefault(m.group(1), {'ts': {}})['ts'].setdefault('proxy-identity', {})[m.group(2) + '-ip'] = (m.group(3), int(m.group(4)))
            continue
        m = re.match(r'set security dynamic-vpn clients (\S+) address-pool (\S+)', s)
        if m:
            dyn_pool[m.group(1)] = m.group(2)
            continue
        m = re.match(r'set system services dhcp-local-server group (\S+) interface (\S+)', s)
        if m:
            dhcp_groups.setdefault(m.group(1), []).append(m.group(2))

    # pool -> ranges
    pool_ranges = {}
    for name in set(pool_net) | set(pool_rng):
        rs = []
        for rn, d in pool_rng.get(name, {}).items():
            if 'low' in d and 'high' in d:
                rs.append((f'{name}/{rn}', d['low'], d['high']))
        if not rs and name in pool_net:
            r = net_range(*pool_net[name])
            rs.append((name, int2ip(r[0]), int2ip(r[1])))
        pool_ranges[name] = rs

    vpn_use = {}                           # pool -> {'via': [], 'policy': [], 'iface': x}
    for g, a in gw.items():
        for pr in prof_pool.get(a.get('profile'), []):
            u = vpn_use.setdefault(pr, {'via': [], 'policy': [], 'iface': a.get('iface')})
            u['via'].append(g)
            u['policy'].append(a.get('profile'))
    for c, pr in dyn_pool.items():
        u = vpn_use.setdefault(pr, {'via': [], 'policy': [], 'iface': None})
        u['via'].append(f'dynamic-vpn {c}')

    pools, dhcp = [], []
    dhcp_ifs = _uniq([i for v in dhcp_groups.values() for i in v])
    for name, rs in pool_ranges.items():
        u = vpn_use.get(name)
        for rn, a, b in rs:
            if u:
                pools.append({'name': rn, 'start': a, 'end': b, 'kind': 'ra-vpn', 'via': _uniq(u['via']),
                              'iface': u['iface'], 'ifaces': [u['iface']] if u['iface'] else [],
                              'policy': _uniq(u['policy']), 'type': 'junos-address-pool'})
            else:
                dhcp.append({'name': rn, 'start': a, 'end': b, 'iface': None, 'ifaces': dhcp_ifs, 'gw': None,
                             'plen': pool_net.get(name, (None, None))[1], 'vendor': 'junos'})

    tunnels = []
    for v, a in vpn.items():
        g = gw.get(a.get('gw'), {})
        t = {'name': v, 'kind': 'route-based' if a.get('bind') else 'policy-based',
             'peer': (g.get('peers') or [None])[0] or ('dynamic' if g.get('dynamic') else None),
             'peers': g.get('peers', []), 'iface': g.get('iface'), 'tun_if': a.get('bind'),
             'remotes': [], 'locals': [], 'type': 'ipsec', 'gateway': a.get('gw')}
        for ts in a['ts'].values():
            if 'local-ip' in ts and 'remote-ip' in ts:
                local, remote = net_range(*ts['local-ip']), net_range(*ts['remote-ip'])
                if local and remote:
                    t.setdefault('selector_pairs', []).append({'name': v,
                        'locals': [_rng_rec(local)], 'remotes': [_rng_rec(remote)]})
            if 'remote-ip' in ts:
                r = net_range(*ts['remote-ip'])
                if r and not _is_default_net(r):
                    t['remotes'].append(_rng_rec(r))
            if 'local-ip' in ts:
                r = net_range(*ts['local-ip'])
                if r and not _is_default_net(r):
                    t['locals'].append(_rng_rec(r))
        tunnels.append(t)
    return {'pools': pools, 'dhcp': dhcp, 'tunnels': tunnels}


# ═══════════════════════════════════════════════════════════════════════════

def parse_network_config(vendor, text):
    """Declared interface addresses and static routes, never an installed RIB.

    The caller keeps configured routes separate from captured forwarding state.
    Multi-context FortiOS configs require scoped captures; do not flatten VDOMs.
    """
    interfaces, routes, warnings = [], [], []

    def interface(name, address, mask, alias=None, vrf='default'):
        pl = mask_plen(mask)
        if _valid(address) and pl is not None:
            interfaces.append({'name': name, 'ip': address, 'plen': pl, 'alias': alias,
                               'src': 'config', 'vrf': vrf})

    def route(prefix, plen, gateway, iface=None, vrf='default'):
        rng = net_range(prefix, plen)
        if rng and (_valid(gateway or '') or iface):
            routes.append({'net': int2ip(rng[0]), 'plen': int(plen), 'code': 'configured-static',
                'kind': 'static', 'ad': None, 'metric': None, 'vrf': vrf,
                'nhs': [{'ip': gateway if _valid(gateway or '') else None, 'iface': iface}],
                'configured_only': True})

    if vendor in ('asa', 'ios', 'nxos', 'os10'):
        for head, kids in _blocks(text):
            if head.startswith('interface '):
                name, alias, vrf = head.split()[1], None, 'default'
                for kid in kids:
                    if kid.startswith('nameif '):
                        alias = kid.split()[1]
                    m = re.match(r'(?:ip vrf forwarding|vrf forwarding|vrf member) (\S+)', kid)
                    if m:
                        vrf = m[1]
                for kid in kids:
                    m = re.match(r'(?:ip|ipv4) address (' + IP + r')(?:/(\d+)| (' + IP + r'))', kid)
                    if m:
                        interface(name, m[1], m[2] or m[3], alias, vrf)
                        standby = re.search(r' standby (' + IP + r')', kid)
                        if standby:
                            interface(name, standby[1], m[2] or m[3], alias, vrf)
                primary = next((e for e in interfaces if e['name'] == name), None)
                if primary and vendor in ('ios', 'nxos', 'os10'):
                    for kid in kids:
                        virtual = re.match(r'(?:standby(?: \d+)? ip|vrrp \d+ ip) (' + IP + r')', kid)
                        if virtual:
                            interface(name, virtual[1], primary['plen'], alias, vrf)
                            interfaces[-1]['kind'] = 'vip'
            m = re.match(r'ip route (?:vrf (\S+) )?(' + IP + r')(?:/(\d+)| (' + IP + r')) (\S+)', head)
            if m:
                pl = mask_plen(m[3] or m[4])
                if pl is not None:
                    route(m[2], pl, m[5], None if _valid(m[5]) else m[5], m[1] or 'default')
            m = re.match(r'route (\S+) (' + IP + r') (' + IP + r') (' + IP + r')', head)
            if m and mask_plen(m[3]) is not None:
                route(m[2], mask_plen(m[3]), m[4], m[1])
    elif vendor == 'junos':
        for line in _junos_lines(text):
            m = re.match(r'set interfaces (\S+) unit (\d+) family inet address (' + IP + r')/(\d+)', line)
            if m:
                interface(m[1] + '.' + m[2], m[3], m[4])
            m = re.match(r'set (?:routing-instances (\S+) )?routing-options static route (' + IP + r')/(\d+) next-hop (' + IP + r')', line)
            if m:
                route(m[2], m[3], m[4], vrf=m[1] or 'default')
    elif vendor == 'fortios':
        root = forti_tree(text)
        if _forti_cfgs(root, 'vdom'):
            warnings.append('Multi-VDOM configuration requires context-scoped captures; interface ownership not flattened.')
        else:
            for item in _forti_edits(root, 'system interface'):
                values = _tok(item.sets.get('ip', ''))
                if len(values) >= 2:
                    interface(item.name, values[0], values[1], _unq(item.sets.get('alias', '')) or None,
                              _unq(item.sets.get('vrf', 'default')))
                for section in _forti_cfgs(item, 'secondaryip'):
                    for child in section.kids:
                        values = _tok(child.sets.get('ip', ''))
                        if len(values) >= 2:
                            interface(item.name, values[0], values[1])
            for item in _forti_edits(root, 'router static'):
                values = _tok(item.sets.get('dst', '0.0.0.0 0.0.0.0'))
                if len(values) >= 2 and mask_plen(values[1]) is not None:
                    route(values[0], mask_plen(values[1]), _unq(item.sets.get('gateway', '')),
                          _unq(item.sets.get('device', '')) or None)
    return {'interfaces': interfaces, 'configured_routes': routes, 'warnings': warnings}


def parse_config(vendor, text):
    """{'pools','dhcp','tunnels'} for a running-config backup; empty lists for unsupported vendors."""
    empty = {'pools': [], 'dhcp': [], 'tunnels': []}
    if not text:
        return empty
    fn = {'fortios': parse_fortios, 'asa': parse_asa, 'ios': parse_ios, 'junos': parse_junos}.get(vendor)
    if not fn:
        return empty
    try:
        out = fn(text)
    except Exception as exc:
        return dict(empty, warnings=[f'{vendor} config parser failed ({type(exc).__name__}); coverage incomplete'])
    merged = {}
    for p in out['pools']:
        p.setdefault('vendor', vendor)
        k = (p.get('context'), p.get('name'), p.get('start'), p.get('end'), p.get('kind'))
        m = merged.get(k)
        if m is None:
            merged[k] = p
            continue
        for f in ('via', 'ifaces', 'policy'):
            m[f] = _uniq((m.get(f) or []) + (p.get(f) or []))
        m['iface'] = m.get('iface') or p.get('iface')
    out['pools'] = list(merged.values())
    for t in out['tunnels']:
        t.setdefault('vendor', vendor)
    return out


# ═══════════════════════════════════════════════════════════════════════════
#  Live VPN session tables
# ═══════════════════════════════════════════════════════════════════════════

_KV = re.compile(r'([A-Za-z][A-Za-z ]*?)\s*:\s*(.*?)(?=\s{2,}[A-Za-z][A-Za-z ]*?\s*:|$)')


def find_anyconnect(text, ip):
    """Sessions in ASA `show vpn-sessiondb anyconnect` whose Assigned IP is `ip`."""
    out, cur = [], None
    for line in (text or '').splitlines():
        kv = {k.strip().lower(): v.strip() for k, v in _KV.findall(line.rstrip())}
        if 'username' in kv:
            cur = {'user': kv['username']}
            out.append(cur)
        if cur is None:
            continue
        for src, dst in (('assigned ip', 'assigned'), ('public ip', 'public'), ('group policy', 'group_policy'),
                         ('tunnel group', 'tunnel_group'), ('login time', 'login'), ('protocol', 'protocol')):
            if src in kv:
                cur[dst] = kv[src]
    return [r for r in out if r.get('assigned') == ip]
