#!/usr/bin/env python3
import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import json
import argparse
import subprocess
import re
import functools
import concurrent.futures
from datetime import datetime, timezone
from pathlib import Path
import yaml
from lab_vault_helper import read_vault_file
from parse_inventory import parse_inventory_output, parse_device_identity

import lab_config

import csv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CACHE_DIR = lab_config.get_path('device_cache', os.path.join(BASE_DIR, "data_warehouse", "device_cache", "encrypted"))
EDGE_DIR   = lab_config.get_path('edge_cache', os.path.join(BASE_DIR, "data_warehouse", "edge_warehouse", "edge_configs"))
REPORTS_DIR = lab_config.get_path('reports_dir', os.path.join(BASE_DIR, "data_warehouse", "reports"))
RUNCFG_DIR = lab_config.get_path('running_configs')

VAULT_HDR = "$ANSIBLE_VAULT;1.1;AES256"
UNKNOWN = ('', 'unknown', 'none', 'n/a', 'na', 'not available', 'not specified', '-')

SITE_CODES = {
    'LAB_A': 'Lab A',
    'LAB_B': 'Lab B',
    'LAB_C': 'Lab C',
    'LAB_D': 'Lab D',
    'LAB_E': 'Lab E',
}
SITE_CODES.update(lab_config.get_setting('cmdb_site_codes', {}))
SITE_ORDER = {label: index for index, label in enumerate(SITE_CODES.values(), 1)}
EDGE_NAME_SITE = re.compile(r'^edge_(LAB_A|LAB_B|LAB_C|LAB_D|LAB_E)[_-]?\d+$', re.IGNORECASE)

# ---------------------------------------------------------------------------
# Inventory (single source of truth for names, IPs, sites and device classes)
# ---------------------------------------------------------------------------
INV_DATA = None
HOST_IPS = {}
HOST_INFO = {}
ORPHAN_DIRS = []
UNPARSED = []


def index_inventory(data):
    """Turn `ansible-inventory --list` JSON into {hostvars, membership, group_hosts}."""
    hostvars = data.get('_meta', {}).get('hostvars', {})
    group_hosts = {}

    def hosts_of(group, seen):
        if group in group_hosts:
            return group_hosts[group]
        if group in seen:
            return set()
        seen.add(group)
        info = data.get(group, {})
        acc = set(info.get('hosts', []))
        for child in info.get('children', []):
            acc |= hosts_of(child, seen)
        return acc

    for group in data:
        if group == '_meta':
            continue
        group_hosts[group] = hosts_of(group, set())

    membership = {}
    for group, hosts in group_hosts.items():
        for h in hosts:
            membership.setdefault(h, set()).add(group)
    for h in hostvars:
        membership.setdefault(h, set())
    return {'hostvars': hostvars, 'membership': membership, 'group_hosts': group_hosts,
            'sites': data.get('global_dc', {}).get('children', [])}


def load_inventory():
    global INV_DATA
    if INV_DATA is not None:
        return INV_DATA
    inv_path = lab_config.get_path('inventory_tree', os.path.join(BASE_DIR, "global_inventory", "dc_inventory_tree.yaml"))
    # Membership and management addresses are in the canonical plain YAML.
    # Resolving report scope does not need credentials, group_vars or Ansible.
    with open(inv_path, encoding='utf-8') as fh:
        doc = yaml.safe_load(fh)
    data = {'_meta': {'hostvars': {}}}
    def walk(group, node):
        node = node or {}
        entry = data.setdefault(group, {'hosts': [], 'children': []})
        for host, values in (node.get('hosts') or {}).items():
            entry['hosts'].append(host)
            values = values or {}
            data['_meta']['hostvars'].setdefault(host, {}).update(
                {k: v for k, v in values.items() if k == 'ansible_host'})
        for child, value in (node.get('children') or {}).items():
            entry['children'].append(child)
            walk(child, value)
    walk('all', doc['all'])
    INV_DATA = index_inventory(data)
    return INV_DATA


def site_of(groups):
    for s in ('LAB_E', *((INV_DATA or {}).get('sites', [])), *SITE_CODES):
        if s in groups:
            return s
    return ''


def classify(groups):
    """(ci_class, device_type, sort_rank) from inventory group names; None when no group says."""
    g = [x.lower() for x in groups]
    if any(x.endswith('console_switches') for x in g):
        return ('switch', 'Console Switch', 5)
    if any(x.endswith('firewalls') or x.endswith('_asa') for x in g):
        return ('firewall', 'Firewall', 1)
    if any(x.endswith('core_switches') or x == 'global_nexus_switches' for x in g):
        return ('switch', 'Switch', 2)
    if any(x.endswith('switches') for x in g):
        return ('switch', 'Switch', 3)
    if any(x.endswith('routers') for x in g):
        return ('router', 'Router', 4)
    if any(x.endswith('_servers') for x in g):
        return ('server', 'Server', 6)
    return None


def manufacturer_of(groups):
    g = ' '.join(x.lower() for x in groups)
    for token, name in (('fortinet', 'Fortinet'), ('juniper', 'Juniper'), ('dell', 'Dell'),
                        ('cisco', 'Cisco'), ('nexus', 'Cisco'), ('_asa', 'Cisco')):
        if token in g:
            return name
    return ''


def legacy_ci_class(device_type, hostname):
    """Original hostname/type heuristic - still used, unchanged, for LAB_E rows."""
    h = hostname.lower()
    dt = str(device_type).lower()
    if 'switch' in dt or 'sw' in h or 'tor' in h: return 'switch'
    if 'router' in dt or 'rtr' in h or 'bor' in h: return 'router'
    if 'firewall' in dt or 'fw' in h or 'asa' in h: return 'firewall'
    if 'server' in dt or 'ntp' in h or 'rvbed' in h: return 'server'
    return 'unknown'


def _stem(name):
    return re.sub(r'(?i)[-_](?:sec|secondary|\d+)$', '', name).lower()


def get_hosts_for_target(target, strict=False):
    """Resolve a group/host to hostnames. strict=True: inventory only (plus EDGE-warehouse routers and
    LAB_E HA twins); never injects stray cache folders."""
    global HOST_IPS, HOST_INFO, ORPHAN_DIRS
    HOST_IPS.clear()
    HOST_INFO.clear()
    ORPHAN_DIRS = []
    try:
        inv = load_inventory()
        hostvars, membership, group_hosts = inv['hostvars'], inv['membership'], inv['group_hosts']

        if target == 'all':
            hosts = list(hostvars)
        elif target in group_hosts:
            hosts = list(group_hosts[target])
        elif target in hostvars:
            hosts = [target]
        else:
            raise ValueError(f'Unknown inventory group or host: {target}')

        for h, vars_dict in hostvars.items():
            if 'ansible_host' in vars_dict:
                HOST_IPS[h] = vars_dict['ansible_host']
        for h in hosts:
            HOST_INFO[h] = {'groups': membership.get(h, set()), 'src': 'inventory'}

        known = {h.lower() for h in hosts}

        if target == 'all' or 'edge' in target.lower():
            if os.path.isdir(EDGE_DIR):
                for dirname in sorted(os.listdir(EDGE_DIR)):
                    if dirname.startswith(('EDGE_LAB_A', 'EDGE_LAB_B', 'EDGE_LAB_D', 'EDGE_LAB_C')) and dirname.lower() not in known:
                        hosts.append(dirname)
                        known.add(dirname.lower())
                        HOST_IPS.setdefault(dirname, 'EDGE Private')
                        HOST_INFO[dirname] = {'groups': set(), 'src': 'edge'}

        if target == 'all' and os.path.isdir(CACHE_DIR):
            all_known = {h.lower() for h in hostvars}
            stems = {}
            for h in hostvars:
                stems.setdefault(_stem(h), h)
            for dirname in sorted(os.listdir(CACHE_DIR)):
                if dirname.startswith('.') or dirname == 'console_devices':
                    continue
                if not os.path.isdir(os.path.join(CACHE_DIR, dirname)):
                    continue
                if dirname.lower() in known:
                    continue
                if not strict:
                    hosts.append(dirname)
                    known.add(dirname.lower())
                    HOST_IPS.setdefault(dirname, 'Offline Cache')
                    continue
                twin = stems.get(_stem(dirname))
                if twin and 'LAB_E' in membership.get(twin, set()) and dirname.lower() not in all_known:
                    hosts.append(dirname)
                    known.add(dirname.lower())
                    HOST_IPS.setdefault(dirname, 'Offline Cache')
                    HOST_INFO[dirname] = {'groups': membership.get(twin, set()), 'src': 'twin'}
                else:
                    ORPHAN_DIRS.append(dirname)

        # case-insensitive dedupe, first spelling wins (inventory order precedes extras)
        seen, out = set(), []
        for h in hosts:
            if h.lower() not in seen:
                seen.add(h.lower())
                out.append(h)
        return out
    except Exception as e:
        print(f"\033[31m[ERROR] Failed to parse inventory: {e}\033[0m")
        return []


# ---------------------------------------------------------------------------
# Cache readers
# ---------------------------------------------------------------------------
@functools.lru_cache(maxsize=None)
def _listing(base):
    try:
        return {d.lower(): d for d in os.listdir(base)}
    except OSError:
        return {}


def _resolve_dir(base, name):
    p = os.path.join(base, name)
    if os.path.isdir(p):
        return p
    real = _listing(base).get(name.lower())
    return os.path.join(base, real) if real else p


def _mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0


def _read_legacy(hostname, host_dir, edge_host_dir):
    """inventory.txt / EDGE version / console show-version text and the newest mtime of the files used."""
    inv_path = os.path.join(host_dir, 'inventory.txt')
    inv_console_path = os.path.join(host_dir, 'inventory_console.txt')
    edge_version_path = os.path.join(edge_host_dir, f"{hostname}_version.txt")
    edge_version_path_alt = os.path.join(edge_host_dir, f"{hostname}_version_+_uptime.txt")
    if not os.path.exists(edge_version_path) and os.path.exists(edge_version_path_alt):
        edge_version_path = edge_version_path_alt

    used, inventory_text = [], ""
    inventory_parts = []
    for path in [inv_path, inv_console_path]:
        if os.path.exists(path):
            used.append(path)
            with open(path, 'r') as f:
                if f.readline().strip() == VAULT_HDR:
                    content = read_vault_file(path)
                    if content: inventory_parts.append(content)
                else:
                    inventory_parts.append("ERROR: Security Policy Violation. Unencrypted cache file rejected.")

    if inventory_parts:
        inventory_text = "\n".join(inventory_parts)
    elif os.path.exists(edge_version_path):
        used.append(edge_version_path)
        with open(edge_version_path, 'r') as f:
            if f.readline().strip() == VAULT_HDR:
                inventory_text = read_vault_file(edge_version_path) or ""
            else:
                inventory_text = "ERROR: Security Policy Violation. Unencrypted cache file rejected."
    elif os.path.exists(host_dir):
        console_parts = []
        for suffix in [f"{hostname}_show_version.txt", f"{hostname}_show_chassis_hardware.txt"]:
            fpath = os.path.join(host_dir, suffix)
            if os.path.exists(fpath):
                with open(fpath, 'r') as f:
                    first = f.readline().strip()
                used.append(fpath)
                if first == VAULT_HDR:
                    content = read_vault_file(fpath)
                    if content:
                        console_parts.append(content)
                elif first:
                    inventory_text = "ERROR: Security Policy Violation. Unencrypted cache file rejected."
                    console_parts = []
                    break
        if console_parts:
            inventory_text = "\n".join(console_parts)

    meta_json = None
    meta_path = os.path.join(host_dir, '_meta.json')
    if os.path.exists(meta_path):
        with open(meta_path, 'r') as f:
            meta_json = f.read()

    mtime = max([_mtime(p) for p in used] or [0])
    return inventory_text, meta_json, mtime


def _jdata(x):
    if isinstance(x, list):
        x = x[0] if x else None
    if isinstance(x, dict):
        x = x.get('data')
    return str(x).strip() if x is not None else ''


def _find_key(obj, key, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                out.extend(v if isinstance(v, list) else [v])
            else:
                _find_key(v, key, out)
    elif isinstance(obj, list):
        for i in obj:
            _find_key(i, key, out)


def _json_objects(text):
    """Every top-level JSON object embedded in CLI text (cluster output wraps each node in 'node0:' banners)."""
    dec, out, i = json.JSONDecoder(), [], 0
    while True:
        i = text.find('{', i)
        if i < 0:
            return out
        try:
            obj, end = dec.raw_decode(text, i)
            out.append(obj)
            i = end
        except ValueError:
            i += 1


def _json_blobs(items):
    if isinstance(items, (str, dict)):
        items = [items]
    blobs = []
    for it in items or []:
        if isinstance(it, (dict, list)):
            blobs.append(it)
        elif isinstance(it, str):
            blobs.extend(_json_objects(it))
    return blobs


def _junos_from_structured(hostname, ver_items, hw_items):
    chassis, sws = [], []
    for b in _json_blobs(hw_items):
        found = []
        _find_key(b, 'chassis-inventory', found)
        for ci in found:
            ch = ci.get('chassis') if isinstance(ci, dict) else None
            ch = ch[0] if isinstance(ch, list) and ch else ch
            if isinstance(ch, dict):
                chassis.append((_jdata(ch.get('serial-number')), _jdata(ch.get('description'))))
    for b in _json_blobs(ver_items):
        _find_key(b, 'software-information', sws)

    def sw_info(sw):
        model = _jdata(sw.get('product-model')).upper() if isinstance(sw, dict) else ''
        os_ver = _jdata(sw.get('junos-version')) if isinstance(sw, dict) else ''
        if not os_ver:
            m = re.search(r'JUNOS Software Release \[([^\]]+)\]', json.dumps(sw), re.IGNORECASE)
            os_ver = m.group(1) if m else ''
        return model, os_ver

    sw_list = [sw_info(s) for s in sws]
    if not chassis and not sw_list:
        return None
    n = max(len(chassis), 1)
    rows = []
    for i in range(n):
        serial, model = chassis[i] if i < len(chassis) else ('', '')
        sw_model, os_ver = sw_list[i] if i < len(sw_list) else (sw_list[0] if sw_list else ('', ''))
        r = parse_inventory_output('', json.dumps({'vendor': 'juniper', 'hostname': hostname}), hostname)
        r['Manufacturer'] = 'Juniper'
        r['Device Type'] = 'Firewall'
        m = model or sw_model
        r['Model'] = m.upper() if m else 'Unknown'
        r['Operating System'] = os_ver or 'Unknown'
        r['Serial number'] = serial or 'Unknown'
        sw = sws[i] if i < len(sws) else {}
        device_name = _jdata(sw.get('host-name')) if isinstance(sw, dict) else ''
        if device_name:
            r['Hostname'] = device_name
            r['Hostname source'] = 'captured device facts'
        rows.append(r)
    return rows if len(rows) > 1 else rows[0]


def _structured_to_parsed(hostname, doc):
    """inventory_structured.json (written by the one_login collector) -> parser-style row(s)."""
    if not isinstance(doc, dict):
        return None
    for key in ('cisco_asa_facts', 'cisco_nxos_facts', 'cisco_ios_facts'):
        f = doc.get(key)
        if isinstance(f, dict) and (f.get('ansible_net_serialnum') or f.get('ansible_net_model') or f.get('ansible_net_version')):
            r = parse_inventory_output('', json.dumps({'vendor': 'cisco', 'hostname': hostname}), hostname)
            r['Manufacturer'] = 'Cisco'
            r['Model'] = str(f.get('ansible_net_model') or 'Unknown')
            r['Operating System'] = str(f.get('ansible_net_version') or 'Unknown')
            r['Serial number'] = str(f.get('ansible_net_serialnum') or 'Unknown')
            if f.get('ansible_net_hostname'):
                r['Hostname'] = str(f['ansible_net_hostname'])
                r['Hostname source'] = 'captured device facts'
                r['FQDN'] = str(f.get('ansible_net_fqdn') or '')
            return r
    dell = (doc.get('dell_facts') or {}).get('raw_version') if isinstance(doc.get('dell_facts'), dict) else None
    if dell:
        r = parse_inventory_output("\n".join(dell), json.dumps({'vendor': 'dellos10', 'hostname': hostname}), hostname)
        return r
    fgt = doc.get('fgt_status')
    if fgt:
        text = "\n".join(fgt) if isinstance(fgt, list) else str(fgt)
        return parse_inventory_output(text, json.dumps({'vendor': 'fortinet', 'hostname': hostname}), hostname)
    if doc.get('junos_ver') or doc.get('junos_hw'):
        return _junos_from_structured(hostname, doc.get('junos_ver'), doc.get('junos_hw'))
    return None


def _read_structured(hostname, host_dir):
    path = os.path.join(host_dir, 'inventory_structured.json')
    if not os.path.exists(path):
        return None, 0
    with open(path, 'r') as f:
        first = f.readline().strip()
    if first != VAULT_HDR:
        return None, 0
    try:
        text = read_vault_file(path)
        doc = json.loads(text) if text else None
    except Exception:
        return None, 0
    parsed = _structured_to_parsed(hostname, doc)
    if parsed is None:
        UNPARSED.append(hostname)
    for row in parsed if isinstance(parsed, list) else [parsed]:
        if isinstance(row, dict) and row.get('Hostname source'):
            row['Hostname source file'] = path
            row['_identity_mtime'] = _mtime(path)
    return parsed, _mtime(path)


def _known(v):
    return str(v).strip().lower() not in UNKNOWN


FILL_KEYS = ('Manufacturer', 'Model', 'Operating System', 'Serial number')


def _fill(primary, secondary):
    """Fill 'Unknown' fields of primary from secondary when both have the same shape."""
    if isinstance(primary, list) and isinstance(secondary, list) and len(primary) == len(secondary):
        return [_fill(p, s) for p, s in zip(primary, secondary)]
    if isinstance(primary, dict) and isinstance(secondary, dict):
        for k in FILL_KEYS:
            if not _known(primary.get(k, '')) and _known(secondary.get(k, '')):
                primary[k] = secondary[k]
        if not primary.get('Hostname source') and secondary.get('Hostname source'):
            for k in ('Hostname', 'Hostname source', 'FQDN', 'Hostname source file', '_identity_mtime'):
                primary[k] = secondary.get(k, '')
    return primary


@functools.lru_cache(maxsize=1)
def _config_index():
    """Exact alias filenames only; ambiguous backups must not rename a device."""
    out = {}
    for path in sorted(Path(RUNCFG_DIR).glob('*/*/*.cfg')):
        out.setdefault(path.stem.lower(), []).append(path)
    return out


def _config_identity(hostname):
    paths = _config_index().get(hostname.lower(), [])
    if len(paths) != 1:
        return {}, 'ambiguous config backups' if paths else ''
    path = paths[0]
    try:
        with path.open(encoding='utf-8') as fh:
            if not fh.readline().startswith('$ANSIBLE_VAULT;'):
                return {}, 'config is not encrypted; rejected'
        text = read_vault_file(str(path))
        if not text:
            return {}, 'config unavailable or unreadable'
        identity = parse_device_identity(text, configuration=True)
        identity['path'] = str(path)
        identity['mtime'] = _mtime(path)
        return identity, 'ambiguous configured hostname' if identity['ambiguous'] else ''
    except (OSError, ValueError):
        return {}, 'config identity could not be read'


def _inventory_rows(hostname):
    info = HOST_INFO.get(hostname, {'groups': set(), 'src': 'inventory'})
    groups = info['groups']
    lab_e = 'LAB_E' in groups

    host_dir = _resolve_dir(CACHE_DIR, hostname)
    edge_host_dir = _resolve_dir(EDGE_DIR, hostname)
    console_host_dir = _resolve_dir(os.path.join(CACHE_DIR, 'console_devices'), hostname)
    if not os.path.exists(host_dir) and os.path.exists(console_host_dir):
        host_dir = console_host_dir

    text, meta_json, legacy_mtime = _read_legacy(hostname, host_dir, edge_host_dir)
    legacy = parse_inventory_output(text, meta_json, hostname)
    for row in legacy if isinstance(legacy, list) else [legacy]:
        if row.get('Hostname source'):
            row['_identity_mtime'] = legacy_mtime

    st_mtime = 0
    if lab_e:
        parsed = legacy
    else:
        structured, st_mtime = _read_structured(hostname, host_dir)
        if structured is None:
            parsed = legacy
        elif st_mtime >= legacy_mtime:
            parsed = _fill(structured, legacy)
        else:
            parsed = _fill(legacy, structured)

    items = parsed if isinstance(parsed, list) else [parsed]
    cls = classify(groups) if groups else None
    site = site_of(groups)
    if not site:
        m = EDGE_NAME_SITE.match(hostname)
        site = m.group(1).upper() if m else ''
    is_edge = any(x.lower().endswith('edge_routers') for x in groups) or info['src'] == 'edge'
    by_type = {'Firewall': ('firewall', 1), 'Switch': ('switch', 3), 'Router': ('router', 4), 'Server': ('server', 6)}
    identity, identity_warning = _config_identity(hostname)

    rows = []
    for i, p in enumerate(items):
        p = dict(p)
        p['Inventory alias'] = hostname
        p['Hostname source'] = p.get('Hostname source', 'inventory fallback; device name unverified')
        captured_name = p.get('Hostname') if p.get('Hostname source', '').startswith('captured') else ''
        captured_mtime = p.get('_identity_mtime') or max(st_mtime, legacy_mtime)
        use_config = identity.get('hostname') and not isinstance(parsed, list) and (
            not captured_name or identity.get('mtime', 0) >= captured_mtime)
        if use_config:
            p['Hostname'] = identity['hostname']
            p['FQDN'] = identity.get('fqdn', '')
            p['Hostname source'] = 'saved running configuration'
            p['Hostname source file'] = identity['path']
        elif not p.get('Hostname source', '').startswith('captured'):
            p['Hostname'] = f'{hostname}-node{i}' if isinstance(parsed, list) else hostname
        p['Identity warning'] = identity_warning
        if captured_name and identity.get('hostname') and captured_name.lower() != identity['hostname'].lower():
            p['Identity warning'] = '; '.join(filter(None, (p['Identity warning'], 'config and captured facts disagree; newer identity used')))
        if p['Hostname'].lower() != hostname.lower():
            p['Identity warning'] = '; '.join(filter(None, (p['Identity warning'], 'device name differs from inventory alias')))
        stamp = identity.get('mtime', 0) if p['Hostname source'] == 'saved running configuration' else captured_mtime
        p['Identity file modified at'] = datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp else ''
        p['Evidence status'] = 'saved snapshot; current state unverified' if stamp else 'no usable captured evidence'
        p['IP Address'] = HOST_IPS.get(hostname, 'Unknown')
        if lab_e:
            ci, sortc = legacy_ci_class(p['Device Type'], hostname), 99
        else:
            if cls:
                ci, p['Device Type'], sortc = cls
            else:
                ci, sortc = by_type.get(p['Device Type'], ('unknown', 99))
            if not _known(p['Manufacturer']):
                p['Manufacturer'] = manufacturer_of(groups) or p['Manufacturer']
            if is_edge:
                p['Vendor'] = p['Owned by'] = 'EDGE'
        p['Location'] = SITE_CODES.get(site, site)
        p['CI Class'] = ci
        p['_sortc'] = sortc
        p['_src'] = info['src']
        rows.append(p)
    return rows


def process_host(args_tuple):
    hostname, audit_type = args_tuple

    if audit_type == 'inventory':
        try:
            return ('inventory_list', _inventory_rows(hostname))
        except Exception as exc:
            # One bad cache must not prevent reporting the remaining devices.
            p = parse_inventory_output('', override_hostname=hostname)
            p.update({'Inventory alias': hostname, 'Hostname source': 'inventory fallback; device name unverified',
                      'IP Address': HOST_IPS.get(hostname, 'Unknown'), 'Location': '', 'CI Class': 'unknown',
                      '_sortc': 99, '_src': 'inventory', 'Evidence status': 'read/parse failed',
                      'Identity warning': type(exc).__name__})
            return ('inventory_list', [p])

    host_dir = os.path.join(CACHE_DIR, hostname)
    edge_host_dir = os.path.join(EDGE_DIR, hostname)
    console_host_dir = os.path.join(CACHE_DIR, 'console_devices', hostname)

    if not os.path.exists(host_dir) and os.path.exists(console_host_dir):
        host_dir = console_host_dir

    if not os.path.exists(host_dir) and not os.path.exists(edge_host_dir):
        return ('text', f"\033[31m[{hostname}] No offline cache found.\033[0m")

    # NORMAL HANDLING: Everything else
    output_lines = [f"\n\033[36m{'='*60}\n=== ZERO-TOUCH AUDIT: {hostname} ({audit_type.upper()})\n{'='*60}\033[0m"]

    files_to_check = []
    if audit_type == 'switching': files_to_check = ['switch_topology.txt']
    elif audit_type == 'tripplite': files_to_check = [f"{hostname}_cache.txt"]

    found_data = False
    for f_name in files_to_check:
        f_path = os.path.join(host_dir, f_name)
        if os.path.exists(f_path):
            with open(f_path, 'r') as f:
                first_line = f.readline().strip()

            content = ""
            if first_line == VAULT_HDR:
                content = read_vault_file(f_path)
                if content is None: content = ""
            else:
                with open(f_path, 'r') as f:
                    content = f.read()

            if content.strip():
                found_data = True
                output_lines.append(f"\033[33m--- Source: {f_name} ---\033[0m")
                output_lines.append(content.strip())
                output_lines.append("\n")
                break

    if not found_data:
        generic_cache = os.path.join(host_dir, f"{hostname}_cache.txt")
        if os.path.exists(generic_cache):
            output_lines.append(f"\033[33m--- Source: {hostname}_cache.txt (Console Extraction) ---\033[0m")
            content = read_vault_file(generic_cache)
            if content:
                output_lines.append(content.strip())
            else:
                output_lines.append(f"\033[31m[ERROR] Failed to decrypt {hostname}_cache.txt\033[0m")
        else:
            output_lines.append(f"\033[33m[{hostname}] No specific cache files found for '{audit_type}'.\033[0m")

    return ('text', "\n".join(output_lines))


# ---------------------------------------------------------------------------
# Inventory report
# ---------------------------------------------------------------------------
class _Tee:
    """Mirror stdout to a file simultaneously."""
    def __init__(self, filepath):
        self._term   = sys.__stdout__
        self._file   = open(filepath, 'w', encoding='utf-8')
        os.chmod(filepath, 0o600)
    def write(self, data):
        clean = re.sub(r'\x1b\[[0-9;]*m', '', data)
        self._term.write(data)
        self._file.write(clean)
    def flush(self):
        self._term.flush()
        self._file.flush()
    def close(self):
        sys.stdout = self._term
        self._file.close()


def _row_sort_key(p):
    return (SITE_ORDER.get(p['Location'], 99), p['_sortc'], p['Hostname'].lower())


def _dedupe_by_serial(rows):
    """Same physical serial under two names (HA twins, renamed cache folders): keep one row."""
    by_serial = {}
    for p in rows:
        if _known(p['Serial number']):
            by_serial.setdefault(p['Serial number'].upper(), []).append(p)
    drop, notes = set(), []
    src_rank = {'inventory': 0, 'edge': 1, 'twin': 2}
    for serial, group in by_serial.items():
        if len(group) < 2:
            continue
        group.sort(key=lambda p: (src_rank.get(p['_src'], 3),
                                  1 if re.search(r'(?i)[-_](sec|secondary)(-node\d+)?$', p['Hostname']) else 0,
                                  p['Hostname'].lower()))
        for extra in group[1:]:
            drop.add(id(extra))
            notes.append(f"{extra['Hostname']} (serial {serial}) duplicates {group[0]['Hostname']}")
    return [p for p in rows if id(p) not in drop], notes


def run_inventory_report(hosts):
    args_list = [(h, 'inventory') for h in sorted(hosts, key=str.lower)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        results = list(executor.map(process_host, args_list))

    rows = [p for _, items in results for p in items]
    rows, dup_notes = _dedupe_by_serial(rows)
    rows.sort(key=_row_sort_key)

    print(f"\033[1;36m{'-'*178}\033[0m")
    print(f"\033[1;36m{'NO.':<4} {'HOSTNAME':<25} | {'IP ADDRESS':<15} | {'DEVICE TYPE':<15} | {'MANUFACTURER':<15} | {'MODEL':<25} | {'OPERATING SYSTEM':<20} | {'VENDOR':<10} | {'OWNED BY':<10} | {'SERIAL NUMBER':<20}\033[0m")
    print(f"\033[1;36m{'-'*178}\033[0m")
    for n, p in enumerate(rows, 1):
        idx_str = f"{n}."
        print(f"{idx_str:<4} {p['Hostname']:<25} | {p['IP Address']:<15} | {p['Device Type']:<15} | {p['Manufacturer']:<15} | {p['Model']:<25} | {p['Operating System']:<20} | {p['Vendor']:<10} | {p['Owned by']:<10} | {p['Serial number']:<20}")
    print(f"\033[1;36m{'-'*178}\033[0m")

    no_data = sorted({p['Hostname'] for p in rows if not _known(p['Serial number']) and not _known(p['Model'])}, key=str.lower)
    print(f"\n[INFO] {len(rows)} rows from {len(hosts)} inventory entries.")
    if no_data:
        print(f"\033[33m[WARN] {len(no_data)} devices have no harvested data yet (listed from inventory only): {', '.join(no_data)}\033[0m")
    for note in dup_notes:
        print(f"\033[33m[WARN] Duplicate removed: {note}\033[0m")

    by_ip = {}
    for h in hosts:
        ip = HOST_IPS.get(h)
        if ip and HOST_INFO.get(h, {}).get('src') == 'inventory':
            by_ip.setdefault(str(ip), []).append(h)
    for ip, names in sorted(by_ip.items()):
        if len(names) > 1:
            print(f"\033[33m[WARN] Inventory conflict: IP {ip} is assigned to {', '.join(sorted(names))}\033[0m")
    if UNPARSED:
        print(f"\033[33m[WARN] inventory_structured.json exists but no model/serial could be read for: {', '.join(sorted(set(UNPARSED), key=str.lower))}\033[0m")
    if ORPHAN_DIRS:
        print(f"\033[33m[WARN] Cache folders not in inventory (not reported): {', '.join(ORPHAN_DIRS)}\033[0m")
    return rows


CSV_FIELDS = ["Name", "Primary IP Address", "FQDN", "PowerState", "Location", "Operational status", "Business Service", "CI Class", "Device Type", "Manufacturer", "Model ID", "Operating System", "Vendor", "Owned by", "Serial number", "Subcategory", "Support group"]
EVIDENCE_FIELDS = ['Inventory alias', 'Hostname source', 'Hostname source file', 'Identity file modified at', 'Evidence status', 'Identity warning']


def write_inventory_csv(rows, csv_path):
    with open(csv_path, "w", newline='') as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for p in rows:
            writer.writerow({
                "Name": p['Hostname'],
                "Primary IP Address": p['IP Address'],
                "FQDN": p.get('FQDN', ''),
                "PowerState": "",
                "Location": p['Location'],
                "Operational status": "",
                "Business Service": "",
                "CI Class": p['CI Class'],
                "Device Type": p['Device Type'],
                "Manufacturer": p['Manufacturer'],
                "Model ID": p['Model'],
                "Operating System": p['Operating System'],
                "Vendor": p['Vendor'],
                "Owned by": p.get('Owned by', ''),
                "Serial number": p['Serial number'],
                "Subcategory": "",
                "Support group": lab_config.get_setting('cmdb_support_group', '')
            })


def write_inventory_excel(rows, csv_path, xlsx_path):
    """Keep import-compatible CSV columns and place provenance on a second sheet."""
    import xlsxwriter
    with xlsxwriter.Workbook(xlsx_path, {'strings_to_formulas': False, 'strings_to_urls': False}) as book:
        header = book.add_format({'bold': True, 'bg_color': '#DCE6F1'})
        sheet = book.add_worksheet('CMDB')
        with open(csv_path, newline='') as fh:
            for n, row in enumerate(csv.reader(fh)):
                sheet.write_row(n, 0, row, header if n == 0 else None)
        sheet.freeze_panes(1, 1)
        sheet.autofilter(0, 0, len(rows), len(CSV_FIELDS) - 1)
        sheet.set_column(0, len(CSV_FIELDS) - 1, 24)
        evidence = book.add_worksheet('Evidence')
        evidence.write_row(0, 0, ['Name'] + EVIDENCE_FIELDS, header)
        for n, p in enumerate(rows, 1):
            evidence.write_row(n, 0, [p['Hostname']] + [p.get(k, '') for k in EVIDENCE_FIELDS])
        evidence.freeze_panes(1, 1)
        evidence.set_column(0, len(EVIDENCE_FIELDS), 32)
    os.chmod(xlsx_path, 0o600)


def main():
    parser = argparse.ArgumentParser(description="Zero-Touch Offline Audit Engine")
    parser.add_argument("target", help="Ansible inventory group or host")
    parser.add_argument("audit_type", choices=['inventory', 'routing', 'interfaces', 'security', 'switching'], help="Type of audit")
    args = parser.parse_args()

    tee = None
    report_path = None
    if args.audit_type == 'inventory':
        os.makedirs(REPORTS_DIR, exist_ok=True)
        report_path = os.path.join(REPORTS_DIR, f"inventory_{args.target}.txt")
        tee = _Tee(report_path)
        sys.stdout = tee

    print(f"\033[32m[INFO] Initiating Zero-Touch {args.audit_type.upper()} Audit for target: {args.target}\033[0m")
    hosts = get_hosts_for_target(args.target, strict=(args.audit_type == 'inventory'))

    if not hosts:
        print(f"\033[33m[WARNING] No hosts resolved for target '{args.target}'. Exiting.\033[0m")
        if tee: tee.close()
        sys.exit(1)

    print(f"\033[32m[INFO] Resolved {len(hosts)} hosts. Analyzing offline cache...\033[0m\n")

    rows = []
    if args.audit_type == 'inventory':
        rows = run_inventory_report(hosts)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
            results = list(executor.map(process_host, [(h, args.audit_type) for h in sorted(hosts)]))
        for _, data in results:
            print(data)

    print(f"\n\033[32m✅ Zero-Touch Audit Complete!\033[0m")

    if tee:
        tee.close()
        csv_path = report_path.replace(".txt", ".csv")
        write_inventory_csv(rows, csv_path)
        os.chmod(csv_path, 0o600)
        xlsx_path = report_path.replace('.txt', '.xlsx')
        write_inventory_excel(rows, csv_path, xlsx_path)
        audit_path = report_path.replace('.txt', '.audit.json')
        audit = {'timestamp': datetime.now(timezone.utc).isoformat(), 'target': args.target,
                 'requested_devices': len(hosts), 'reported_rows': len(rows),
                 'devices': [{'alias': p.get('Inventory alias'), 'name': p['Hostname'],
                              'status': p.get('Evidence status'), 'warning': p.get('Identity warning', '')}
                             for p in rows]}
        with open(audit_path, 'w', encoding='utf-8') as fh:
            os.chmod(audit_path, 0o600)
            json.dump(audit, fh, indent=2)
        print(f"\n[INFO] CSV: {csv_path}\n[INFO] Excel with evidence: {xlsx_path}")
        print(f'[INFO] Device outcomes: {audit_path}')
        print(f"\033[32m[INFO] Report saved -> {report_path}\033[0m")
        print("\033[36m[INFO] Triggering Warehouse Rotator for Output Reports...\033[0m")
        rotator_path = os.path.join(BASE_DIR, 'global_scripts', 'option_6_backup_hub', 'prod', 'lab_warehouse_rotator.py')
        subprocess.run([sys.executable, rotator_path, "--target", "reports"], check=True)


if __name__ == "__main__":
    main()
