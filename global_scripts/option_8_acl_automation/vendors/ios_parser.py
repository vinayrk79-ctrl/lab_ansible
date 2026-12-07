"""
ios_parser.py — Cisco IOS Router Text → JSON Parsers
=====================================================
Parses raw IOS router running config text into structured JSON dicts.
Handles VRF-aware interfaces, wildcard masks, extended/standard/named ACLs.

Input:  plaintext strings (already vault-decrypted by acl_engine.py)
Output: Python dicts (JSON-serializable)

Key IOS differences from ASA:
  - Wildcard masks (inverted) instead of subnet masks
  - VRF per-interface context
  - ip access-group (not access-group)
  - Standard ACLs: source-only matching
  - Numbered ACLs: cannot insert lines — must rewrite
  - Named ACLs: support sequence numbers for insertion
"""

import re
import ipaddress
from typing import Optional


# =============================================================================
# WILDCARD MASK CONVERSION
# =============================================================================

def wildcard_to_prefix(ip: str, wildcard: str) -> str:
    """
    Convert IOS wildcard mask to CIDR prefix notation.
    Wildcard 0.0.0.255 → subnet 255.255.255.0 → /24

    Returns: CIDR string e.g. "198.19.8.0/16"
    """
    try:
        wc_octets  = [int(o) for o in wildcard.split('.')]
        sub_octets = [255 - o for o in wc_octets]
        subnet     = '.'.join(str(o) for o in sub_octets)
        net        = ipaddress.ip_network(f"{ip}/{subnet}", strict=False)
        return str(net)
    except (ValueError, AttributeError):
        return f"{ip}/{wildcard}"


# =============================================================================
# INTERFACE PARSER
# =============================================================================

def parse_interfaces(running_config: str) -> dict:
    """
    Parse IOS interface stanzas including sub-interfaces, VRF, ip address,
    and ip access-group bindings.

    Returns:
        {
          "GigabitEthernet0/1.100": {
            "ip":      "198.19.29.1",
            "mask":    "255.255.255.0",
            "prefix":  "198.19.29.0/24",
            "vrf":     "lab_services",
            "acl_in":  "RTR_VRF_IN",
            "acl_out": None,
            "encap":   "dot1Q 100",
            "shutdown": False,
            "secondary_prefixes": ["198.19.30.0/24"]
          },
          ...
        }
    Keyed by interface name. Interfaces without IP excluded.
    Secondary IPs (ip address X.X.X.X M.M.M.M secondary) are stored
    in secondary_prefixes and also added as separate iface_sec_N entries.
    """
    result = {}
    blocks = re.split(r'\n(?=interface\s)', running_config)

    for block in blocks:
        if not block.strip().startswith('interface'):
            continue

        iface_m = re.match(r'^interface\s+(\S+)', block)
        if not iface_m:
            continue
        iface_name = iface_m.group(1)

        ip_m      = re.search(r'^\s+ip\s+address\s+(\d[\d.]+)\s+(\d[\d.]+)(?!\s+secondary)', block, re.MULTILINE)
        vrf_m     = re.search(r'^\s+(?:ip\s+vrf\s+forwarding|vrf\s+forwarding)\s+(\S+)', block, re.MULTILINE)
        acl_in_m  = re.search(r'^\s+ip\s+access-group\s+(\S+)\s+in',  block, re.MULTILINE)
        acl_out_m = re.search(r'^\s+ip\s+access-group\s+(\S+)\s+out', block, re.MULTILINE)
        encap_m   = re.search(r'^\s+encapsulation\s+(.+)',             block, re.MULTILINE)
        shut_m    = re.search(r'^\s+shutdown\s*$',                     block, re.MULTILINE)
        # ip unnumbered support
        unnumbered_m = re.search(r'^\s+ip\s+unnumbered\s+(\S+)', block, re.MULTILINE)

        if not ip_m and not unnumbered_m:
            continue

        secondary_prefixes = []
        sec_idx = 0
        for sec_m in re.finditer(
            r'^\s+ip\s+address\s+(\d[\d.]+)\s+(\d[\d.]+)\s+secondary',
            block, re.MULTILINE
        ):
            s_ip, s_mask = sec_m.group(1), sec_m.group(2)
            try:
                s_net    = ipaddress.ip_network(f"{s_ip}/{s_mask}", strict=False)
                s_prefix = str(s_net)
            except ValueError:
                s_prefix = f"{s_ip}/{s_mask}"
            secondary_prefixes.append(s_prefix)
            result[f"{iface_name}_sec_{sec_idx}"] = {
                "parent_interface":    iface_name,
                "ip":                 s_ip,
                "mask":               s_mask,
                "prefix":             s_prefix,
                "vrf":                vrf_m.group(1) if vrf_m else None,
                "acl_in":             None,
                "acl_out":            None,
                "encap":              None,
                "shutdown":           shut_m is not None,
                "secondary_prefixes": []
            }
            sec_idx += 1

        if ip_m:
            ip   = ip_m.group(1)
            mask = ip_m.group(2)
            try:
                net    = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                prefix = str(net)
            except ValueError:
                prefix = f"{ip}/{mask}"
        else:
            # unnumbered: borrow from another interface (store symbolic reference)
            ip     = f"unnumbered:{unnumbered_m.group(1)}"
            mask   = ""
            prefix = ""

        result[iface_name] = {
            "ip":                 ip,
            "mask":               mask,
            "prefix":             prefix,
            "vrf":                vrf_m.group(1)     if vrf_m     else None,
            "acl_in":             acl_in_m.group(1)  if acl_in_m  else None,
            "acl_out":            acl_out_m.group(1) if acl_out_m else None,
            "encap":              encap_m.group(1).strip() if encap_m else None,
            "shutdown":           shut_m is not None,
            "secondary_prefixes": secondary_prefixes
        }

    # Filter out shutdown interfaces
    return {k: v for k, v in result.items() if not v["shutdown"]}


# =============================================================================
# ACL PARSER — Extended, Standard, Named
# =============================================================================

def parse_acl(running_config: str, acl_name: str) -> list:
    """
    Parse a specific ACL (numbered or named, standard or extended).
    Returns list of ACE dicts sorted by sequence number.

        [
          { "seq": 10,  "action": "permit", "proto": "tcp",
            "src": "198.19.8.0/16", "src_port": None,
            "dst": "any",           "dst_port": "eq 443",
            "log": False, "named": True, "raw": "..." },
          { "seq": 20,  "action": "deny",   "proto": "ip",
            "src": "any", "src_port": None,
            "dst": "any", "dst_port": None,
            "log": False, "named": True, "raw": "..." },
        ]
    """
    # Try named ACL first
    aces = _parse_named_acl(running_config, acl_name)
    if aces:
        return aces

    # Try numbered ACL
    try:
        int(acl_name)
        return _parse_numbered_acl(running_config, acl_name)
    except ValueError:
        pass

    return []


def _parse_named_acl(config: str, name: str) -> list:
    """Parse 'ip access-list {extended|standard} <name>' block."""
    aces = []
    # Find the block
    block_pat = re.compile(
        r'^ip\s+access-list\s+(extended|standard)\s+' + re.escape(name) + r'\s*\n(.*?)(?=^ip\s+access-list|^interface|^router|^!$|\Z)',
        re.MULTILINE | re.DOTALL | re.IGNORECASE
    )
    m = block_pat.search(config)
    if not m:
        return []

    acl_type   = m.group(1).lower()
    block_body = m.group(2)
    seq        = 0

    for line in block_body.splitlines():
        line = line.strip()
        if not line or line.startswith('!') or line.startswith('remark'):
            continue

        # Sequence number prefix (named ACLs can have them)
        seq_m = re.match(r'^(\d+)\s+(.+)', line)
        if seq_m:
            seq  = int(seq_m.group(1))
            line = seq_m.group(2)
        else:
            seq += 10

        ace = _parse_ios_ace_line(line, acl_type)
        if ace:
            ace.update({"seq": seq, "named": True, "raw": line})
            aces.append(ace)

    aces.sort(key=lambda a: a["seq"])
    return aces


def _parse_numbered_acl(config: str, number: str) -> list:
    """Parse numbered ACL 'access-list <N> ...' lines."""
    aces  = []
    seq   = 10
    pat   = re.compile(
        r'^access-list\s+' + re.escape(number) + r'\s+(permit|deny)\s+(.+)',
        re.IGNORECASE
    )
    for line in config.splitlines():
        m = pat.match(line.strip())
        if not m:
            continue
        action = m.group(1).lower()
        body   = m.group(2).strip()

        # Determine if standard (no protocol keyword) or extended
        first_token = body.split()[0].lower() if body else ""
        if first_token in ("ip", "tcp", "udp", "icmp", "ospf", "eigrp", "gre"):
            acl_type = "extended"
        else:
            acl_type = "standard"

        ace = _parse_ios_ace_line(f"{action} {body}", acl_type)
        if ace:
            ace.update({"seq": seq, "named": False, "raw": line.strip()})
            aces.append(ace)
            seq += 10

    return aces


def _parse_ios_ace_line(line: str, acl_type: str) -> Optional[dict]:
    """
    Parse a single IOS ACE line (action already stripped for named ACL calls,
    or included for numbered ACL calls).
    Returns partial ACE dict or None if unparseable.
    """
    tokens = line.split()
    if not tokens:
        return None

    idx = 0

    # Action
    if tokens[idx].lower() in ("permit", "deny"):
        action = tokens[idx].lower()
        idx += 1
    else:
        return None

    log = False
    if "log" in [t.lower() for t in tokens]:
        log = True
        tokens = [t for t in tokens if t.lower() != "log"]

    if acl_type == "standard":
        # Standard ACL: permit/deny <source> [wildcard]
        src, idx = _consume_ios_address(tokens, idx)
        return {
            "action":   action,
            "proto":    "ip",
            "src":      src,
            "src_port": None,
            "dst":      "any",
            "dst_port": None,
            "log":      log
        }

    # Extended ACL
    if idx >= len(tokens):
        return None

    proto  = tokens[idx].lower(); idx += 1
    src, idx = _consume_ios_address(tokens, idx)

    src_port = None
    if proto in ("tcp", "udp") and idx < len(tokens) and tokens[idx].lower() in IOS_PORT_OPS:
        src_port, idx = _consume_ios_port(tokens, idx)

    dst, idx = _consume_ios_address(tokens, idx)

    dst_port = None
    if proto in ("tcp", "udp") and idx < len(tokens) and tokens[idx].lower() in IOS_PORT_OPS:
        dst_port, idx = _consume_ios_port(tokens, idx)

    icmp_type = None
    if proto == "icmp" and idx < len(tokens):
        icmp_type = " ".join(tokens[idx:])

    return {
        "action":    action,
        "proto":     proto,
        "src":       src,
        "src_port":  src_port,
        "dst":       dst,
        "dst_port":  dst_port,
        "icmp_type": icmp_type,
        "log":       log
    }


IOS_PORT_OPS = {"eq", "gt", "lt", "neq", "range"}

def _consume_ios_address(tokens: list, idx: int) -> tuple:
    """Consume IOS address tokens with wildcard mask handling."""
    if idx >= len(tokens):
        return "any", idx

    tok = tokens[idx].lower()
    if tok == "any":
        return "any", idx + 1
    elif tok == "host":
        if idx + 1 < len(tokens):
            return f"{tokens[idx+1]}/32", idx + 2
        return "any", idx
    else:
        # IP + wildcard mask (two tokens)
        ip = tokens[idx]
        if (idx + 1 < len(tokens) and
                re.match(r'^\d+\.\d+\.\d+\.\d+$', tokens[idx+1]) and
                tokens[idx+1] not in IOS_PORT_OPS):
            wildcard = tokens[idx + 1]
            return wildcard_to_prefix(ip, wildcard), idx + 2
        else:
            # Single token — try as CIDR
            try:
                net = ipaddress.ip_network(ip, strict=False)
                return str(net), idx + 1
            except ValueError:
                return ip, idx + 1


def _consume_ios_port(tokens: list, idx: int) -> tuple:
    """Consume IOS port operator + value(s)."""
    op = tokens[idx].lower(); idx += 1
    if op == "range" and idx + 1 < len(tokens):
        port_str = f"range {tokens[idx]} {tokens[idx+1]}"
        return port_str, idx + 2
    elif idx < len(tokens):
        return f"{op} {tokens[idx]}", idx + 1
    return op, idx


# =============================================================================
# ROUTING TABLE PARSER (IOS)
# =============================================================================

def parse_routing_table(routing_state_text: str, vrf: Optional[str] = None) -> list:
    """
    Parse IOS 'show ip route' or 'show ip route vrf <name>' output.
    If vrf is specified, only parse routes under that VRF context.

    Returns sorted list (longest prefix first):
        [
          { "prefix": "198.19.29.0/24", "next_hop": "directly_connected",
            "interface": "GigabitEthernet0/1.100", "proto": "connected",
            "proto_code": "C", "admin_distance": 0, "metric": 0,
            "prefix_len": 24, "vrf": "lab_services" },
          ...
        ]
    """
    PROTO_MAP = {
        'C': 'connected', 'S': 'static', 'O': 'ospf', 'B': 'bgp',
        'R': 'rip', 'i': 'isis', 'D': 'eigrp', 'E': 'egp',
        'L': 'local', 'N': 'nssa-ospf', 'IA': 'ospf-inter-area',
        'E1': 'ospf-ext1', 'E2': 'ospf-ext2'
    }

    routes = []
    current_vrf = None

    connected_pat = re.compile(
        r'^([A-Z*]+)\s+([\d./]+)\s+is\s+directly\s+connected,\s+(\S+)',
        re.IGNORECASE
    )
    via_pat = re.compile(
        r'^([A-Z*]+(?:\s+(?:IA|E[12]|N[12]|L[12]))?)\s+([\d./]+)\s+\[(\d+)/(\d+)\]\s+via\s+([\d.]+)(?:,\s+(?:.*?,\s+)?(\S+))?',
        re.IGNORECASE
    )
    ecmp_via_pat = re.compile(
        r'^\s+\[(\d+)/(\d+)\]\s+via\s+([\d.]+)(?:,\s+(?:.*?,\s+)?(\S+))?',
        re.IGNORECASE
    )
    vrf_header_pat = re.compile(
        r'Routing Table:\s+(\S+)', re.IGNORECASE
    )

    last_prefix = None
    last_code = None

    for line in routing_state_text.splitlines():
        line_s = line.strip()

        if not ecmp_via_pat.match(line):
            last_prefix = last_code = None
        vrf_hm = vrf_header_pat.search(line_s)
        if vrf_hm:
            current_vrf = vrf_hm.group(1)
            continue

        if vrf and current_vrf and current_vrf != vrf:
            continue

        m = connected_pat.match(line_s)
        if m:
            code, prefix, iface = m.groups()
            code_clean = code.strip('*').strip()
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                routes.append({
                    "prefix":         str(net),
                    "next_hop":       "directly_connected",
                    "interface":      iface.rstrip(','),
                    "proto":          PROTO_MAP.get(code_clean, code_clean.lower()),
                    "proto_code":     code_clean,
                    "admin_distance": 0,
                    "metric":         0,
                    "prefix_len":     net.prefixlen,
                    "vrf":            current_vrf
                })
                last_prefix = str(net)
                last_code = code_clean
            except ValueError:
                pass
            continue

        m = via_pat.match(line_s)
        if m:
            code, prefix, ad, metric, nh, iface = m.groups()
            code_clean = code.strip('*').strip()
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                routes.append({
                    "prefix":         str(net),
                    "next_hop":       nh,
                    "interface":      iface.rstrip(',') if iface else None,
                    "proto":          PROTO_MAP.get(code_clean, code_clean.lower()),
                    "proto_code":     code_clean,
                    "admin_distance": int(ad),
                    "metric":         int(metric),
                    "prefix_len":     net.prefixlen,
                    "vrf":            current_vrf
                })
                last_prefix = str(net)
                last_code = code_clean
            except ValueError:
                pass
            continue

        m = ecmp_via_pat.match(line)
        if m and last_prefix and last_code:
            ad, metric, nh, iface = m.groups()
            try:
                net = ipaddress.ip_network(last_prefix, strict=False)
                routes.append({
                    "prefix":         last_prefix,
                    "next_hop":       nh,
                    "interface":      iface.rstrip(',') if iface else None,
                    "proto":          PROTO_MAP.get(last_code, last_code.lower()),
                    "proto_code":     last_code,
                    "admin_distance": int(ad),
                    "metric":         int(metric),
                    "prefix_len":     net.prefixlen,
                    "vrf":            current_vrf
                })
            except ValueError:
                pass
            continue

    routes.sort(key=lambda r: r["prefix_len"], reverse=True)
    return routes
