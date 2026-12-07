"""
asa_parser.py — Cisco ASA Text → JSON Parsers
==============================================
Parses raw text from warehouse cache files into structured JSON dicts.
Input:  plaintext strings (already vault-decrypted by acl_engine.py)
Output: Python dicts (JSON-serializable)

Covers:
  - Interfaces (nameif, ip, mask, security-level)
  - Access-groups (nameif → in/out ACL mapping)
  - ACL state lines (expanded, from acl_state.txt)
  - Objects and object-groups (network, service, protocol)
  - Routing table (from routing_state.txt)
  - NAT table (from nat.txt) — for VIP/translated address pre-resolution
"""

import re
import ipaddress
from typing import Optional


# =============================================================================
# INTERFACE PARSER
# =============================================================================

def parse_interfaces(running_config: str) -> dict:
    """
    Parse 'interface' stanzas from ASA running config.

    Returns:
        {
          "outside": { "ip": "198.19.24.3", "mask": "255.255.255.0",
                       "prefix": "198.19.24.0/24", "security_level": 0,
                       "raw_name": "GigabitEthernet0/0",
                       "secondary_prefixes": [] },
          "inside":  { ... },
          ...
        }
    Keyed by nameif (logical name). Interfaces without nameif are excluded.
    Secondary IPs are stored both as separate entries (nameif_sec_N) AND
    in the primary entry's secondary_prefixes list, so all subnet membership
    checks find them regardless of which lookup path is used.
    """
    result = {}
    # Split into interface blocks
    blocks = re.split(r'\n(?=interface\s)', running_config)
    for block in blocks:
        if not block.strip().startswith('interface'):
            continue
        raw_name_m = re.match(r'interface\s+(\S+)', block)
        raw_name = raw_name_m.group(1) if raw_name_m else ""

        nameif_m = re.search(r'^\s+nameif\s+(\S+)', block, re.MULTILINE)
        ip_m     = re.search(r'^\s+ip\s+address\s+(\d[\d.]+)\s+(\d[\d.]+)', block, re.MULTILINE)
        sec_m    = re.search(r'^\s+security-level\s+(\d+)', block, re.MULTILINE)

        if not nameif_m or not ip_m:
            continue

        nameif = nameif_m.group(1)
        ip     = ip_m.group(1)
        mask   = ip_m.group(2)
        sec    = int(sec_m.group(1)) if sec_m else 0

        try:
            net    = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
            prefix = str(net)
        except ValueError:
            prefix = f"{ip}/{mask}"

        # Collect secondary IPs
        secondary_prefixes = []
        sec_idx = 0
        for sec_ip_m in re.finditer(
            r'^\s+ip\s+address\s+(\d[\d.]+)\s+(\d[\d.]+)\s+secondary',
            block, re.MULTILINE
        ):
            s_ip   = sec_ip_m.group(1)
            s_mask = sec_ip_m.group(2)
            try:
                s_net    = ipaddress.ip_network(f"{s_ip}/{s_mask}", strict=False)
                s_prefix = str(s_net)
            except ValueError:
                s_prefix = f"{s_ip}/{s_mask}"
            secondary_prefixes.append(s_prefix)
            sec_key = f"{nameif}_sec_{sec_idx}"
            result[sec_key] = {
            "parent_interface":   nameif,
                "ip":               s_ip,
                "mask":             s_mask,
                "prefix":           s_prefix,
                "security_level":   sec,
                "raw_name":         raw_name,
                "secondary_prefixes": []
            }
            sec_idx += 1

        result[nameif] = {
            "ip":               ip,
            "mask":             mask,
            "prefix":           prefix,
            "security_level":   sec,
            "raw_name":         raw_name,
            "secondary_prefixes": secondary_prefixes
        }
        
    # Parse global ip local pool (VPN IP pools)
    for line in running_config.splitlines():
        m_pool = re.match(r'^\s*ip\s+local\s+pool\s+(\S+)\s+([\d.]+)-([\d.]+)(?:\s+mask\s+([\d.]+))?', line, re.IGNORECASE)
        if m_pool:
            pool_name = m_pool.group(1)
            start_ip = m_pool.group(2)
            end_ip = m_pool.group(3)
            mask = m_pool.group(4) if m_pool.group(4) else "255.255.255.255"
            
            try:
                net = ipaddress.ip_network(f"{start_ip}/{mask}", strict=False)
                prefix = str(net)
            except ValueError:
                prefix = f"{start_ip}/{mask}"
                
            result[f"pool_{pool_name}"] = {
                "ip": start_ip,
                "mask": mask,
                "prefix": prefix,
                "security_level": 0,
                "raw_name": f"VPN Pool {pool_name}",
                "secondary_prefixes": [],
                "pool_start_ip": start_ip,
                "pool_end_ip": end_ip
            }

    return result


# =============================================================================
# ACCESS-GROUP PARSER
# =============================================================================

def parse_access_groups(running_config: str) -> dict:
    """
    Parse 'access-group' lines from ASA running config.

    Returns:
        {
          "outside": { "in": "BORDER_OUTSIDE_IN", "out": None },
          "inside":  { "in": "POLICY_TRUST_IN",   "out": "POLICY_INSIDE_OUT" },
          ...
        }
    Keyed by nameif.
    """
    result = {}
    for line in running_config.splitlines():
        # Match standard interface ACLs
        m_iface = re.match(
            r'^\s*access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)',
            line, re.IGNORECASE
        )
        if m_iface:
            acl_name  = m_iface.group(1)
            direction = m_iface.group(2).lower()
            nameif    = m_iface.group(3).lower() # Lowercase for easier matching

            if nameif not in result:
                result[nameif] = {"in": None, "out": None}
            result[nameif][direction] = acl_name
            continue
            
        # Match global ACLs
        m_global = re.match(
            r'^\s*access-group\s+(\S+)\s+global',
            line, re.IGNORECASE
        )
        if m_global:
            acl_name = m_global.group(1)
            if "global" not in result:
                result["global"] = {"in": None, "out": None}
            result["global"]["in"] = acl_name

    return result


# =============================================================================
# ACL STATE PARSER  (acl_state.txt — already expanded by ASA)
# =============================================================================

def parse_acl_state(acl_state_text: str, acl_name: str) -> list:
    """
    Parse expanded ACL lines from 'show access-list' output for a specific ACL.

    Each expanded line format from ASA:
      access-list ACL_NAME line N extended {permit|deny} proto src [src_port] dst [dst_port] (hitcnt=N) 0x...

    Returns list of ACE dicts:
        [
          { "line": 1, "action": "permit", "proto": "tcp",
            "src": "any", "src_port": None,
            "dst": "198.19.6.100/32", "dst_port": "eq 443",
            "hitcnt": 5521, "raw": "<original line>" },
          ...
        ]
    Remark lines, inactive ACEs, and header lines are excluded.
    """
    aces = []
    # Match expanded ACE lines for this specific ACL
    pattern = re.compile(
        r'access-list\s+' + re.escape(acl_name) +
        r'(?:\s+line\s+(\d+))?\s+extended\s+(permit|deny)\s+(.+?)(?:\s*\(hitcnt=(\d+)\))?(?:\s+0x[0-9a-f]+)?\s*$',
        re.IGNORECASE
    )
    # Un-wrap terminal wrapped lines
    unwrapped_lines = []
    for line in acl_state_text.splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("access-list"):
            unwrapped_lines.append(line.strip())
        else:
            if unwrapped_lines:
                unwrapped_lines[-1] += " " + line.strip()
            else:
                unwrapped_lines.append(line.strip())

    for line in unwrapped_lines:
        # Skip remarks, hash/element count header lines
        if 'remark' in line.lower():
            continue
        if 'elements' in line.lower() and 'name hash' in line.lower():
            continue
        # Skip inactive ACEs
        if 'inactive' in line.lower():
            continue

        m = pattern.match(line.strip())
        if not m:
            continue

        line_num = int(m.group(1)) if m.group(1) else 0
        action   = m.group(2).lower()
        body     = m.group(3).strip()
        hitcnt   = int(m.group(4)) if m.group(4) else 0

        # Strip trailing log / log-input keyword (does not affect matching)
        body = re.sub(r'\s+log(?:-input)?\s*$', '', body, flags=re.IGNORECASE).strip()

        ace = _parse_ace_body(body)
        ace.update({
            "line":   line_num,
            "action": action,
            "hitcnt": hitcnt,
            "raw":    line.strip()
        })
        aces.append(ace)

    return aces


def _parse_ace_body(body: str) -> dict:
    """
    Parse the body portion of an expanded ACE line.
    body example: "tcp any host 198.19.6.100 eq 443"
                  "ip 198.19.8.0 255.255.0.0 any"
                  "tcp any eq 1024 host 198.19.4.1 eq 80"
    Returns partial ACE dict with proto, src, src_port, dst, dst_port.
    """
    tokens = body.split()
    idx = 0

    # Protocol
    proto = tokens[idx]; idx += 1
    if proto in ("object", "object-group") and idx < len(tokens):
        proto = f"object_{tokens[idx]}"
        idx += 1

    # Source address
    src, idx = _consume_address(tokens, idx)

    # For TCP/UDP or object-group protocols, we might have ports.
    # Parse the rest into logical blocks (address or port) to resolve ambiguity.
    blocks = []
    i = idx
    while i < len(tokens):
        tok = tokens[i].lower()
        if tok in ("eq", "gt", "lt", "neq") and i + 1 < len(tokens):
            blocks.append(("port", f"{tok} {tokens[i+1]}"))
            i += 2
        elif tok == "range" and i + 2 < len(tokens):
            blocks.append(("port", f"range {tokens[i+1]} {tokens[i+2]}"))
            i += 3
        elif tok in ("object", "object-group") and i + 1 < len(tokens):
            blocks.append(("ambiguous", f"object_{tokens[i+1]}"))
            i += 2
        elif tok == "host" and i + 1 < len(tokens):
            blocks.append(("address", f"{tokens[i+1]}/32"))
            i += 2
        elif tok in ("any", "any4", "any6"):
            blocks.append(("address", "any"))
            i += 1
        elif re.match(r'^\d+\.\d+\.\d+\.\d+$', tok):
            if i + 1 < len(tokens) and re.match(r'^\d+\.\d+\.\d+\.\d+$', tokens[i+1]):
                try:
                    import ipaddress
                    net = ipaddress.ip_network(f"{tok}/{tokens[i+1]}", strict=False)
                    blocks.append(("address", str(net)))
                except ValueError:
                    blocks.append(("address", f"{tok}/{tokens[i+1]}"))
                i += 2
            else:
                blocks.append(("address", tok))
                i += 1
        else:
            break
            
    src_port = None
    dst = "any"
    dst_port = None
    
    if len(blocks) == 1:
        dst = blocks[0][1]
    elif len(blocks) == 2:
        b1, v1 = blocks[0]
        b2, v2 = blocks[1]
        if b1 == "port":
            src_port = v1
            dst = v2
        elif b1 == "address":
            dst = v1
            if b2 in ("port", "ambiguous"):
                dst_port = v2
        elif b1 == "ambiguous":
            if b2 == "address":
                src_port = v1
                dst = v2
            else:
                # Prefer dst_port over src_port if both could be ports/objects
                dst = v1
                dst_port = v2
    elif len(blocks) >= 3:
        src_port = blocks[0][1]
        dst = blocks[1][1]
        dst_port = blocks[2][1]

    idx = i # Advance idx to where block parsing stopped

    # ICMP type/code (if proto is icmp)
    icmp_type = None
    if proto == "icmp" and idx < len(tokens):
        icmp_type = " ".join(tokens[idx:])

    return {
        "proto":     proto,
        "src":       src,
        "src_port":  src_port,
        "dst":       dst,
        "dst_port":  dst_port,
        "icmp_type": icmp_type
    }


PORT_OPERATORS = {"eq", "gt", "lt", "neq", "range", "object", "object-group"}

def _consume_address(tokens: list, idx: int) -> tuple:
    """Consume an address token sequence, return (address_str, new_idx)."""
    if idx >= len(tokens):
        return "any", idx

    tok = tokens[idx].lower()
    if tok == "any" or tok == "any4" or tok == "any6":
        return "any", idx + 1
    elif tok == "host":
        return f"{tokens[idx+1]}/32", idx + 2
    elif tok in ("object", "object-group"):
        return f"object_{tokens[idx+1]}", idx + 2
    else:
        # Could be subnet + mask (two tokens) or CIDR
        if idx + 1 < len(tokens) and re.match(r'^\d+\.\d+\.\d+\.\d+$', tokens[idx+1]):
            ip   = tokens[idx]
            mask = tokens[idx+1]
            try:
                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                return str(net), idx + 2
            except ValueError:
                return f"{ip}/{mask}", idx + 2
        else:
            return tokens[idx], idx + 1


def _consume_port(tokens: list, idx: int) -> tuple:
    """Consume a port specification starting at idx. Return (port_str, new_idx)."""
    op = tokens[idx]; idx += 1
    if op == "range":
        port_str = f"range {tokens[idx]} {tokens[idx+1]}"
        return port_str, idx + 2
    elif op in ("object", "object-group"):
        port_str = f"object_{tokens[idx]}"
        return port_str, idx + 1
    else:
        port_str = f"{op} {tokens[idx]}"
        return port_str, idx + 1


# =============================================================================
# OBJECT CATALOG PARSER (running_config.txt)
# =============================================================================

def parse_object_catalog(running_config: str) -> dict:
    """
    Parse all network objects, network object-groups, and service object-groups
    from ASA running config. Used by rule_generator.py (Phase 4) for object reuse.

    Returns:
        {
          "network_objects": {
            "OBJ_WEBSERVER": { "type": "host",   "value": "198.19.6.100/32" },
            "OBJ_SERVER_NET":{ "type": "subnet",  "value": "198.19.25.0/24"  },
          },
          "network_groups": {
            "SERVERS": { "members": ["OBJ_WEBSERVER", "OBJ_SERVER_NET"],
                         "inline":  ["198.19.26.0/24"] }
          },
          "service_objects": {
            "SVC_HTTPS": { "proto": "tcp", "ports": ["443"] }
          },
          "service_groups": {
            "WEB_PORTS": { "proto": "tcp", "members": ["SVC_HTTPS"],
                           "ports_inline": ["80"] }
          },
          "protocol_groups": {
            "MIXED_PROTO": { "protocols": ["tcp", "udp"] }
          }
        }
    """
    catalog = {
        "network_objects":  {},
        "network_groups":   {},
        "service_objects":  {},
        "service_groups":   {},
        "protocol_groups":  {}
    }

    lines = running_config.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()

        # --- name command (legacy alias) ---
        # Format: name 198.19.27.31 obj.198.19.27.31
        nm = re.match(r'^name\s+([0-9\.]+)\s+(\S+)', line, re.IGNORECASE)
        if nm:
            ip_val = nm.group(1)
            obj_name = nm.group(2)
            catalog["network_objects"][obj_name] = {"type": "host", "value": f"{ip_val}/32"}
            i += 1
            continue

        # --- network object ---
        m = re.match(r'^object\s+network\s+(\S+)', line, re.IGNORECASE)
        if m:
            name = m.group(1)
            obj  = catalog["network_objects"].get(name, {"type": None, "value": None})
            i += 1
            while i < len(lines) and lines[i].startswith(' '):
                sub = lines[i].strip()
                hm  = re.match(r'^host\s+(\S+)', sub, re.IGNORECASE)
                sm  = re.match(r'^subnet\s+(\S+)\s+(\S+)', sub, re.IGNORECASE)
                rm  = re.match(r'^range\s+(\S+)\s+(\S+)', sub, re.IGNORECASE)
                if hm:
                    obj["type"] = "host"
                    obj["value"] = f"{hm.group(1)}/32"
                elif sm:
                    try:
                        net = ipaddress.ip_network(f"{sm.group(1)}/{sm.group(2)}", strict=False)
                        obj["type"] = "subnet"
                        obj["value"] = str(net)
                    except ValueError:
                        obj["type"] = "subnet"
                        obj["value"] = f"{sm.group(1)}/{sm.group(2)}"
                elif rm:
                    obj["type"] = "range"
                    obj["value"] = f"{rm.group(1)}-{rm.group(2)}"
                i += 1
            catalog["network_objects"][name] = obj
            continue

        # --- object-group network ---
        m = re.match(r'^object-group\s+network\s+(\S+)', line, re.IGNORECASE)
        if m:
            name    = m.group(1)
            grp     = catalog["network_groups"].get(name, {"members": [], "inline": []})
            members = grp["members"]
            inline  = grp["inline"]
            i += 1
            while i < len(lines) and lines[i].startswith(' '):
                sub = lines[i].strip()
                om  = re.match(r'^network-object\s+object\s+(\S+)', sub, re.IGNORECASE)
                hm  = re.match(r'^network-object\s+host\s+(\S+)', sub, re.IGNORECASE)
                sm  = re.match(r'^network-object\s+(\S+)\s+(\S+)', sub, re.IGNORECASE)
                gm  = re.match(r'^group-object\s+(\S+)', sub, re.IGNORECASE)
                if om:
                    members.append(om.group(1))
                elif gm:
                    members.append(gm.group(1))
                elif hm:
                    inline.append(f"{hm.group(1)}/32")
                elif sm:
                    try:
                        net = ipaddress.ip_network(f"{sm.group(1)}/{sm.group(2)}", strict=False)
                        inline.append(str(net))
                    except ValueError:
                        inline.append(f"{sm.group(1)}/{sm.group(2)}")
                i += 1
            catalog["network_groups"][name] = {"members": members, "inline": inline}
            continue

        # --- object service ---
        m = re.match(r'^object\s+service\s+(\S+)', line, re.IGNORECASE)
        if m:
            name = m.group(1)
            obj  = {"proto": None, "ports": []}
            i += 1
            while i < len(lines) and lines[i].startswith(' '):
                sub = lines[i].strip()
                sm  = re.match(r'^service\s+(\S+)\s+(destination|source)?\s*(eq|range|gt|lt)?\s*(.+)?', sub, re.IGNORECASE)
                if sm:
                    obj["proto"] = sm.group(1).lower()
                    port_part    = (sm.group(4) or "").strip()
                    if port_part:
                        obj["ports"] = _parse_port_spec(sm.group(3), port_part)
                i += 1
            catalog["service_objects"][name] = obj
            continue

        # --- object-group service ---
        m = re.match(r'^object-group\s+service\s+(\S+)(?:\s+(tcp|udp|tcp-udp))?', line, re.IGNORECASE)
        if m:
            name    = m.group(1)
            proto   = (m.group(2) or "").lower() or None
            members = []
            inline  = []
            i += 1
            while i < len(lines) and lines[i].startswith(' '):
                sub = lines[i].strip()
                pm  = re.match(r'^port-object\s+(eq|range|gt|lt)\s+(.+)', sub, re.IGNORECASE)
                gm  = re.match(r'^group-object\s+(\S+)', sub, re.IGNORECASE)
                sm  = re.match(r'^service-object\s+object\s+(\S+)', sub, re.IGNORECASE)
                if pm:
                    inline.extend(_parse_port_spec(pm.group(1), pm.group(2)))
                elif gm:
                    members.append(gm.group(1))
                elif sm:
                    members.append(sm.group(1))
                i += 1
            catalog["service_groups"][name] = {
                "proto":        proto,
                "members":      members,
                "ports_inline": inline
            }
            continue

        # --- object-group protocol ---
        m = re.match(r'^object-group\s+protocol\s+(\S+)', line, re.IGNORECASE)
        if m:
            name      = m.group(1)
            protocols = []
            i += 1
            while i < len(lines) and lines[i].startswith(' '):
                sub = lines[i].strip()
                pm  = re.match(r'^protocol-object\s+(\S+)', sub, re.IGNORECASE)
                if pm:
                    protocols.append(pm.group(1).lower())
                i += 1
            catalog["protocol_groups"][name] = {"protocols": protocols}
            continue

        i += 1

    return catalog


def _parse_port_spec(operator: str, value: str) -> list:
    """Convert port operator + value into a list of port strings."""
    op  = (operator or "").lower()
    val = value.strip()
    if op == "eq":
        return [val]
    elif op == "range":
        parts = val.split()
        return [f"{parts[0]}-{parts[1]}"] if len(parts) >= 2 else [val]
    elif op in ("gt", "lt", "neq"):
        return [f"{op}:{val}"]
    return [val]


# =============================================================================
# ROUTING TABLE PARSER  (routing_state.txt)
# =============================================================================

def parse_routing_table(routing_state_text: str, object_catalog: dict = None) -> list:
    """
    Parse 'show route' output into a list of route dicts, sorted by prefix length
    descending (longest prefix first — ready for LPM).

    Returns:
        [
          { "prefix": "198.19.6.0/24", "next_hop": "directly_connected",
            "interface": "dmz",  "proto": "connected", "proto_code": "C",
            "admin_distance": 0, "metric": 0, "prefix_len": 24 },
          { "prefix": "0.0.0.0/0",    "next_hop": "198.19.24.254",
            "interface": "outside", "proto": "static", "proto_code": "S",
            "admin_distance": 1, "metric": 0, "prefix_len": 0 },
          ...
        ]
    """
    # Route code to human-readable protocol mapping
    PROTO_MAP = {
        'C': 'connected', 'S': 'static', 'O': 'ospf', 'B': 'bgp',
        'R': 'rip', 'i': 'isis', 'D': 'eigrp', 'E': 'egp',
        'L': 'local', 'N': 'nssa-ospf', 'IA': 'ospf-inter-area',
        'E1': 'ospf-ext1', 'E2': 'ospf-ext2'
    }

    routes = []
    # ASA 'show route' line formats:
    # C   198.19.6.0 255.255.255.0 is directly connected, dmz
    # S   0.0.0.0 0.0.0.0 [1/0] via 198.19.24.254, outside
    # O   198.19.28.0 255.255.0.0 [110/2] via 198.19.8.254, inside
    connected_pat = re.compile(
        r'^([A-Z*]+)\s+(\S+)\s+([\d.]+)\s+is\s+directly\s+connected,\s+(\S+)',
        re.IGNORECASE
    )
    via_pat = re.compile(
        r'^([A-Z*]+(?:\s+(?:IA|E[12]|N[12]|L[12]))?)\s+(\S+)\s+([\d.]+)\s+\[(\d+)/(\d+)\]\s+via\s+(\S+),\s+(?:[^,]+,\s+)?(\S+)$',
        re.IGNORECASE
    )
    ecmp_pat = re.compile(
        r'^\s+\[(\d+)/(\d+)\]\s+via\s+([\d.]+),\s+(?:[^,]+,\s+)?(\S+)$',
        re.IGNORECASE
    )

    last_code = None
    last_ip = None
    last_mask = None

    for line in routing_state_text.splitlines():
        if not ecmp_pat.match(line):
            last_code = last_ip = last_mask = None
        
        m = connected_pat.match(line.strip())
        if m:
            code, ip, mask, iface = m.groups()
            
            if object_catalog and ip in object_catalog.get("network_objects", {}):
                obj_val = object_catalog["network_objects"][ip].get("value")
                if obj_val:
                    try:
                        temp_net = ipaddress.ip_network(obj_val, strict=False)
                        ip = str(temp_net.network_address)
                        mask = str(temp_net.netmask)
                    except ValueError:
                        pass
                        
            code_clean = code.strip('*').strip()
            last_code, last_ip, last_mask = code_clean, ip, mask
            try:
                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                routes.append({
                    "prefix":         str(net),
                    "next_hop":       "directly_connected",
                    "interface":      iface,
                    "proto":          PROTO_MAP.get(code_clean, code_clean.lower()),
                    "proto_code":     code_clean,
                    "admin_distance": 0,
                    "metric":         0,
                    "prefix_len":     net.prefixlen
                })
            except ValueError:
                pass
            continue

        m = via_pat.match(line.strip())
        if m:
            code, ip, mask, ad, metric, nh, iface = m.groups()
            
            if object_catalog and ip in object_catalog.get("network_objects", {}):
                obj_val = object_catalog["network_objects"][ip].get("value")
                if obj_val:
                    try:
                        temp_net = ipaddress.ip_network(obj_val, strict=False)
                        ip = str(temp_net.network_address)
                        mask = str(temp_net.netmask)
                    except ValueError:
                        pass
                        
            code_clean = code.strip('*').strip()
            last_code, last_ip, last_mask = code_clean, ip, mask
            try:
                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                routes.append({
                    "prefix":         str(net),
                    "next_hop":       nh,
                    "interface":      iface.rstrip(','),
                    "proto":          PROTO_MAP.get(code_clean, code_clean.lower()),
                    "proto_code":     code_clean,
                    "admin_distance": int(ad),
                    "metric":         int(metric),
                    "prefix_len":     net.prefixlen
                })
            except ValueError:
                pass
            continue
            
        m_ecmp = ecmp_pat.match(line)
        if m_ecmp and last_ip and last_mask and last_code:
            ad, metric, nh, iface = m_ecmp.groups()
            try:
                net = ipaddress.ip_network(f"{last_ip}/{last_mask}", strict=False)
                routes.append({
                    "prefix":         str(net),
                    "next_hop":       nh,
                    "interface":      iface.rstrip(','),
                    "proto":          PROTO_MAP.get(last_code, last_code.lower()),
                    "proto_code":     last_code,
                    "admin_distance": int(ad),
                    "metric":         int(metric),
                    "prefix_len":     net.prefixlen
                })
            except ValueError:
                pass
            continue

    # Sort by prefix length descending for LPM
    routes.sort(key=lambda r: r["prefix_len"], reverse=True)
    return routes


# =============================================================================
# NAT CONFIGURATION PARSER
# =============================================================================

def parse_nat_config(running_config: str, addr_cat: dict = None) -> list:
    """
    Parses ASA running_config for NAT rules (Auto NAT and Manual/Twice NAT).
    Returns an ordered list of NAT rules in evaluation order:
      1. Manual NAT (before-auto)
      2. Auto NAT (object NAT)
      3. Manual NAT (after-auto)
    """
    manual_before = []
    auto_nat = []
    manual_after = []
    
    lines = running_config.splitlines()
    current_obj = None
    
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        
        # Track object network context
        obj_m = re.match(r'^object\s+network\s+(\S+)', line, re.IGNORECASE)
        if obj_m:
            current_obj = obj_m.group(1)
            i += 1
            continue
            
        if line.startswith("!") or line.startswith("object "):
            if not line.startswith("object network"):
                current_obj = None
                
        # Auto NAT (inside object network context)
        if current_obj and line.lower().startswith("nat "):
            m = re.match(r'^nat\s+\(([^,]+),([^\)]+)\)\s+(static|dynamic)\s+(.+)', line, re.IGNORECASE)
            if m:
                src_intf, dst_intf, nat_type, mapped = m.groups()
                # Find the real IP from the object catalog if provided
                real_ip = None
                if addr_cat and "network_objects" in addr_cat and current_obj in addr_cat["network_objects"]:
                    real_ip = addr_cat["network_objects"][current_obj].get("value")
                
                auto_nat.append({
                    "section": "auto",
                    "src_intf": src_intf.strip(),
                    "dst_intf": dst_intf.strip(),
                    "type": nat_type.lower(),
                    "original_obj": current_obj,
                    "real_ip": real_ip,
                    "mapped": mapped.strip(),
                    "raw": line
                })
                
        # Manual/Twice NAT (global context)
        if not current_obj and line.lower().startswith("nat "):
            m = re.match(r'^nat\s+\(([^,]+),([^\)]+)\)\s+(after-auto\s+)?(.*)', line, re.IGNORECASE)
            if m:
                src_intf, dst_intf, after_auto, rest = m.groups()
                rule = {
                    "section": "manual_after" if after_auto else "manual_before",
                    "src_intf": src_intf.strip(),
                    "dst_intf": dst_intf.strip(),
                    "rule": rest.strip(),
                    "raw": line
                }
                if after_auto:
                    manual_after.append(rule)
                else:
                    manual_before.append(rule)
                    
        i += 1
        
    # ASA evaluation order: Manual (before-auto) -> Auto NAT -> Manual (after-auto)
    return manual_before + auto_nat + manual_after


# =============================================================================

def parse_nat_table(nat_text: str) -> list:
    """
    Parse 'show nat detail' to find VIP/translated address mappings.
    Used to pre-resolve a destination IP before ACL matching.

    Returns list of NAT entries:
        [
          { "type": "static", "real_ip": "198.19.6.100", "mapped_ip": "203.0.113.10",
            "real_iface": "dmz", "mapped_iface": "outside" },
          ...
        ]
    """
    entries = []
    # Pattern covers common static NAT lines in 'show nat detail'
    static_pat = re.compile(
        r'static.*?(\d[\d.]+)\s*/\s*(\d[\d.]+).*?(?:from|to)\s+(\S+)',
        re.IGNORECASE
    )
    for line in nat_text.splitlines():
        m = static_pat.search(line)
        if m:
            entries.append({
                "type":      "static",
                "real_ip":   m.group(1),
                "mapped_ip": m.group(2),
                "interface": m.group(3)
            })
    return entries
