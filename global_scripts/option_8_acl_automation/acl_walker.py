"""
acl_walker.py — ACE Sequential Walk + Feasibility Checker
==========================================================
Walks ACL/policy rules sequentially (first-match wins) and returns
a verdict: PERMIT, EXPLICIT_DENY, or IMPLICIT_DENY.

Per-vendor walk logic:
  ASA:       Walk expanded ACE list from acl_state.txt
  FortiGate: Walk policy list (candidate_policies from interface_resolver)
  IOS:       Walk ACE list from running_config (with wildcard mask matching)
  Azure NSG: Walk NSG inbound/outbound rules by priority
  Azure FW:  Walk network rule collections by priority
"""

import re
import ipaddress
import sys
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field

from network_utils import ip_in_prefix, subnets_overlap, normalize_to_ip


# =============================================================================
# RESULT STRUCTURE
# =============================================================================

@dataclass
class WalkResult:
    verdict:        str                   # PERMIT / EXPLICIT_DENY / IMPLICIT_DENY
    matched_rule:   Optional[dict] = None # The primary ACE/policy that matched
    shadowed_rules: list           = field(default_factory=list) # Subsequent matching rules
    unexpanded_raw: str            = ""   # Original config line with objects intact
    acl_name:     str            = ""
    direction:    str            = "in"
    line_num:     Optional[int]  = None
    hitcnt:       int            = 0
    notes:        list           = field(default_factory=list)


@dataclass
class HopCheckResult:
    hostname:      str
    vendor:        str
    ingress_check: Optional[WalkResult] = None
    egress_check:  Optional[WalkResult] = None

    @property
    def blocked(self) -> bool:
        return any(c and c.verdict in ("EXPLICIT_DENY", "IMPLICIT_DENY", "DENY")
                   for c in (self.ingress_check, self.egress_check))

    @property
    def verdict(self) -> str:
        checks = [c.verdict for c in (self.ingress_check, self.egress_check) if c]
        if self.blocked:
            return next(v for v in checks if v in ("EXPLICIT_DENY", "IMPLICIT_DENY", "DENY"))
        return "PERMIT" if checks and all(v == "PERMIT" for v in checks) else "UNKNOWN"


def asa_inbound_result(interface, global_acl):
    """ASA evaluates global rules when no interface rule matched."""
    if interface is None or interface.verdict == "IMPLICIT_DENY":
        return global_acl or interface
    return interface


# =============================================================================
# IP / PORT MATCHING UTILITIES
# =============================================================================

def ip_matches(test_ip: str, ace_addr: str, addr_cat: dict = None, visited: set = None) -> bool:
    """
    Test if test_ip matches an ACE address field.
    ace_addr formats: "any", "198.19.6.100/32", "198.19.8.0/16", or "object_OBJNAME"
    test_ip may be a host IP or CIDR subnet like "198.19.7.0/24".
    For CIDR src, the network address is used for matching.
    """
    if not addr_cat:
        addr_cat = {}
    if visited is None:
        visited = set()
        
    if ace_addr in ("any", "any4", "any6"):
        return True
        
    if ace_addr.startswith("object_"):
        obj_name = ace_addr[7:].lower()
        
        if obj_name in visited:
            return False
        visited.add(obj_name)
        
        # Helper to find case-insensitive key
        def _get_obj(cat_type):
            if cat_type in addr_cat:
                for k, v in addr_cat[cat_type].items():
                    if k.lower() == obj_name:
                        return v
            return None

        # Check network objects
        n_obj = _get_obj("network_objects")
        if n_obj:
            val = n_obj.get("value")
            if val and ip_matches(test_ip, val, addr_cat, visited):
                return True
                
        # Check network groups
        n_grp = _get_obj("network_groups")
        if n_grp:
            for inline in n_grp.get("inline", []):
                if ip_matches(test_ip, inline, addr_cat, visited):
                    return True
            for member in n_grp.get("members", []):
                if ip_matches(test_ip, f"object_{member}", addr_cat, visited):
                    return True
        return False

    try:
        if "-" in str(ace_addr):
            start_str, end_str = ace_addr.split("-", 1)
            test_ip_norm = normalize_to_ip(str(test_ip))
            return ipaddress.ip_address(start_str.strip()) <= ipaddress.ip_address(test_ip_norm) <= ipaddress.ip_address(end_str.strip())
            
        return ip_in_prefix(str(test_ip), str(ace_addr))
    except ValueError:
        return False

def port_matches(test_port: Optional[int], ace_port: Optional[str], addr_cat: dict = None, visited: set = None) -> bool:
    """
    Test if test_port matches an ACE port specification.
    ace_port formats: None (any), "eq 443", "gt 1024", "lt 1024",
                      "range 8080 8090", "neq 23", or "object_OBJNAME"
    test_port: integer or None (None = match any)
    """
    if not addr_cat:
        addr_cat = {}
    if visited is None:
        visited = set()
        
    if ace_port is None or ace_port.strip().lower() in ("", "any"):
        return True
    if test_port is None:
        return True

    if ace_port.startswith("object_"):
        obj_name = ace_port[7:].lower()
        if obj_name in visited:
            return False
        visited.add(obj_name)
        
        def _get_obj(cat_type):
            if cat_type in addr_cat:
                for k, v in addr_cat[cat_type].items():
                    if k.lower() == obj_name:
                        return v
            return None

        # Check service objects
        s_obj = _get_obj("service_objects")
        if s_obj:
            for p in s_obj.get("ports", []):
                if p[0] == test_port or (p[0] <= test_port <= p[1]):
                    return True
        
        # Check service groups
        s_grp = _get_obj("service_groups")
        if s_grp:
            for inline in s_grp.get("ports_inline", []):
                if port_matches(test_port, f"eq {inline}", addr_cat, visited):
                    return True
            for member in s_grp.get("members", []):
                if port_matches(test_port, f"object_{member}", addr_cat, visited):
                    return True
        return False

    parts = ace_port.strip().split()
    op    = parts[0].lower() if parts else ""
    try:
        if op == "eq"    and len(parts) >= 2: return test_port == _resolve_port(parts[1])
        if op == "gt"    and len(parts) >= 2: return test_port >  _resolve_port(parts[1])
        if op == "lt"    and len(parts) >= 2: return test_port <  _resolve_port(parts[1])
        if op == "neq"   and len(parts) >= 2: return test_port != _resolve_port(parts[1])
        if op == "range" and len(parts) >= 3:
            return _resolve_port(parts[1]) <= test_port <= _resolve_port(parts[2])
    except (ValueError, IndexError):
        pass
    return False


def proto_matches(test_proto: str, ace_proto: str, addr_cat: dict = None, visited: set = None) -> bool:
    """
    Test protocol match. 'ip' in ACE matches any protocol.
    """
    if not addr_cat:
        addr_cat = {}
    if visited is None:
        visited = set()
        
    tp = test_proto.lower()
    ap = ace_proto.lower()
    
    # 'ip' or 'any' acts as a wildcard for both the ACE and the user test query
    if ap in ("ip", "any") or tp in ("ip", "any"):
        return True
        
    if ap.startswith("object_"):
        obj_name = ap[7:].lower()
        if obj_name in visited:
            return False
        visited.add(obj_name)
        
        def _get_obj(cat_type):
            if cat_type in addr_cat:
                for k, v in addr_cat[cat_type].items():
                    if k.lower() == obj_name:
                        return v
            return None

        p_grp = _get_obj("protocol_groups")
        if p_grp:
            for member_proto in p_grp.get("protocols", []):
                if proto_matches(tp, member_proto, addr_cat, visited):
                    return True
        s_obj = _get_obj("service_objects")
        if s_obj:
            s_proto = s_obj.get("proto")
            if s_proto and proto_matches(tp, s_proto, addr_cat, visited):
                return True
        s_grp = _get_obj("service_groups")
        if s_grp:
            s_proto = s_grp.get("proto")
            if s_proto and proto_matches(tp, s_proto, addr_cat, visited):
                return True
        return False
        
    return tp == ap


def _resolve_port(port_str: str) -> int:
    """Resolve port name or number to integer."""
    NAMED_PORTS = {
        "www": 80, "http": 80, "https": 443, "ssh": 22, "telnet": 23,
        "ftp": 21, "ftp-data": 20, "smtp": 25, "dns": 53, "domain": 53,
        "snmp": 161, "ntp": 123, "bgp": 179, "ldap": 389, "rdp": 3389,
        "sip": 5060, "tftp": 69, "pop3": 110, "imap": 143, "smtps": 465,
        "pop3s": 995, "imaps": 993, "mysql": 3306, "mssql": 1433,
        "oracle": 1521, "netbios-ns": 137, "netbios-ssn": 139,
        "ms-sql-s": 1433, "kerberos": 88, "isakmp": 500, "esp": 50,
    }
    ps = port_str.lower().strip()
    if ps in NAMED_PORTS:
        return NAMED_PORTS[ps]
    return int(ps)


# =============================================================================
# ASA ACL WALK
# =============================================================================

def walk_asa(acl_state_text: str, acl_name: str, src_ip: str, dst_ip: str,
             proto: str, dst_port: Optional[int],
             src_port: Optional[int] = None, direction: str = "in",
             running_config: str = "") -> WalkResult:
    """
    Walk expanded ASA ACL (from acl_state.txt) for a given traffic flow.
    First-match wins. If no match → IMPLICIT_DENY.
    """
    if not acl_name:
        result = WalkResult(verdict="IMPLICIT_DENY", acl_name="<none>", direction=direction)
        result.notes.append("No ACL bound to this interface — implicit permit (high security-level rule may apply)")
        return result

    _add_vendor_path()
    import vendors.asa_parser as asa_p
    aces = asa_p.parse_acl_state(acl_state_text, acl_name)

    if not aces and running_config:
        aces = asa_p.parse_acl_state(running_config, acl_name)

    if not aces:
        result = WalkResult(verdict="UNKNOWN", acl_name=acl_name, direction=direction)
        result.notes.append(f"ACL '{acl_name}' is missing, empty or unparsed in the capture")
        return result

    addr_cat = asa_p.parse_object_catalog(running_config)

    first_match = None
    shadowed = []

    for ace in aces:
        if not proto_matches(proto, ace.get("proto", "ip"), addr_cat):
            continue
        if not ip_matches(src_ip, ace.get("src", "any"), addr_cat):
            continue
        if not ip_matches(dst_ip, ace.get("dst", "any"), addr_cat):
            continue
        if dst_port is not None and not port_matches(dst_port, ace.get("dst_port"), addr_cat):
            continue
        if src_port is not None and not port_matches(src_port, ace.get("src_port"), addr_cat):
            continue

        if not first_match:
            first_match = ace
        else:
            shadowed.append(ace)

    unexpanded_lines = []
    import re
    pattern_str = r'access-list\s+' + re.escape(acl_name) + r'\b'
    text_to_parse = acl_state_text if (acl_state_text and re.search(pattern_str, acl_state_text, re.IGNORECASE)) else running_config
    if text_to_parse:
        for rline in text_to_parse.splitlines():
            if re.search(pattern_str, rline, re.IGNORECASE):
                unexpanded_lines.append(rline.strip())

    def get_unexpanded(ace):
        ln = ace.get("line")
        if not ln or not unexpanded_lines: return ""
        idx = ln - 1
        return unexpanded_lines[idx] if 0 <= idx < len(unexpanded_lines) else ""

    if first_match:
        action = first_match.get("action", "deny")
        
        # Hydrate shadowed rules with unexpanded raw strings too, just in case
        for sr in shadowed:
            sr["unexpanded_raw"] = get_unexpanded(sr)
            
        return WalkResult(
            verdict        = "PERMIT" if action == "permit" else "EXPLICIT_DENY",
            matched_rule   = first_match,
            shadowed_rules = shadowed,
            unexpanded_raw = get_unexpanded(first_match),
            acl_name       = acl_name,
            direction      = direction,
            line_num       = first_match.get("line"),
            hitcnt         = first_match.get("hitcnt", 0)
        )

    res = WalkResult(
        verdict      = "IMPLICIT_DENY",
        matched_rule = None,
        acl_name     = acl_name,
        direction    = direction,
        line_num     = None
    )
    # Removed verbose raw rule dumping on implicit deny as requested by user
    return res


# =============================================================================
# FORTIGATE POLICY WALK
# =============================================================================

def walk_fortigate(candidate_policies: list, address_catalog: dict,
                   service_catalog: dict, src_ip: str, dst_ip: str,
                   proto: str, dst_port: Optional[int]) -> WalkResult:
    """
    Walk FortiGate policies (pre-filtered by srcintf/dstintf) in edit-id order.
    Resolve srcaddr/dstaddr/service against catalogs.
    First-match wins. Implicit deny if no match.
    """
    if candidate_policies is None:
        return WalkResult(verdict="UNKNOWN", acl_name="firewall policy", direction="policy",
                          notes=["Missing interface, policy table or VDOM context"])
    if not candidate_policies:
        result = WalkResult(verdict="IMPLICIT_DENY", acl_name="firewall policy", direction="policy")
        result.notes.append("No candidate policies found for this srcintf/dstintf pair")
        return result

    first_match = None
    shadowed = []

    for policy in candidate_policies:
        src_matches = _fgt_addr_matches(src_ip, policy["srcaddr"], address_catalog)
        if policy.get("srcaddr-negate"):
            src_matches = not src_matches
        if not src_matches:
            continue

        dst_matches = _fgt_addr_matches(dst_ip, policy["dstaddr"], address_catalog)
        if policy.get("dstaddr-negate"):
            dst_matches = not dst_matches
        if not dst_matches:
            continue

        if not _fgt_service_matches(proto, dst_port, policy["service"], service_catalog):
            continue

        if not first_match:
            first_match = policy
        else:
            shadowed.append(policy)

    if first_match:
        action = first_match.get("action", "deny")
        result = WalkResult(
            verdict        = "PERMIT" if action == "accept" else "EXPLICIT_DENY",
            matched_rule   = first_match,
            shadowed_rules = shadowed,
            acl_name       = f"Policy ID {first_match['id']} ({first_match.get('name', '')})",
            direction      = "policy",
            line_num       = first_match["id"]
        )
        if first_match.get("nat"):
            result.notes.append("ℹ NAT is enabled on this policy — src IP will be translated outbound")
        if first_match.get("logtraffic") == "disable":
            result.notes.append("⚠ Logging is DISABLED on this policy")
        return result

    return WalkResult(
        verdict   = "IMPLICIT_DENY",
        acl_name  = "firewall policy (implicit deny at end)",
        direction = "policy"
    )


def _fgt_addr_matches(ip: str, addr_list: list, catalog: dict, visited: set = None) -> bool:
    """Check if ip matches any address in the FortiGate address list."""
    if visited is None:
        visited = set()

    if "all" in addr_list or "ALL" in addr_list:
        return True
    
    objects = catalog.get("objects", {})
    groups  = catalog.get("groups", {})
    for addr_name in addr_list:
        if addr_name == "all" or addr_name == "ALL":
            return True
        if addr_name in visited:
            continue
        visited.add(addr_name)

        # Try as group first
        if addr_name in groups:
            if _fgt_addr_matches(ip, groups[addr_name]["members"], catalog, visited):
                return True
        # Try as direct object
        elif addr_name in objects:
            if _fgt_single_addr_matches(ip, addr_name, objects):
                return True
        # Try as raw CIDR
        else:
            if ip_matches(ip, addr_name):
                return True
    return False


def _fgt_single_addr_matches(ip: str, obj_name: str, objects: dict) -> bool:
    obj = objects.get(obj_name)
    if not obj:
        return ip_matches(ip, obj_name)
    obj_type = obj.get("type", "ipmask")
    if obj_type == "ipmask":
        return ip_matches(ip, obj.get("subnet", "0.0.0.0/0"))
    elif obj_type == "iprange":
        try:
            start = ipaddress.ip_address(obj.get("start", "0.0.0.0"))
            end   = ipaddress.ip_address(obj.get("end",   "255.255.255.255"))
            test  = ipaddress.ip_address(ip)
            return start <= test <= end
        except ValueError:
            return False
    elif obj_type == "fqdn":
        return False   # Cannot resolve FQDN offline
    return False


def _fgt_service_matches(proto: str, port: Optional[int], service_list: list, catalog: dict, visited: set = None) -> bool:
    if visited is None:
        visited = set()

    if "ALL" in service_list or "any" in service_list or "all" in service_list:
        return True
    
    objects = catalog.get("objects", {})
    groups  = catalog.get("groups", {})
    
    for svc_name in service_list:
        if svc_name in ("ALL", "all", "any"):
            return True
        if svc_name in visited:
            continue
        visited.add(svc_name)

        if svc_name in groups:
            if _fgt_service_matches(proto, port, groups[svc_name]["members"], catalog, visited):
                return True
        elif svc_name in objects:
            if _fgt_single_svc_matches(proto, port, svc_name, objects):
                return True
        else:
            if (proto == "tcp" or proto in ("ip", "any")) and svc_name == "HTTPS" and (port == 443 or port is None): return True
            if (proto == "tcp" or proto in ("ip", "any")) and svc_name == "HTTP" and (port == 80 or port is None): return True
            if (proto == "tcp" or proto in ("ip", "any")) and svc_name == "SSH" and (port == 22 or port is None): return True
    return False


def _fgt_single_svc_matches(proto: str, port: Optional[int],
                              svc_name: str, objects: dict) -> bool:
    obj = objects.get(svc_name)
    if not obj:
        return False
    svc_proto = obj.get("proto", "TCP/UDP").upper()
    
    # If the user tests 'ip', or the service allows 'ip'/'any', treat as wildcard match
    if proto.upper() in ("IP", "ANY") or svc_proto in ("IP", "ANY"):
        return True
        
    if proto.upper() == "TCP" and "TCP" in svc_proto:
        ports = obj.get("tcp_ports", [])
    elif proto.upper() == "UDP" and "UDP" in svc_proto:
        ports = obj.get("udp_ports", [])
    else:
        return False

    if not ports:
        return True   # Proto matched but no port restriction
    for port_spec in ports:
        if _port_spec_matches(port, port_spec):
            return True
    return False


def _port_spec_matches(port: Optional[int], spec: str) -> bool:
    """Check FortiGate port spec like '443', '8080-8090'."""
    if port is None:
        return True
    spec = str(spec).strip()
    if "-" in spec:
        parts = spec.split("-")
        try:
            return int(parts[0]) <= port <= int(parts[1])
        except (ValueError, IndexError):
            return False
    try:
        return port == _resolve_port(spec)
    except ValueError:
        return False


# =============================================================================
# IOS ROUTER ACL WALK
# =============================================================================

def walk_ios(running_config: str, acl_name: str, src_ip: str, dst_ip: str,
             proto: str, dst_port: Optional[int],
             src_port: Optional[int] = None, direction: str = "in") -> WalkResult:
    """
    Walk IOS router ACL (named or numbered) from running_config.
    """
    if not acl_name:
        result = WalkResult(verdict="PERMIT", acl_name="<none>", direction=direction)
        result.notes.append("No ACL bound to this interface — traffic permitted by default")
        return result

    _add_vendor_path()
    import vendors.ios_parser as ios_p
    aces = ios_p.parse_acl(running_config, acl_name)

    if not aces:
        result = WalkResult(verdict="UNKNOWN", acl_name=acl_name, direction=direction)
        result.notes.append(f"ACL '{acl_name}' is missing, empty or unparsed in the capture")
        return result

    first_match = None
    shadowed = []

    for ace in aces:
        if not proto_matches(proto, ace.get("proto", "ip")):
            continue
        if not ip_matches(src_ip, ace.get("src", "any")):
            continue
        if not ip_matches(dst_ip, ace.get("dst", "any")):
            continue
        if dst_port is not None and not port_matches(dst_port, ace.get("dst_port")):
            continue
        if src_port is not None and not port_matches(src_port, ace.get("src_port")):
            continue

        if not first_match:
            first_match = ace
        else:
            shadowed.append(ace)

    if first_match:
        action = first_match.get("action", "deny")
        return WalkResult(
            verdict        = "PERMIT" if action == "permit" else "EXPLICIT_DENY",
            matched_rule   = first_match,
            shadowed_rules = shadowed,
            acl_name       = acl_name,
            direction      = direction,
            line_num       = first_match.get("seq")
        )

    return WalkResult(
        verdict   = "IMPLICIT_DENY",
        acl_name  = acl_name,
        direction = direction
    )


# =============================================================================
# AZURE NSG WALK
# =============================================================================

def walk_azure_nsg(nsg_rules: list, src_ip: str, dst_ip: str,
                   proto: str, dst_port: Optional[int],
                   direction: str = "Inbound") -> WalkResult:
    """
    Walk Azure NSG rules in priority order (ascending). First match wins.
    Default rules at priority 65000/65500 always exist.
    """
    if not nsg_rules:
        result = WalkResult(verdict="IMPLICIT_DENY", acl_name="NSG", direction=direction)
        result.notes.append("NSG rules list is empty")
        return result

    dir_rules = [r for r in nsg_rules if r.get("direction", "Inbound") == direction]
    dir_rules.sort(key=lambda r: r["priority"])

    first_match = None
    shadowed = []

    for rule in dir_rules:
        src_prefixes = rule.get("src_prefixes") or ([rule["src_prefix"]] if rule.get("src_prefix") else ["*"])
        dst_prefixes = rule.get("dst_prefixes") or ([rule["dst_prefix"]] if rule.get("dst_prefix") else ["*"])
        dst_ports    = rule.get("dst_ports") or ([rule.get("dst_port", "*")] if rule.get("dst_port") else ["*"])

        src_ok = any(_azure_prefix_matches(src_ip, p) for p in src_prefixes)
        dst_ok = any(_azure_prefix_matches(dst_ip, p) for p in dst_prefixes)
        rule_proto = rule.get("protocol", "*")
        proto_ok   = (rule_proto in ("*", "Any") or rule_proto.lower() == proto.lower())
        port_ok = any(_azure_port_matches(dst_port, p) for p in dst_ports)

        if src_ok and dst_ok and proto_ok and port_ok:
            if not first_match:
                first_match = rule
            else:
                shadowed.append(rule)

    if first_match:
        access = first_match.get("access", "Deny")
        return WalkResult(
            verdict        = "PERMIT" if access == "Allow" else "EXPLICIT_DENY",
            matched_rule   = first_match,
            shadowed_rules = shadowed,
            acl_name       = first_match.get("name", ""),
            direction      = direction,
            line_num       = first_match.get("priority")
        )

    return WalkResult(
        verdict   = "IMPLICIT_DENY",
        acl_name  = "NSG implicit deny",
        direction = direction
    )


def _azure_prefix_matches(ip: str, prefix: str) -> bool:
    """Check Azure prefix/service-tag match."""
    _add_vendor_path()
    import vendors.azure_parser as az_p
    if prefix in ("*", "Any"):
        return True
    # Could be a service tag
    cidrs, is_approx = az_p.resolve_service_tag(prefix)
    for cidr in cidrs:
        try:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            pass
    return False


def _azure_port_matches(port: Optional[int], spec: str) -> bool:
    """Check Azure port spec match."""
    if spec in ("*", "Any") or port is None:
        return True
    if "-" in spec:
        parts = spec.split("-")
        try:
            return int(parts[0]) <= port <= int(parts[1])
        except (ValueError, IndexError):
            return False
    try:
        return port == int(spec)
    except ValueError:
        return False


# =============================================================================
# AZURE FIREWALL NETWORK RULES WALK
# =============================================================================

def walk_azure_firewall(rule_collections: list, src_ip: str, dst_ip: str,
                         proto: str, dst_port: Optional[int]) -> WalkResult:
    """
    Walk Azure Firewall network rule collections in priority order.
    """
    first_match = None
    shadowed = []

    for collection in rule_collections:
        for rule in collection.get("rules", []):
            src_ok  = any(ip_matches(src_ip, s) for s in rule.get("src_addresses", ["*"]))
            dst_ok  = any(ip_matches(dst_ip, d) for d in rule.get("dst_addresses", ["*"]))
            proto_list = [p.lower() for p in rule.get("protocols", ["Any"])]
            proto_ok = "any" in proto_list or proto.lower() in proto_list
            port_ok  = any(_azure_port_matches(dst_port, str(p))
                           for p in rule.get("dst_ports", ["*"]))

            if src_ok and dst_ok and proto_ok and port_ok:
                matched = {"collection": collection["collection_name"], "rule": rule, "priority": collection.get("priority")}
                if not first_match:
                    first_match = matched
                else:
                    shadowed.append(matched)

    if first_match:
        coll = first_match["collection"]
        rule = first_match["rule"]
        action = rule.get("action", "Deny") # Default deny logic or collection action
        
        return WalkResult(
            verdict        = "PERMIT" if action.lower() == "allow" else "DENY",
            matched_rule   = first_match,
            shadowed_rules = shadowed,
            acl_name       = f"{coll}/{rule.get('name', '')}",
            direction      = "network-rule",
            line_num       = first_match.get("priority")
        )

    return WalkResult(
        verdict   = "IMPLICIT_DENY",
        acl_name  = "Azure Firewall implicit deny",
        direction = "network-rule"
    )


def _add_vendor_path():
    acl_dir = str(Path(__file__).parent)
    if acl_dir not in sys.path:
        sys.path.insert(0, acl_dir)
