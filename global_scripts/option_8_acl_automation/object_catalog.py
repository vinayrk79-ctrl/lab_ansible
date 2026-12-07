"""
object_catalog.py — Object Reuse Catalog (Phase 4: Implementation)
===================================================================
Builds per-vendor object catalogs from running_config and provides
lookup functions to find existing objects for a given IP or port.
Used by rule_generator.py to reuse objects before creating new ones.

Does NOT modify anything — read-only catalog builder.
"""

import sys
from pathlib import Path
from typing import Optional


def _add_vendor_path():
    acl_dir = str(Path(__file__).parent)
    if acl_dir not in sys.path:
        sys.path.insert(0, acl_dir)


# =============================================================================
# CATALOG BUILDERS
# =============================================================================

def build_asa_catalog(running_config: str) -> dict:
    """Build ASA object/group catalog from running_config."""
    _add_vendor_path()
    import vendors.asa_parser as asa_p
    return asa_p.parse_object_catalog(running_config)


def build_fortigate_catalog(running_config: str) -> dict:
    """Build FortiGate address + service catalog from running_config."""
    _add_vendor_path()
    import vendors.fortigate_parser as fgt_p
    addr    = fgt_p.parse_address_catalog(running_config)
    service = fgt_p.parse_service_catalog(running_config)
    return {"address": addr, "service": service}


# =============================================================================
# OBJECT LOOKUP — FIND EXISTING OBJECT FOR IP
# =============================================================================

def find_asa_object_for_ip(ip: str, catalog: dict) -> Optional[str]:
    """
    Search ASA network objects and groups for one that exactly covers ip.
    Prefers host objects (/32) over subnet objects.
    Returns: object name if found, None otherwise.
    """
    import ipaddress
    target = ipaddress.ip_address(ip)

    # Search host objects first (exact match)
    for name, obj in catalog.get("network_objects", {}).items():
        if obj.get("type") == "host":
            try:
                if ipaddress.ip_address(obj["value"].rstrip("/32")) == target:
                    return name
            except ValueError:
                pass

    # Search subnet objects (if IP is the network address of a subnet)
    for name, obj in catalog.get("network_objects", {}).items():
        if obj.get("type") == "subnet":
            try:
                net = ipaddress.ip_network(obj["value"], strict=False)
                target_net = ipaddress.ip_network(ip, strict=False)
                if net == target_net:
                    return name
            except ValueError:
                pass

    return None


def find_fgt_address_for_ip(ip: str, catalog: dict) -> Optional[str]:
    """
    Search FortiGate address objects for one covering ip.
    Returns: address object name if found, None otherwise.
    """
    import ipaddress
    target   = ipaddress.ip_address(ip)
    objects  = catalog.get("address", {}).get("objects", {})

    for name, obj in objects.items():
        obj_type = obj.get("type", "ipmask")
        if obj_type == "ipmask":
            try:
                net = ipaddress.ip_network(obj.get("subnet", ""), strict=False)
                if target in net:
                    return name
            except ValueError:
                pass
        elif obj_type == "iprange":
            try:
                start = ipaddress.ip_address(obj.get("start", "0.0.0.0"))
                end   = ipaddress.ip_address(obj.get("end", "255.255.255.255"))
                if start <= target <= end:
                    return name
            except ValueError:
                pass
    return None


def find_asa_service_for_port(proto: str, port: int, catalog: dict) -> Optional[str]:
    """
    Search ASA service objects for one covering proto+port.
    Returns: service object name if found, None otherwise.
    """
    for name, obj in catalog.get("service_objects", {}).items():
        if obj.get("proto", "").lower() == proto.lower():
            for p in obj.get("ports", []):
                try:
                    if int(p) == port:
                        return name
                except (ValueError, TypeError):
                    pass
    # Search service groups
    for name, grp in catalog.get("service_groups", {}).items():
        grp_proto = grp.get("proto", "")
        if grp_proto and grp_proto.lower() != proto.lower():
            continue
        for p in grp.get("ports_inline", []):
            try:
                if int(p) == port:
                    return name
            except (ValueError, TypeError):
                pass
    return None


def find_fgt_service_for_port(proto: str, port: int, catalog: dict) -> Optional[str]:
    """
    Search FortiGate service objects for one covering proto+port.
    """
    objects = catalog.get("service", {}).get("objects", {})
    for name, obj in objects.items():
        svc_proto = obj.get("proto", "TCP/UDP").upper()
        if proto.upper() == "TCP" and "TCP" not in svc_proto:
            continue
        if proto.upper() == "UDP" and "UDP" not in svc_proto:
            continue
        ports = obj.get("tcp_ports" if proto.upper() == "TCP" else "udp_ports", [])
        for p in ports:
            try:
                if int(str(p).strip()) == port:
                    return name
            except ValueError:
                if "-" in str(p):
                    parts = str(p).split("-")
                    try:
                        if int(parts[0]) <= port <= int(parts[1]):
                            return name
                    except (ValueError, IndexError):
                        pass
    return None


# =============================================================================
# ACL INSERTION POINT (find line before first deny)
# =============================================================================

def find_asa_insertion_line(acl_name: str, acl_state_text: str) -> int:
    """
    Find the line number of the first explicit or implicit deny in the ACL.
    New PERMIT ACEs should be inserted BEFORE this line.

    Returns: line number (1-based) to insert before, or -1 if not found.
    """
    _add_vendor_path()
    import vendors.asa_parser as asa_p

    aces = asa_p.parse_acl_state(acl_state_text, acl_name)
    for ace in aces:
        if ace.get("action") == "deny":
            return ace.get("line", -1)
    # No explicit deny — insert at end (line = last + 1)
    if aces:
        return aces[-1].get("line", 1) + 1
    return 1


def find_ios_insertion_seq(acl_name: str, running_config: str) -> int:
    """
    Find the sequence number before the first deny ACE in an IOS named ACL.
    For numbered ACLs, returns -1 (full rewrite needed).

    Returns: sequence number to insert at, or -1 for numbered ACL.
    """
    _add_vendor_path()
    import vendors.ios_parser as ios_p

    try:
        int(acl_name)
        return -1   # Numbered ACL — cannot insert
    except ValueError:
        pass

    aces = ios_p.parse_acl(running_config, acl_name)
    for ace in aces:
        if ace.get("action") == "deny":
            seq = ace.get("seq", 10)
            # Insert 5 before the deny
            return max(seq - 5, 1)
    if aces:
        return aces[-1].get("seq", 10) + 10
    return 10
