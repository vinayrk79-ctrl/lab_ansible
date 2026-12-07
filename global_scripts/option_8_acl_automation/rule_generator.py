"""
rule_generator.py — Vendor-Native CLI Command Generator (Phase 4)
=================================================================
Generates the exact CLI commands needed to permit a traffic flow
that was found to be blocked or missing. Uses object_catalog.py
to reuse existing objects where possible.

Output is a list of CLI command strings ready to be:
  - Displayed (dry-run mode)
  - Written to a playbook (implement mode)

No device reads or writes — pure generation from catalog data.
"""

import re
import sys
from pathlib import Path
from typing import Optional


def _add_catalog_path():
    acl_dir = str(Path(__file__).parent)
    if acl_dir not in sys.path:
        sys.path.insert(0, acl_dir)


# =============================================================================
# NAMING CONVENTION
# =============================================================================

def _object_name_prefix() -> str:
    """Read prefix from config or use default."""
    try:
        _add_catalog_path()
        from acl_engine import load_config
        cfg = load_config()
        return cfg.get("defaults", {}).get("object_name_prefix", "AUTO_NET")
    except Exception:
        return "AUTO_NET"


def _ip_to_object_name(ip: str, prefix: str = None) -> str:
    """Generate a clean object name from an IP address."""
    p = prefix or _object_name_prefix()
    safe_ip = ip.replace(".", "_").replace("/", "_sl_")
    return f"{p}_{safe_ip}"


def _port_to_svc_name(proto: str, port: int) -> str:
    """Generate a clean service object name from proto+port."""
    try:
        _add_catalog_path()
        from acl_engine import load_config
        cfg = load_config()
        prefix = cfg.get("defaults", {}).get("service_name_prefix", "AUTO_SVC")
    except Exception:
        prefix = "AUTO_SVC"
    return f"{prefix}_{proto.upper()}_{port}"


# =============================================================================
# ASA COMMAND GENERATOR
# =============================================================================

def generate_asa_commands(
    src_ip:        str,
    dst_ip:        str,
    proto:         str,
    dst_port:      Optional[int],
    acl_name:      str,
    insert_line:   int,
    catalog:       dict,
    acl_state_text:str = ""
) -> dict:
    """
    Generate ASA CLI commands to add a permit rule.

    Returns:
        {
          "commands":  ["object network AUTO_NET_10_10_5_20", "  host 198.19.5.20", ...],
          "reasoning": ["Reusing existing OBJ_WEBSERVER for dst", "Creating new object for src"],
          "warnings":  []
        }
    """
    _add_catalog_path()
    import object_catalog as oc

    commands  = []
    reasoning = []
    warnings  = []

    # ─── Source object ────────────────────────────────────────────────────
    src_obj = oc.find_asa_object_for_ip(src_ip, catalog)
    if src_obj:
        reasoning.append(f"Reusing existing object '{src_obj}' = {src_ip}")
    else:
        src_obj = _ip_to_object_name(src_ip)
        commands += [
            f"object network {src_obj}",
            f"  host {src_ip}",
        ]
        reasoning.append(f"Creating new object '{src_obj}' for source {src_ip}")

    # ─── Destination object ───────────────────────────────────────────────
    dst_obj = oc.find_asa_object_for_ip(dst_ip, catalog)
    if dst_obj:
        reasoning.append(f"Reusing existing object '{dst_obj}' = {dst_ip}")
    else:
        dst_obj = _ip_to_object_name(dst_ip)
        commands += [
            f"object network {dst_obj}",
            f"  host {dst_ip}",
        ]
        reasoning.append(f"Creating new object '{dst_obj}' for destination {dst_ip}")

    # ─── Service (port) ───────────────────────────────────────────────────
    port_str = ""
    if dst_port is not None and proto in ("tcp", "udp"):
        svc_obj = oc.find_asa_service_for_port(proto, dst_port, catalog)
        if svc_obj:
            reasoning.append(f"Reusing existing service object/group '{svc_obj}' for {proto}/{dst_port}")
            if catalog.get("services", {}).get(svc_obj, {}).get("type") == "object" or svc_obj in catalog.get("objects", {}):
                port_str = f"object {svc_obj}"
            else:
                port_str = f"object-group {svc_obj}"
        else:
            port_str = f"eq {dst_port}"
            reasoning.append(f"Using inline port specification 'eq {dst_port}'")
    elif proto == "icmp":
        port_str = ""
        reasoning.append("ICMP — no port specification needed")

    # ─── ACL insertion line ───────────────────────────────────────────────
    if insert_line < 0:
        insert_line = 1
        warnings.append("Could not determine insertion line — defaulting to line 1 (verify manually)")

    # ─── ACE command ──────────────────────────────────────────────────────
    ace_parts = [
        f"access-list {acl_name} line {insert_line}",
        "extended permit",
        proto,
        f"object {src_obj}",
        f"object {dst_obj}",
    ]
    if port_str:
        ace_parts.append(port_str)

    commands.append(" ".join(ace_parts))

    # ─── Write mem reminder ───────────────────────────────────────────────
    commands.append("! --- Save configuration after verification ---")
    commands.append("! write memory")

    return {"commands": commands, "reasoning": reasoning, "warnings": warnings}


# =============================================================================
# FORTIGATE COMMAND GENERATOR
# =============================================================================

def generate_fgt_commands(
    src_ip:       str,
    dst_ip:       str,
    proto:        str,
    dst_port:     Optional[int],
    srcintf:      str,
    dstintf:      str,
    catalog:      dict,
    policy_name:  str = ""
) -> dict:
    """Generate FortiGate CLI commands to add a firewall policy."""
    _add_catalog_path()
    import object_catalog as oc

    commands  = []
    reasoning = []
    warnings  = []

    # ─── Source address object ────────────────────────────────────────────
    src_obj = oc.find_fgt_address_for_ip(src_ip, catalog)
    if src_obj:
        reasoning.append(f"Reusing existing address object '{src_obj}' = {src_ip}")
    else:
        src_obj = _ip_to_object_name(src_ip, "AUTO_ADDR")
        commands += [
            "config firewall address",
            f"  edit \"{src_obj}\"",
            f"    set subnet {src_ip} 255.255.255.255",
            "    set type ipmask",
            "  next",
            "end",
        ]
        reasoning.append(f"Creating new address object '{src_obj}' for {src_ip}")

    # ─── Destination address object ───────────────────────────────────────
    dst_obj = oc.find_fgt_address_for_ip(dst_ip, catalog)
    if dst_obj:
        reasoning.append(f"Reusing existing address object '{dst_obj}' = {dst_ip}")
    else:
        dst_obj = _ip_to_object_name(dst_ip, "AUTO_ADDR")
        commands += [
            "config firewall address",
            f"  edit \"{dst_obj}\"",
            f"    set subnet {dst_ip} 255.255.255.255",
            "    set type ipmask",
            "  next",
            "end",
        ]
        reasoning.append(f"Creating new address object '{dst_obj}' for {dst_ip}")

    # ─── Service object ───────────────────────────────────────────────────
    svc_obj = None
    if dst_port is not None:
        svc_obj = oc.find_fgt_service_for_port(proto, dst_port, catalog)
        if svc_obj:
            reasoning.append(f"Reusing existing service object '{svc_obj}' for {proto}/{dst_port}")
        else:
            svc_obj = _port_to_svc_name(proto, dst_port)
            port_key = "tcp-portrange" if proto.lower() == "tcp" else "udp-portrange"
            commands += [
                "config firewall service custom",
                f"  edit \"{svc_obj}\"",
                f"    set {port_key} {dst_port}",
                "  next",
                "end",
            ]
            reasoning.append(f"Creating new service object '{svc_obj}' for {proto}/{dst_port}")
    else:
        svc_obj = "ALL"

    # ─── Policy ───────────────────────────────────────────────────────────
    auto_name = policy_name or f"AUTO_RULE_{src_obj}_to_{dst_obj}"
    commands += [
        "config firewall policy",
        "  edit 0",
        f"    set name \"{auto_name}\"",
        f"    set srcintf \"{srcintf}\"",
        f"    set dstintf \"{dstintf}\"",
        f"    set srcaddr \"{src_obj}\"",
        f"    set dstaddr \"{dst_obj}\"",
        f"    set service \"{svc_obj}\"",
        "    set action accept",
        "    set logtraffic all",
        "    set status enable",
        "  next",
        "end",
    ]

    warnings.append(
        "FortiGate auto-assigns policy ID. Verify position in policy table "
        "and move if ordering matters: 'config firewall policy / move <id> before <other_id>'"
    )

    return {"commands": commands, "reasoning": reasoning, "warnings": warnings}


# =============================================================================
# IOS ROUTER COMMAND GENERATOR
# =============================================================================

def generate_ios_commands(
    src_ip:      str,
    dst_ip:      str,
    proto:       str,
    dst_port:    Optional[int],
    acl_name:    str,
    insert_seq:  int,
    acl_type:    str = "named"   # "named" or "numbered"
) -> dict:
    """Generate IOS router ACL commands to add a permit rule."""

    commands  = []
    reasoning = []
    warnings  = []

    port_part = f"eq {dst_port}" if dst_port is not None and proto in ("tcp", "udp") else ""

    if acl_type == "named":
        # Named ACL — can insert with sequence number
        seq_prefix = f"{insert_seq} " if insert_seq > 0 else ""
        ace = f"{seq_prefix}permit {proto} host {src_ip} host {dst_ip}"
        if port_part:
            ace += f" {port_part}"
        commands += [
            f"ip access-list extended {acl_name}",
            f"  {ace}",
            "  exit",
        ]
        reasoning.append(f"Named ACL — inserting at sequence {insert_seq}")
    else:
        # Numbered ACL — must rewrite; show warning
        ace = f"access-list {acl_name} permit {proto} host {src_ip} host {dst_ip}"
        if port_part:
            ace += f" {port_part}"
        commands += [
            f"! WARNING: {acl_name} is a numbered ACL.",
            f"! Cannot insert lines — this ACE will be appended at the END.",
            f"! If a deny-all exists before this, it will NEVER match.",
            f"! Recommended: convert to named ACL first.",
            ace
        ]
        warnings.append(
            f"Numbered ACL '{acl_name}': new ACE appended at end. "
            f"If an explicit 'deny ip any any' exists, this ACE will be unreachable. "
            f"Convert to named ACL or remove/recreate the deny-all."
        )
        reasoning.append(f"Numbered ACL — appending (verify position manually)")

    commands.append("! --- Verify with: show ip access-lists " + acl_name)

    return {"commands": commands, "reasoning": reasoning, "warnings": warnings}


# =============================================================================
# MAIN DISPATCHER
# =============================================================================

def generate(vendor: str, gap_info: dict, src_ip: str, dst_ip: str,
             proto: str, dst_port: Optional[int], catalog: dict,
             acl_state_text: str = "") -> dict:
    """
    Dispatch to correct vendor generator.

    gap_info: dict from interface_resolver result + acl_walker result
    Returns: {"commands": [...], "reasoning": [...], "warnings": [...]}
    """
    _add_catalog_path()
    import object_catalog as oc

    if vendor == "asa":
        acl_name    = gap_info.get("ingress_acl") or gap_info.get("egress_acl", "")
        insert_line = oc.find_asa_insertion_line(acl_name, acl_state_text)
        return generate_asa_commands(
            src_ip, dst_ip, proto, dst_port,
            acl_name, insert_line, catalog, acl_state_text
        )

    elif vendor == "fortigate":
        return generate_fgt_commands(
            src_ip, dst_ip, proto, dst_port,
            srcintf = gap_info.get("ingress_interface", "any"),
            dstintf = gap_info.get("egress_interface",  "any"),
            catalog = catalog
        )

    elif vendor == "ios":
        acl_name   = gap_info.get("ingress_acl", "")
        acl_type   = gap_info.get("acl_type", "named")
        insert_seq = oc.find_ios_insertion_seq(acl_name, gap_info.get("running_config", ""))
        return generate_ios_commands(
            src_ip, dst_ip, proto, dst_port,
            acl_name, insert_seq, acl_type
        )

    elif vendor == "azure":
        return {
            "commands":  [
                "# Azure Firewall / NSG rule generation:",
                "# Use: az network nsg rule create --nsg-name <NSG> --name AUTO_RULE \\",
                f"#   --priority <N> --source-address-prefixes {src_ip} \\",
                f"#   --destination-address-prefixes {dst_ip} \\",
                f"#   --destination-port-ranges {dst_port or '*'} \\",
                f"#   --protocol {proto.title()} --access Allow --direction Inbound"
            ],
            "reasoning": ["Azure rules generated as CLI reference — apply via portal or Terraform"],
            "warnings":  ["Azure rules require priority assignment — verify no conflicts with existing rules"]
        }

    return {
        "commands":  [],
        "reasoning": [],
        "warnings":  [f"Unknown vendor '{vendor}' — no command generation available"]
    }
