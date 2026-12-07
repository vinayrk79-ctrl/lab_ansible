"""
acl_engine.py — Main Orchestrator (Entry Point)
================================================
Orchestrates all four phases of the ACL feasibility + implementation engine:
  Phase 1: direction_detector — is traffic INBOUND, OUTBOUND, or INTERNAL?
  Phase 2: path_resolver   — which firewalls does traffic traverse?
  Phase 3: interface_resolver — ingress/egress interfaces + ACL names
  Phase 4: acl_walker      — walk ACEs, return PERMIT/DENY verdict
  Phase 5: rule_generator  — generate vendor-native CLI commands for gaps

Bidirectional traffic support:
  OUTBOUND (default): src is internal, dst is external.
              Trace from src firewall outward. Check SNAT, egress ACLs.
  INBOUND:  dst is internal, src is external.
              Detect entry method (VPN/internet), resolve DNAT,
              check inbound ACLs, then trace internal path.
  INTERNAL: Both src and dst are internal.
              Treat as outbound from src toward dst.

Usage (from lab_auto_hub.sh or directly):
  python3 acl_engine.py --src <ip> --dst <ip> --proto tcp --port 443 --mode check
  python3 acl_engine.py --src <ip> --dst <ip> --proto tcp --port 443 --mode dryrun
  python3 acl_engine.py --src <ip> --dst <ip> --proto tcp --port 443 --mode implement
  python3 acl_engine.py --src <ip> --dst <ip> --proto tcp --port 443 --mode check --format json

Modes:
  check:     Offline only. Reports PERMIT/DENY/IMPLICIT_DENY. No changes.
  dryrun:    Offline only. Also generates commands that WOULD fix gaps. No push.
  implement: Generates commands AND creates an Ansible playbook fragment for approval.
             Human must run the playbook separately.

Vault reading:
  All encrypted warehouse files are decrypted in-memory using the
  existing lab_vault_helper. Passwords are NEVER printed or logged.
"""

import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import argparse
import configparser
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional


# =============================================================================
# SELF-LOCATING PATH RESOLUTION (no hardcoded paths)
# =============================================================================

# acl_automation/ → global_scripts/ → ansible/
_THIS_DIR   = Path(__file__).resolve().parent
_SCRIPTS_DIR = _THIS_DIR.parent
_ANSIBLE_BASE = _SCRIPTS_DIR.parent

# Add acl_automation dir to path for sibling imports
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


# =============================================================================
# CONFIGURATION LOADER
# =============================================================================

def load_config() -> dict:
    """Load acl_automation.conf. Returns merged config dict."""
    conf_file = _THIS_DIR / "acl_automation.conf"
    cfg = configparser.ConfigParser()
    cfg.read(str(conf_file))

    def resolve_path(rel: str) -> Path:
        return (_ANSIBLE_BASE / rel).resolve()

    paths = dict(cfg["paths"]) if "paths" in cfg else {}
    defaults = dict(cfg["defaults"]) if "defaults" in cfg else {}

    return {
        "paths": {
            "warehouse_encrypted": resolve_path(paths.get("warehouse_encrypted", "data_warehouse/device_cache/encrypted")),
            "warehouse_running":   resolve_path(paths.get("warehouse_running",   "data_warehouse/running_configs/encrypted")),
            "vault_pass_file":     resolve_path(paths.get("vault_pass",     ".ansible_vault-pass")),
            "inventory_file":      resolve_path(paths.get("inventory_file",      "global_inventory/dc_inventory_tree.yaml")),
            "vault_helper_path":   resolve_path(paths.get("vault_helper_path",   "global_scripts")),
        },
        "defaults": {
            "cache_max_age_hours": float(defaults.get("cache_max_age_hours", 24)),
            "object_name_prefix":  defaults.get("object_name_prefix", "AUTO_NET"),
            "service_name_prefix": defaults.get("service_name_prefix", "AUTO_SVC"),
            "output_format":       defaults.get("output_format", "human"),
        }
    }


# =============================================================================
# VAULT READER (wraps lab_vault_helper — never prints password)
# =============================================================================

_vault_reader_cache = {}

def make_vault_reader(vault_helper_path: Path, vault_pass_file: Path):
    """
    Returns a function that reads and decrypts a vault-encrypted file.
    The vault password is loaded from file — NEVER printed or logged.
    """
    vh_str = str(vault_helper_path)
    if vh_str not in sys.path:
        sys.path.insert(0, vh_str)

    try:
        import lab_vault_helper
        def reader(file_path: str) -> str:
            try:
                return lab_vault_helper.read_vault_file(file_path)
            except Exception:
                # Fallback: try plain read (file may not be encrypted)
                try:
                    with open(file_path, "r", errors="replace") as f:
                        return f.read()
                except Exception:
                    return ""
        return reader
    except ImportError:
        # lab_vault_helper not available — plain reader fallback
        def plain_reader(file_path: str) -> str:
            try:
                with open(file_path, "r", errors="replace") as f:
                    return f.read()
            except Exception:
                return ""
        return plain_reader


# =============================================================================
# CACHE FILE LOADER
# =============================================================================

def load_device_file(hostname: str, filename: str, warehouse: Path, vault_reader) -> str:
    """Read one cache file for a device. Returns empty string if not found."""
    path = warehouse / hostname / filename
    if not path.exists():
        return ""
    return vault_reader(str(path))


def fortigate_policy_source(config, host, warehouse, reader):
    if config.strip():
        return config
    return "\n".join(load_device_file(host, name, warehouse, reader) or ""
                     for name in ("policy.txt", "objects.txt", "interfaces.txt", "nat.txt", "nat_cfg.txt"))


def get_cache_age_hours(hostname: str, filename: str, warehouse: Path) -> float:
    """Return age of a cache file in hours, or 999 if not found."""
    path = warehouse / hostname / filename
    if not path.exists():
        return 999.0
    return round((time.time() - path.stat().st_mtime) / 3600, 1)


# =============================================================================
# PORT ARGUMENT HELPER
# =============================================================================

def parse_port_arg(port_str: str) -> Optional[int]:
    """Parse port argument to int. Returns None for 'any'."""
    if not port_str or port_str.lower() == "any":
        return None
    try:
        return int(port_str)
    except ValueError:
        # Named port
        NAMED = {"https": 443, "http": 80, "ssh": 22, "telnet": 23,
                 "dns": 53, "smtp": 25, "rdp": 3389, "snmp": 161,
                 "ntp": 123, "ftp": 21, "bgp": 179, "ldap": 389}
        return NAMED.get(port_str.lower(), None)


# =============================================================================
# MAIN ENGINE RUNNER
# =============================================================================

def run(src: str, dst: str, proto: str = "tcp", port_str: str = "any",
        dc: str = "ALL", mode: str = "check", fmt: str = "human",
        request_override: dict = None, warehouse_override: Path = None, from_locator: bool = False):
    """Main engine: orchestrate all four phases."""
    import path_resolver      as pr
    import interface_resolver  as ir
    import acl_walker         as aw
    import object_catalog     as oc
    import rule_generator     as rg
    import report
    import direction_detector as dd

    cfg          = load_config()
    warehouse    = warehouse_override if warehouse_override else cfg["paths"]["warehouse_encrypted"]
    vault_reader = make_vault_reader(
        cfg["paths"]["vault_helper_path"],
        cfg["paths"]["vault_pass_file"]
    )

    dst_port = parse_port_arg(port_str)
    request  = {"src": src, "dst": dst, "proto": proto, "port": port_str,
                "dc": dc or "ALL"}

    # Show which DC is being searched
    if dc:
        print(f"\n  Searching DC: {dc.upper()} devices only")
    else:
        print("\n  Searching ALL DCs (no DC filter — may be slow)")

    # ─── PHASE 1: Build device map ────────────────────────────────────────
    device_map = pr.build_device_map(warehouse, vault_reader, site_filter=None if dc == "ALL" else dc)

    # ─── PHASE 1b: Detect traffic direction ──────────────────────────────
    direction_result = dd.detect_direction(src, dst, device_map)
    direction        = direction_result.direction
    src_class        = dd.classify_ip(src)
    dst_class        = dd.classify_ip(dst)

    print(f"\n  Traffic Direction: {direction.upper()}")
    for note in direction_result.notes:
        print(f"  {note}")

    # ─── VPN OVERRIDE CHECK ────────────────────────────────────────────────
    # Cisco ASA and FortiGate IPsec tunnels (or NAT Exempts) can override
    # the local routing table. If `src` mathematically matches a directly connected
    # subnet, but is actually the remote peer of an inbound IPsec tunnel, we must 
    # treat it as INBOUND from the VPN, overriding the `INTERNAL` classification.
    # Also check VPN pool ranges: remote-access VPN users get IPs from pools
    # that overlap with managed subnets, but should be treated as inbound.
    if direction in ["internal", "outbound"]:
        vpn_override = None
        override_dev = None
        override_type = None  # "tunnel" or "pool"

        # 1. Check if source IP is from a VPN pool on ANY device
        from path_resolver import ip_in_prefix, pool_contains
        for dev_hostname, dev_info in device_map.items():
            for iface_name, data in dev_info.get("interfaces", {}).items():
                if iface_name.startswith("pool_") and isinstance(data, dict) and (data.get("prefix") or data.get("pool_start_ip")):
                    if pool_contains(src, data):
                        pool_display = data.get("raw_name", iface_name)
                        vpn_override = {"tunnel_name": pool_display, "map_name": pool_display}
                        override_dev = dev_hostname
                        override_type = "pool"
                        break
            if vpn_override:
                break

        # 2. If not a pool, check IPsec tunnels on border/security devices
        if not vpn_override:
            # Do not override if the source is explicitly matched to a pool interface by direction_detector
            if direction_result.src_iface and direction_result.src_iface.startswith("pool_"):
                pass
            else:
                from ipsec_resolver import IPsecResolver
                ipsec = IPsecResolver(device_map, vault_reader, warehouse)
                
                # Look for a border device that terminates a VPN matching this traffic
                border_devs = [hostname for hostname in device_map if "-border" in hostname.lower() or "-sec" in hostname.lower()]
                if not border_devs:
                    border_devs = list(device_map.keys())
                
                for dev_hostname in border_devs:
                    vendor = device_map[dev_hostname]["vendor"]
                    # To check if it's an inbound VPN, the remote side is `src` and local is `dst`.
                    # IPsecResolver expects `dst_ip` as the target, so we pass `src` into it.
                    tunnel = ipsec.resolve_ipsec(dev_hostname, vendor, None, dst, src)
                    if tunnel:
                        vpn_override = tunnel
                        override_dev = dev_hostname
                        override_type = "tunnel"
                        break
                    
        if vpn_override:
            tunnel_name = vpn_override.get('tunnel_name', vpn_override.get('map_name', 'unknown'))
            label = "VPN pool" if override_type == "pool" else "IPsec tunnel"
            print(f"\n  [!] VPN OVERRIDE DETECTED: Source {src} matched connected subnet, but is covered by {label} '{tunnel_name}' on {override_dev}.")
            print(f"      Overriding direction from {direction.upper()} to INBOUND.")
            direction = "inbound"
            direction_result.direction = "inbound"
            direction_result.src_is_internal = False
            direction_result.notes.append(
                f"Source {src} matched connected subnet, but was overridden by inbound {label} '{tunnel_name}'."
            )

    # ─── INBOUND PATH: src is external, dst is internal ──────────────────
    if direction == "inbound":
        return _run_inbound(
            src=src, dst=dst, proto=proto, dst_port=dst_port,
            device_map=device_map, vault_reader=vault_reader,
            warehouse=warehouse, mode=mode, fmt=fmt,
            request=request, direction_result=direction_result
        )

    # ─── OUTBOUND / INTERNAL PATH (original logic) ───────────────────────
    # Add direction context to request for report
    request["direction"]  = direction
    request["src_class"]  = src_class
    request["dst_class"]  = dst_class

    # ─── PHASE 2: Resolve outbound/internal path ──────────────────────────
    from nat_resolver import NATResolver
    nat_resolver = NATResolver()
    try:
        nat_resolver.build_nat_table(device_map, vault_reader, warehouse)
    except Exception as e:
        print(f"  [WARNING] NAT table build failed: {e}")

    src_devices = pr.find_device_for_ip(src, device_map, dst_ip=dst, return_all=True)
    if not src_devices:
        print(f"  ❌ Could not find any device owning source IP {src}.")
        return

    src_devices = sorted(set(src_devices))
    
    start_device = None
    if len(src_devices) > 1:
        # Ask the locator core which gateway really faces the source (ARP +
        # transit-aware routing walk); offer it as the default choice.
        recommended = None
        if getattr(pr, 'locator_core', None) is not None:
            # firewall that really faces the source (ARP first, then path distance); owner as fallback
            hit = pr.locator_core.owner_in_device_map(src, device_map, min_confidence=60,
                                                      connected_only=False, facing_firewall=True) \
                or pr.locator_core.owner_in_device_map(src, device_map, min_confidence=60,
                                                       connected_only=False)
            if hit:
                fleet = pr.locator_core.get_fleet()
                group = fleet.ha_members.get(fleet.ha_of.get(hit['host'], hit['host']), [hit['host']])
                recommended = next((d for d in src_devices if d in group), None)
                rec_conf = hit['confidence']
                rec_why = f"{hit['verdict']} via {hit['iface']}" + \
                    (f", {hit['facing_basis']}-confirmed" if hit.get('facing_basis') else "")
                if hit.get('also_facing'):
                    print(f"\n  [!] Locator: {', '.join(hit['also_facing'])} face {src} equally well as "
                          f"{hit['host']} — no ARP/route evidence separates them.")

        print(f"\n  [?] Source IP {src} is reachable via multiple distinct gateways (Transit/Shared VLAN).")
        print("      Select which gateway to trace the flow from:")
        for i, dev in enumerate(src_devices, 1):
            tag = f"   ★ recommended by IP locator ({rec_why}, {rec_conf}%)" if dev == recommended else ""
            print(f"      {i}) {dev}{tag}")
        print(f"      {len(src_devices) + 1}) Evaluate ALL gateways")

        default_hint = f", Enter={src_devices.index(recommended) + 1}" if recommended else ""
        if from_locator:
            if recommended:
                print(f"  [AUTO] Selecting recommended gateway due to --from-locator: {recommended}")
                start_device = recommended
            else:
                print(f"  [AUTO] Evaluating ALL gateways due to --from-locator")
                start_device = None
        else:
            choice = input(f"  Select gateway [1-{len(src_devices)+1}{default_hint}]: ").strip()
            if not choice and recommended:
                start_device = recommended
            elif choice.isdigit() and 1 <= int(choice) <= len(src_devices):
                start_device = src_devices[int(choice)-1]
            else:
                start_device = None

    path_results = pr.resolve_path(
        src, dst, device_map, 
        vault_reader=vault_reader, 
        warehouse_dir=warehouse, 
        nat_resolver=nat_resolver,
        start_device=start_device
    )

    if not path_results:
        # Should not happen since we return at least one failed PathResult if no entry
        return

    from copy import deepcopy
    branch_reports = []

    # For ECMP, we evaluate ACLs on all paths
    for candidate in path_results:
        path_result = deepcopy(candidate)  # Interface resolution annotates hops per branch.

        if not path_result.hops:
            branch_reports.append(dict(request=request, path_result=path_result,
                                       hop_results=[], gaps=[], generated={}, mode=mode))
            continue
        # ─── PHASE 2 + 3: Per-hop interface resolution + ACL walk ────────────
        hop_results = []
        gaps        = []

        current_src = src
        current_dst = dst
        for hop in path_result.hops:
            hostname = hop.hostname
            lookup_hostname = hostname.replace("🛑[EDGE] ", "")
            vendor   = hop.vendor

            # Load configuration caches
            running_config = load_device_file(lookup_hostname, "running_config.txt", warehouse, vault_reader)
            if not running_config:
                import glob
                base_dw = warehouse.parent.parent
                cfg_matches = glob.glob(str(base_dw / "running_configs" / "encrypted" / "*" / "firewalls" / f"{lookup_hostname}.cfg"))
                if not cfg_matches:
                    cfg_matches = glob.glob(str(base_dw / "running_configs" / "encrypted" / "*" / "routers" / f"{lookup_hostname}.cfg"))
                if cfg_matches:
                    running_config = vault_reader(cfg_matches[0]) or ""
            
            acl_state_text = load_device_file(lookup_hostname, "acl_state.txt",      warehouse, vault_reader)

            hop_result = aw.HopCheckResult(hostname=hostname, vendor=vendor)
            hop_results.append(hop_result)

            if getattr(hop, "l2_bypassed", False):
                continue
                
            # --- EVALUATION TUPLE (Blueprint 2.6) ---
            # ASA, FortiGate, Azure evaluate policies against the POST-DNAT destination.
            # IOS is direction-dependent so we use pre-DNAT for inbound ACLs.
            eval_src = current_src
            eval_dst = current_dst
            if vendor in ("asa", "fortigate", "azure", "junos"):
                if getattr(hop, "translated_dst_ip", None):
                    eval_dst = hop.translated_dst_ip

            if vendor == "asa":
                res = ir.resolve_asa(eval_src, eval_dst, running_config,
                                     ingress_hint=hop.ingress_interface,
                                     egress_hint=hop.egress_interface)
                hop.ingress_interface = res.get("ingress_interface") or hop.ingress_interface
                hop.egress_interface  = res.get("egress_interface") or hop.egress_interface
                hop.notes.extend(res.get("notes", []))

                # Ingress ACL check
                if res.get("ingress_acl"):
                    hop_result.ingress_check = aw.walk_asa(
                        acl_state_text, res["ingress_acl"],
                        eval_src, eval_dst, proto, dst_port, direction="in",
                        running_config=running_config
                    )

                # Global rules follow interface rules in the ASA inbound lookup.
                if res.get("global_acl"):
                    global_check = aw.walk_asa(
                        acl_state_text, res["global_acl"],
                        eval_src, eval_dst, proto, dst_port, direction="in",
                        running_config=running_config
                    )
                    hop_result.ingress_check = aw.asa_inbound_result(hop_result.ingress_check, global_check)

                if not res.get("ingress_acl") and not res.get("global_acl") and running_config and hop.ingress_interface and hop.egress_interface:
                    # No inbound ACL applied. Check default ASA behaviors based on security levels
                    sec_in = res.get("ingress_sec_level", 0)
                    sec_out = res.get("egress_sec_level", 0)
                    is_vpn_pool = hop.ingress_interface and hop.ingress_interface.startswith("pool_")
                    is_l2l_vpn = hop.ingress_interface and hop.ingress_interface.startswith("IPsec Tunnel")
                    
                    if is_vpn_pool or is_l2l_vpn:
                        verdict = "UNKNOWN"
                        note = "VPN ingress filtering was not evaluated on this branch"
                    elif any(iface not in res["iface_map"] for iface in (hop.ingress_interface, hop.egress_interface)):
                        verdict = "UNKNOWN"
                        note = "Interface security levels unavailable in the captured configuration"
                    elif hop.ingress_interface and hop.egress_interface and hop.ingress_interface.lower() == hop.egress_interface.lower():
                        if res.get("same_security_intra"):
                            verdict = "PERMIT"
                            note = "No inbound ACL — traffic permitted by 'same-security-traffic permit intra-interface'"
                        else:
                            verdict = "IMPLICIT_DENY"
                            note = "No inbound ACL — traffic implicitly denied (intra-interface hairpin requires 'same-security-traffic permit intra-interface')"
                    elif sec_in == sec_out:
                        if res.get("same_security_inter"):
                            verdict = "PERMIT"
                            note = "No inbound ACL — traffic permitted by 'same-security-traffic permit inter-interface'"
                        else:
                            verdict = "IMPLICIT_DENY"
                            note = "No inbound ACL — traffic implicitly denied between equal security levels (requires 'same-security-traffic permit inter-interface')"
                    elif sec_in > sec_out:
                        verdict = "PERMIT"
                        note = f"No inbound ACL — traffic implicitly permitted from higher security level ({sec_in}) to lower ({sec_out})"
                    else:
                        verdict = "IMPLICIT_DENY"
                        note = f"No inbound ACL — traffic implicitly denied from lower security level ({sec_in}) to higher ({sec_out})"
                    
                    hop_result.ingress_check = aw.WalkResult(
                        verdict=verdict,
                        acl_name="<implicit>",
                        direction="in"
                    )
                    hop_result.ingress_check.notes.append(note)

                # Egress ACL check (if one exists)
                if res.get("egress_acl"):
                    hop_result.egress_check = aw.walk_asa(
                        acl_state_text, res["egress_acl"],
                        current_src, current_dst, proto, dst_port, direction="out",
                        running_config=running_config
                    )

                if hop_result.blocked:
                    gaps.append((hostname, vendor, res))

            elif vendor == "fortigate":
                combined_config = fortigate_policy_source(running_config, lookup_hostname, warehouse, vault_reader)

                # Load routing table for accurate egress interface resolution
                routing_state_text = ""
                route_file = warehouse / lookup_hostname / "routing_state.txt"
                if route_file.exists():
                    routing_state_text = vault_reader(str(route_file)) or ""

                res = ir.resolve_fortigate(current_src, current_dst, combined_config,
                                           ingress_hint=hop.ingress_interface,
                                           egress_hint=hop.egress_interface,
                                           routing_state_text=routing_state_text)
                hop.ingress_interface = res.get("ingress_interface") or hop.ingress_interface
                hop.egress_interface  = res.get("egress_interface") or hop.egress_interface
                hop.notes.extend(res.get("notes", []))

                addr_cat = {}
                serv_cat = {}
                try:
                    import vendors.fortigate_parser as fgt_p
                    addr_cat = fgt_p.parse_address_catalog(combined_config)
                    serv_cat = fgt_p.parse_service_catalog(combined_config)
                    
                    # Inject VIPs into the address catalog so policy matching can resolve VIP names
                    all_vips = fgt_p.parse_vips(combined_config)
                    for vip in all_vips:
                        addr_cat["objects"][vip["name"]] = {
                            "type": "ipmask",
                            "subnet": vip["extip"].split("-")[0] + "/32" if vip["extip"] else "0.0.0.0/0"
                        }
                    all_vip_groups = fgt_p.parse_vip_groups(combined_config)
                    for grp_name, members in all_vip_groups.items():
                        addr_cat["groups"][grp_name] = {"members": members}
                except Exception:
                    pass

                hop_result.ingress_check = aw.walk_fortigate(
                    res.get("candidate_policies", []),
                    addr_cat, serv_cat,
                    eval_src, eval_dst, proto, dst_port
                )
                if hop_result.blocked:
                    gaps.append((hostname, vendor, res))

            elif vendor == "ios":
                # Load routing table for directly-connected egress resolution
                ios_routing_text = ""
                ios_route_file = warehouse / lookup_hostname / "routing_state.txt"
                if ios_route_file.exists():
                    ios_routing_text = vault_reader(str(ios_route_file)) or ""

                res = ir.resolve_ios(current_src, current_dst, running_config,
                                     ingress_hint=hop.ingress_interface,
                                     egress_hint=hop.egress_interface,
                                     routing_state_text=ios_routing_text or None)

                hop.ingress_interface = res.get("ingress_interface") or hop.ingress_interface
                hop.egress_interface  = res.get("egress_interface") or hop.egress_interface
                hop.notes.extend(res.get("notes", []))

                if res.get("ingress_acl"):
                    hop_result.ingress_check = aw.walk_ios(
                        running_config, res["ingress_acl"],
                        current_src, current_dst, proto, dst_port, direction="in"
                    )
                if res.get("egress_acl"):
                    hop_result.egress_check = aw.walk_ios(
                        running_config, res["egress_acl"],
                        current_src, current_dst, proto, dst_port, direction="out"
                    )

                if hop_result.blocked:
                    res["running_config"] = running_config
                    gaps.append((hostname, vendor, res))

            elif vendor == "azure":
                routing_cache = load_device_file(hostname, "routing_state.txt", warehouse, vault_reader)
                nsg_cache     = load_device_file(hostname, "nsg_rules.json",    warehouse, vault_reader)
                res = ir.resolve_azure(current_dst, routing_cache, nsg_cache)
                hop.notes.extend(res.get("notes", []))

                if res.get("goes_thru_fw"):
                    fw_rules_cache = load_device_file(hostname, "fw_network_rules.json", warehouse, vault_reader)
                    import vendors.azure_parser as az_p
                    collections    = az_p.parse_azure_fw_network_rules(fw_rules_cache)
                    hop_result.ingress_check = aw.walk_azure_firewall(
                        collections, eval_src, eval_dst, proto, dst_port
                    )

                if res.get("nsg_inbound"):
                    hop_result.ingress_check = aw.walk_azure_nsg(
                        res["nsg_inbound"], eval_src, eval_dst, proto, dst_port, "Inbound"
                    )

                if hop_result.blocked:
                    gaps.append((hostname, vendor, res))

            # If NAT happened, update current_src / current_dst for the next hop
            if getattr(hop, "translated_src_ip", None):
                current_src = hop.translated_src_ip
            if getattr(hop, "translated_dst_ip", None):
                current_dst = hop.translated_dst_ip

        # ─── PHASE 4: Generate fix commands (dryrun / implement) ─────────────
        # NOTE: Neither dryrun nor implement touches any live device.
        #   dryrun:     prints proposed commands on screen only.
        #   implement:  ALSO writes a .yml playbook file that the human
        #               must review and manually run with ansible-playbook.
        #               The engine itself NEVER pushes anything.
        generated = {}
        if mode in ("dryrun", "implement") and gaps:
            for hostname, vendor, gap_info in gaps:
                running_config = load_device_file(hostname, "running_config.txt", warehouse, vault_reader)
                acl_state_text = load_device_file(hostname, "acl_state.txt",      warehouse, vault_reader)

                if vendor == "asa":
                    catalog = oc.build_asa_catalog(running_config)
                elif vendor == "fortigate":
                    catalog = oc.build_fortigate_catalog(running_config)
                else:
                    catalog = {}

                gen = rg.generate(
                    vendor=vendor, gap_info=gap_info,
                    src_ip=src, dst_ip=dst, proto=proto, dst_port=dst_port,
                    catalog=catalog, acl_state_text=acl_state_text
                )
                generated[hostname] = gen

                # implement mode: write a playbook file for HUMAN REVIEW ONLY.
                # Nothing is pushed automatically. Human runs the file manually.
                if mode == "implement":
                    _write_implement_fragment(hostname, vendor, gen, cfg)

        # ─── OUTPUT REPORT ────────────────────────────────────────────────────
        branch_reports.append(dict(request=request, path_result=path_result, hop_results=hop_results,
                                   gaps=gaps, generated=generated, mode=mode))
    report.output_branches(fmt, branch_reports)


# =============================================================================
# INBOUND ENGINE RUNNER
# =============================================================================

def _run_inbound(src, dst, proto, dst_port, device_map, vault_reader,
                 warehouse, mode, fmt, request, direction_result):
    """
    Handle inbound traffic: external src, internal dst.
    Uses InboundResolver for entry detection + DNAT + internal trace.
    """
    import report
    from inbound_resolver import InboundResolver
    from nat_resolver import NATResolver

    request["direction"] = "inbound"

    # Build NAT table across all devices
    nat_resolver = NATResolver()
    try:
        nat_resolver.build_nat_table(device_map, vault_reader, warehouse)
    except Exception as e:
        print(f"  [WARNING] NAT table build failed: {e}")

    # Run inbound resolver
    resolver = InboundResolver(
        device_map    = device_map,
        vault_reader  = vault_reader,
        warehouse_dir = warehouse,
        nat_resolver  = nat_resolver
    )
    inbound_result = resolver.resolve(
        src_ip        = src,
        dst_ip_public = dst,
        proto         = proto,
        dst_port      = dst_port,
        destination_owner = getattr(direction_result, "dst_owner", None)
    )

    report.output_branches(fmt, [
        dict(request=request, path_result=None, hop_results=branch.acl_results, gaps=[],
             generated={}, mode=mode, inbound_result=branch)
        for branch in [inbound_result, *inbound_result.alternatives]
    ])


# =============================================================================
# SINGLE-HOP ACL CHECK (called by InboundResolver)
# =============================================================================

def check_single_hop_acl(hop, src_ip: str, dst_ip: str, proto: str,
                          dst_port, src_port, vault_reader, warehouse_dir):
    """
    Perform the ACL/policy walk for a single FirewallHop.
    Returns a HopCheckResult or None if no ACL data available.

    This is a standalone function so InboundResolver can call back into
    the same ACL walk logic without duplicating code.
    """
    import interface_resolver as ir
    import acl_walker as aw

    hostname = hop.hostname
    vendor   = hop.vendor
    warehouse = Path(warehouse_dir)

    running_config = ""
    acl_state_text = ""
    try:
        cfg_path = warehouse / hostname / "running_config.txt"
        if cfg_path.exists():
            running_config = vault_reader(str(cfg_path))
        if not running_config:
            import glob
            base_dw = warehouse.parent.parent
            cfg_matches = glob.glob(str(base_dw / "running_configs" / "encrypted" / "*" / "firewalls" / f"{hostname}.cfg"))
            if not cfg_matches:
                cfg_matches = glob.glob(str(base_dw / "running_configs" / "encrypted" / "*" / "routers" / f"{hostname}.cfg"))
            if cfg_matches:
                running_config = vault_reader(cfg_matches[0]) or ""
        acl_path = warehouse / hostname / "acl_state.txt"
        if acl_path.exists():
            acl_state_text = vault_reader(str(acl_path))
    except Exception:
        pass

    hop_result = aw.HopCheckResult(hostname=hostname, vendor=vendor)

    if vendor == "asa":
        res = ir.resolve_asa(src_ip, dst_ip, running_config,
                             ingress_hint=hop.ingress_interface,
                             egress_hint=hop.egress_interface)
        in_sec = res.get("ingress_sec_level", 0)
        out_sec = res.get("egress_sec_level", 0)
        same_sec_inter = res.get("same_security_inter", False)
        
        if res.get("ingress_acl"):
            hop_result.ingress_check = aw.walk_asa(
                acl_state_text, res["ingress_acl"],
                src_ip, dst_ip, proto, dst_port, direction="in",
                running_config=running_config
            )

        # Global rules follow interface rules in the ASA inbound lookup.
        if res.get("global_acl"):
            global_check = aw.walk_asa(
                acl_state_text, res["global_acl"],
                src_ip, dst_ip, proto, dst_port, direction="in",
                running_config=running_config
            )
            hop_result.ingress_check = aw.asa_inbound_result(hop_result.ingress_check, global_check)

        if not res.get("ingress_acl") and not res.get("global_acl") and running_config and res.get("ingress_interface") and res.get("egress_interface"):
            # No ingress ACL applied, ASA falls back to security level check
            if any(res[name] not in res["iface_map"] for name in ("ingress_interface", "egress_interface")):
                hop_result.ingress_check = aw.WalkResult(verdict="UNKNOWN", acl_name="implicit-security-level",
                                                         notes=["Interface security levels unavailable"])
            elif (res["ingress_interface"] == res["egress_interface"] and res["same_security_intra"]
                  or res["ingress_interface"] != res["egress_interface"] and
                  (in_sec > out_sec or in_sec == out_sec and same_sec_inter)):
                hop_result.ingress_check = aw.WalkResult(
                    verdict="PERMIT",
                    notes=[f"Implicit permit (sec-level {in_sec} → {out_sec})"],
                    acl_name="implicit-security-level",
                    direction="in"
                )
            else:
                hop_result.ingress_check = aw.WalkResult(
                    verdict="IMPLICIT_DENY",
                    notes=[f"Implicit deny (sec-level {in_sec} → {out_sec})"],
                    acl_name="implicit-security-level",
                    direction="in"
                )

        if res.get("egress_acl"):
            hop_result.egress_check = aw.walk_asa(
                acl_state_text, res["egress_acl"],
                src_ip, dst_ip, proto, dst_port, direction="out",
                running_config=running_config
            )

    elif vendor == "fortigate":
        combined_config = fortigate_policy_source(running_config, hostname, warehouse, vault_reader)

        # Load routing table separately for accurate egress interface resolution
        routing_state_text = ""
        route_file = warehouse / hostname / "routing_state.txt"
        if route_file.exists():
            routing_state_text = vault_reader(str(route_file)) or ""

        res = ir.resolve_fortigate(src_ip, dst_ip, combined_config,
                                   ingress_hint=hop.ingress_interface,
                                   egress_hint=hop.egress_interface,
                                   routing_state_text=routing_state_text)
        addr_cat = {}
        serv_cat = {}
        try:
            import vendors.fortigate_parser as fgt_p
            addr_cat = fgt_p.parse_address_catalog(combined_config)
            serv_cat = fgt_p.parse_service_catalog(combined_config)
            
            all_vips = fgt_p.parse_vips(combined_config)
            for vip in all_vips:
                addr_cat["objects"][vip["name"]] = {
                    "type": "ipmask",
                    "subnet": vip["extip"].split("-")[0] + "/32" if vip["extip"] else "0.0.0.0/0"
                }
            all_vip_groups = fgt_p.parse_vip_groups(combined_config)
            for grp_name, members in all_vip_groups.items():
                addr_cat["groups"][grp_name] = {"members": members}
        except Exception as e:
            print(f"DEBUG: Exception building FortiGate catalogs: {e}")
            pass
        
        hop_result.ingress_check = aw.walk_fortigate(
            res.get("candidate_policies", []),
            addr_cat, serv_cat, src_ip, dst_ip, proto, dst_port
        )



    elif vendor == "ios":
        # Load routing table for directly-connected egress resolution
        ios_routing_text = ""
        ios_route_file = warehouse / hostname / "routing_state.txt"
        if ios_route_file.exists():
            ios_routing_text = vault_reader(str(ios_route_file)) or ""

        res = ir.resolve_ios(src_ip, dst_ip, running_config,
                             ingress_hint=hop.ingress_interface,
                             egress_hint=hop.egress_interface,
                             routing_state_text=ios_routing_text or None)
        if res.get("ingress_acl"):
            hop_result.ingress_check = aw.walk_ios(
                running_config, res["ingress_acl"],
                src_ip, dst_ip, proto, dst_port, direction="in"
            )
        if res.get("egress_acl"):
            hop_result.egress_check = aw.walk_ios(
                running_config, res["egress_acl"],
                src_ip, dst_ip, proto, dst_port, direction="out"
            )

    return hop_result


# =============================================================================
# IMPLEMENT MODE: Write playbook fragment
# =============================================================================

def _write_implement_fragment(hostname: str, vendor: str, gen: dict, cfg: dict):
    """
    Write generated commands to a YAML playbook fragment.
    The human must explicitly run the playbook to push changes.
    """
    out_dir = _THIS_DIR / "playbooks" / "generated"
    out_dir.mkdir(parents=True, exist_ok=True)

    ts    = time.strftime("%Y%m%d_%H%M%S")
    fname = out_dir / f"acl_implement_{hostname}_{ts}_{time.time_ns()}.yml"

    commands = gen.get("commands", [])
    # Filter out comment lines for the actual task
    real_cmds = [c for c in commands if not c.startswith("!") and not c.startswith("#")]

    lines = [
        f"# AUTO-GENERATED by acl_engine.py — {ts}",
        f"# Device: {hostname}  Vendor: {vendor}",
        f"# Review carefully before running.",
        f"# Run with: ansible-playbook {fname.name} -i global_inventory/dc_inventory_tree.yaml",
        "",
        "- name: Apply ACL rule",
        f"  hosts: {hostname}",
        "  gather_facts: no",
        "  tasks:",
        "    - name: Push generated commands",
        "      ansible.netcommon.cli_command:",
        "        command: \"{{ item }}\"",
        "      loop:",
    ]
    for cmd in real_cmds:
        lines.append(f"        - \"{cmd.replace(chr(34), chr(39))}\"")

    with open(str(fname), "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"\n  📄 Playbook written: {fname}")
    print(f"  Run: ansible-playbook global_scripts/option_8_acl_automation/playbooks/generated/{fname.name}")
    print(f"       -i global_inventory/dc_inventory_tree.yaml\n")


# =============================================================================
# CLI ENTRY POINT
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="ACL Feasibility + Implementation Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 acl_engine.py --src 198.19.5.20 --dst 198.19.6.100 --proto tcp --port 443 --mode check
  python3 acl_engine.py --src 198.19.5.20 --dst 198.19.6.100 --proto tcp --port 443 --mode dryrun
  python3 acl_engine.py --src 198.19.5.20 --dst 198.19.6.100 --proto tcp --port 443 --mode dryrun --format json
        """
    )
    parser.add_argument("--src",       required=True,  help="Source IP or subnet (e.g. 198.19.5.20 or 198.19.7.0/24)")
    parser.add_argument("--dst",       required=True,  help="Destination IP or subnet")
    parser.add_argument("--proto",     default="tcp",  help="Protocol: tcp|udp|icmp|ip (default: tcp)")
    parser.add_argument("--port",      default="any",  help="Destination port: 443|any|dns|https (default: any)")
    parser.add_argument("--dc",        default=None,
                        choices=["LAB_E", "LAB_B", "LAB_C", "LAB_D", "LAB_A", None],
                        help="Data centre scope: LAB_E|LAB_B|LAB_C|LAB_D|LAB_A (PAX is part of LAB_A). Default: all DCs")
    parser.add_argument("--from-locator", action="store_true", help="Run from IP locator (skips interactive prompts)")
    parser.add_argument("--mode",      default="check",
                        choices=["check", "dryrun", "implement"],
                        help="check=offline only, dryrun=show fix, implement=write playbook")
    parser.add_argument("--format",    default="human", choices=["human", "json"],
                        help="Output format (default: human)")
    parser.add_argument("--warehouse", default=None,
                        help="Override warehouse path (default: from acl_automation.conf)")

    args = parser.parse_args()

    # Warehouse override (for testing)
    if args.warehouse:
        cfg = load_config()
        cfg["paths"]["warehouse_encrypted"] = Path(args.warehouse)

    if args.dc is None:
        print("\n  [INFO] Global search requested. Searching each Data Centre independently to prevent cross-site contamination...")
        for site in ["LAB_E", "LAB_B", "LAB_C", "LAB_D", "LAB_A"]:
            print(f"\n\n==================================================================")
            print(f"  EVALUATING DATA CENTRE: {site}")
            print(f"==================================================================")
            try:
                run(
                    src=args.src,
                    dst=args.dst,
                    proto=args.proto.lower(),
                    port_str=args.port,
                    mode=args.mode,
                    fmt=args.format,
                    dc=site,
                    warehouse_override=Path(args.warehouse) if args.warehouse else None,
                    from_locator=args.from_locator
                )
            except Exception as e:
                print(f"  [!] Error processing DC {site}: {e}")
    else:
        run(
            src=args.src,
            dst=args.dst,
            proto=args.proto.lower(),
            port_str=args.port,
            mode=args.mode,
            fmt=args.format,
            dc=args.dc,
            warehouse_override=Path(args.warehouse) if args.warehouse else None,
            from_locator=args.from_locator
        )


if __name__ == "__main__":
    main()
