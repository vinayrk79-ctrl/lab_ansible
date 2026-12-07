"""
report.py — Output Formatter (Human + JSON)
============================================
Formats the complete ACL feasibility report in either human-readable
or JSON format. Called by acl_engine.py at the end of every run.
"""

import json
import sys
from datetime import datetime, timezone
from typing import Optional


# ANSI colour codes (auto-disabled if not a TTY)
def _c(code: str) -> str:
    return code if sys.stdout.isatty() else ""

RESET  = _c("\033[0m")
BOLD   = _c("\033[1m")
GREEN  = _c("\033[92m")
RED    = _c("\033[91m")
YELLOW = _c("\033[93m")
CYAN   = _c("\033[96m")
WHITE  = _c("\033[97m")
GREY   = _c("\033[90m")
BLUE   = _c("\033[94m")
MAGENTA = _c("\033[95m")

PERMIT_ICON = f"{GREEN}✅ PERMIT{RESET}"
DENY_ICON   = f"{RED}❌ DENY{RESET}"
IMPL_ICON   = f"{RED}❌ IMPLICIT DENY{RESET}"
WARN_ICON   = f"{YELLOW}⚠{RESET}"
INFO_ICON   = f"{CYAN}ℹ{RESET}"


# =============================================================================
# HUMAN-READABLE REPORT
# =============================================================================

def print_human_report(
    request:        dict,
    path_result,              # PathResult from path_resolver (None for inbound)
    hop_results:    list,     # [HopCheckResult] from acl_walker per hop
    gaps:           list,     # [(hostname, vendor, gap_info)]
    generated:      dict,     # {hostname: generated_commands_dict} or {}
    mode:           str,      # "check", "dryrun", "implement"
    inbound_result  = None    # InboundPathResult (inbound flows only)
):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sep = f"{CYAN}{'═' * 66}{RESET}"
    div = f"{GREY}{'─' * 66}{RESET}"

    print(f"\n{sep}")
    print(f"{BOLD}{WHITE}  ACL FEASIBILITY REPORT  —  {now}{RESET}")
    print(sep)

    # ── Request summary ───────────────────────────────────────────────────
    direction_label = request.get("direction", "outbound").upper()
    dir_colour = BLUE if direction_label == "INBOUND" else CYAN
    proto_port = (
        f"{request['proto'].upper()}/{request['port']}"
        if request.get("port") not in (None, "any", "")
        else request["proto"].upper()
    )
    dc_label = f"  {GREY}[DC: {request.get('dc','ALL')}]{RESET}" if request.get("dc") else ""
    print(f"\n  {BOLD}Request:{RESET}  {request['src']} → {request['dst']}  {proto_port}  "
          f"{dir_colour}[{direction_label}]{RESET}{dc_label}")
    print()

    # ── INBOUND-specific section ──────────────────────────────────────────
    if inbound_result:
        _print_inbound_header(inbound_result, div, sep)
        # After inbound header: print the ACL check results then verdict
        print(f"  {BOLD}ACL CHECKS (Inbound):{RESET}")
        overall_blocked = False
        hop_idx = 0
        for hr in hop_results:
            # Match hop_result to the correct hop by hostname to prevent misalignment
            hop = None
            if hop_idx < len(inbound_result.hops):
                if inbound_result.hops[hop_idx].hostname == hr.hostname:
                    hop = inbound_result.hops[hop_idx]
                else:
                    # Search forward
                    for j in range(hop_idx + 1, len(inbound_result.hops)):
                        if inbound_result.hops[j].hostname == hr.hostname:
                            hop = inbound_result.hops[j]
                            hop_idx = j
                            break
            
            print(div)
            in_ifc  = f" | in: {BOLD}{hop.ingress_interface}{RESET}"  if hop and hop.ingress_interface else ""
            out_ifc = f" | out: {BOLD}{hop.egress_interface}{RESET}"   if hop and hop.egress_interface  else ""
            print(f"  {BOLD}HOP — {hr.hostname}{RESET}  [{hr.vendor.upper()}]{in_ifc}{out_ifc}")
            if hop and hop.source_files:
                print(f"    Captures: {', '.join(hop.source_files)} | routing cache age {hop.cache_age_hours}h")
            
            # If this is the entry device for an IPsec tunnel, print the crypto map and NAT exempt info
            if inbound_result.entry_method == "ipsec_tunnel" and hr.hostname == inbound_result.entry_device:
                c_map = inbound_result.tunnel_name or "unknown"
                c_seq = f" {inbound_result.tunnel_seq}" if inbound_result.tunnel_seq else ""
                c_acl = inbound_result.tunnel_acl or "unknown"
                print(f"    {YELLOW}[VPN]{RESET} Crypto Map: {BOLD}{c_map}{c_seq}{RESET}")
                print(f"    {YELLOW}[VPN]{RESET} Match ACL : {BOLD}{c_acl}{RESET}")
                
                # Check for NAT exempt note in inbound_result.notes
                for note in inbound_result.notes:
                    if "NAT Exempt" in note and hr.hostname in note:
                        # Extract just the description part
                        print(f"    {MAGENTA}[NAT]{RESET} {note}")

            _print_acl_check(hr.ingress_check, direction="IN",
                             interface=getattr(hr, 'ingress_interface', None))
            _print_acl_check(hr.egress_check,  direction="OUT",
                             interface=getattr(hr, 'egress_interface', None))
                             
            # Print hop notes for routing/VPN context only once per hop
            if hop and hop.notes and not getattr(hop, "_notes_printed", False):
                acl_ran = (hr.ingress_check is not None or hr.egress_check is not None)
                for note in hop.notes:
                    if "Could not match" in note and acl_ran:
                        continue
                    if any(kw in note for kw in ["SNAT", "DNAT", "NAT", "Translated", "Exempt"]):
                        print(f"    {MAGENTA}🔄 {note}{RESET}")
                    else:
                        print(f"    {note}")
                print()
                hop._notes_printed = True

            if hr.blocked:
                overall_blocked = True
                print(f"    {RED}→ FLOW IS BLOCKED AT THIS HOP{RESET}")
                print()
        _print_verdict(sep, overall_blocked, inbound_result, hop_results, generated, mode)
        return

    # ── PATH TRACE (outbound/internal) ────────────────────────────────────
    print(f"  {BOLD}PATH TRACE:{RESET}")


    if path_result.error and not path_result.hops:
        # No hops found at all
        print(f"    {RED}ERROR: {path_result.error}{RESET}")
        print()
        _print_verdict(sep, overall_blocked=True, path_result=path_result,
                       hop_results=hop_results, generated=generated, mode=mode)
        return

    # Print hop chain
    for i, hop in enumerate(path_result.hops, 1):
        age_str = _age_str(hop.cache_age_hours)
        if hop.via_tunnel:
            peer_str = f" to {hop.tunnel_peer}" if getattr(hop, 'tunnel_peer', None) else ""
            tunnel = f"  {YELLOW}[VPN TUNNEL{peer_str}]{RESET}"
        else:
            tunnel = ""
        arrow   = "→" if i < len(path_result.hops) else "✓"
        in_ifc  = f"  in:{BOLD}{hop.ingress_interface}{RESET}" if hop.ingress_interface else ""
        out_ifc = f"  out:{BOLD}{hop.egress_interface}{RESET}"  if hop.egress_interface  else ""
        print(
            f"    {arrow} Hop {i}:  {BOLD}{hop.hostname}{RESET}  "
            f"[{hop.vendor.upper()}]{in_ifc}{out_ifc}  "
            f"{GREY}cache: {hop.cache_age_hours}h ago {age_str}{RESET}{tunnel}"
        )

    # Path status notes
    if path_result.loop:
        print(f"\n    {YELLOW}⚠ Routing loop detected — both ASAs reference each other as next-hop.{RESET}")
        print(f"    {YELLOW}  This may indicate: asymmetric routing, stale cache, or a real loop.{RESET}")
        print(f"    {YELLOW}  Refresh cache and re-run, or verify routing on both devices.{RESET}")
    elif not path_result.complete:
        print(f"\n    {YELLOW}⚠ Path exits managed network — further hops not in warehouse cache.{RESET}")
    print()

    # ── Per-hop detail block ──────────────────────────────────────────────
    overall_blocked = False

    for i, hop in enumerate(path_result.hops):
        # Match hop_result by index to handle hairpin NAT (same hostname multiple times)
        hr = hop_results[i] if i < len(hop_results) else None

        print(div)
        # Header: device name + vendor + interfaces
        in_ifc  = f" | in: {BOLD}{hop.ingress_interface}{RESET}"  if hop.ingress_interface else ""
        out_ifc = f" | out: {BOLD}{hop.egress_interface}{RESET}"   if hop.egress_interface  else ""
        print(f"  {BOLD}HOP {i+1} — {hop.hostname}{RESET}  [{hop.vendor.upper()}]{in_ifc}{out_ifc}")
        if hop.source_files:
            print("    Captures: " + ", ".join(hop.source_files))
        print()

        # Notes from path resolver / interface resolver
        # Suppress "could not match" noise when ACL checks still ran OK
        acl_ran = (hr is not None and (hr.ingress_check is not None or hr.egress_check is not None))
        for note in hop.notes:
            # Only show interface-not-found warnings when no ACL check ran
            if "Could not match" in note and acl_ran:
                continue
            if any(kw in note for kw in ["SNAT", "DNAT", "NAT", "Translated", "Exempt"]):
                print(f"    {MAGENTA}🔄 {note}{RESET}")
            else:
                print(f"    {note}")
        if hop.notes and not acl_ran:
            print()

        if hr is None:
            print(f"    {GREY}(No ACL check result for this hop){RESET}")
            print()
            continue

        # ── Ingress check ─────────────────────────────────────────────────
        _print_acl_check(hr.ingress_check, direction="IN",
                         interface=hop.ingress_interface)

        # ── Egress check ──────────────────────────────────────────────────
        _print_acl_check(hr.egress_check,  direction="OUT",
                         interface=hop.egress_interface)

        # ── L2 Bypassed ───────────────────────────────────────────────────
        if getattr(hop, "l2_bypassed", False):
            print("    Same cached subnet; no routed ACL decision on this hop.")
            print()
            continue

        # ── FortiGate: no separate ACL, verdict from policy walk ──────────
        if hop.vendor == "fortigate" and hr.ingress_check is None and hr.egress_check is None:
            print(f"    {GREY}FortiGate: policy walk produced no result — "
                  f"check srcintf/dstintf resolution{RESET}")
            print()

        # ── No ACLs found at all ──────────────────────────────────────────
        if hr.ingress_check is None and hr.egress_check is None and hop.vendor == "asa":
            print(f"    {YELLOW}⚠ No access-group found on ingress or egress interface.{RESET}")
            print(f"    {GREY}  Check that running_config.txt was collected and that the{RESET}")
            print(f"    {GREY}  interface IP matches src/dst subnets in the ACL parser.{RESET}")
            print()

        if hr.blocked:
            overall_blocked = True
            print(f"    {RED}→ FLOW IS BLOCKED AT THIS HOP{RESET}")
            print()

    # ── Gap + proposed fix section ────────────────────────────────────────
    if gaps:
        print(div)
        print(f"  {BOLD}{RED}GAP ANALYSIS:{RESET}")
        for hostname, vendor, gap_info in gaps:
            acl  = gap_info.get("ingress_acl") or gap_info.get("egress_acl") or "N/A"
            ifc  = gap_info.get("ingress_interface") or gap_info.get("egress_interface") or "N/A"
            print(f"    Device:    {BOLD}{hostname}{RESET}")
            print(f"    Interface: {ifc}")
            print(f"    ACL:       {acl}")
        print()

    if generated and mode in ("dryrun", "implement"):
        print(div)
        print(f"  {BOLD}PROPOSED COMMANDS:{RESET}")
        for hostname, gen in generated.items():
            print(f"\n  — {hostname} —")
            for r in gen.get("reasoning", []):
                print(f"    {INFO_ICON} {r}")
            print()
            for cmd in gen.get("commands", []):
                colour = GREY if cmd.startswith("!") or cmd.startswith("#") else WHITE
                print(f"    {colour}{cmd}{RESET}")
            for w in gen.get("warnings", []):
                print(f"    {WARN_ICON} {w}")
        print()

    # ── Final verdict ─────────────────────────────────────────────────────
    _print_verdict(sep, overall_blocked, path_result, hop_results, generated, mode)


def _print_acl_check(check, direction: str, interface: Optional[str]):
    """Print one ingress or egress ACL check block."""
    if check is None:
        return

    ifc_label = f" ({interface})" if interface else ""
    acl_label = (
        f"{BOLD}{check.acl_name}{RESET}" if check.acl_name
        else f"{GREY}(no ACL bound — implicit permit){RESET}"
    )

    print(f"    [{direction}{ifc_label}]  access-group: {acl_label}")

    if check.verdict == "PERMIT":
        verdict_str = PERMIT_ICON
    elif check.verdict == "UNKNOWN":
        verdict_str = WARN_ICON + " insufficient evidence"
    elif check.verdict == "IMPLICIT_DENY":
        verdict_str = IMPL_ICON
    else:
        verdict_str = DENY_ICON

    print(f"    {verdict_str}", end="")

    if check.matched_rule:
        if check.line_num:
            print(f"  Line {check.line_num}", end="")
        if check.hitcnt:
            print(f"  [hitcnt={check.hitcnt}]", end="")
        print()
        
        if hasattr(check, "unexpanded_raw") and check.unexpanded_raw:
            print(f"      {GREY}Original: {check.unexpanded_raw}{RESET}")

        raw = check.matched_rule.get("raw", "")
        if raw:
            import textwrap
            # Collapse any internal newlines the parser may have kept
            flat = " ".join(raw.split())
            import re as _re
            flat = _re.sub(r'\s*\(hitcnt=\d+\)\s*0x[0-9a-f]+\s*$', '', flat).strip()
            wrapped = textwrap.fill(flat, width=100,
                                    initial_indent="      ",
                                    subsequent_indent="      ")
            print(f"{CYAN}{wrapped}{RESET}", end="")
    elif check.acl_name:
        print(f"  {GREY}(no matching ACE found){RESET}", end="")
    print()
    
    if getattr(check, "notes", None):
        for note in check.notes:
            print(f"      {GREY}ℹ {note}{RESET}")

    # Show shadowed/overlapping rules if any were found
    if hasattr(check, "shadowed_rules") and check.shadowed_rules:
        print(f"    {GREY}ℹ Overlapping/Shadowed matches found (these would allow/deny traffic if the above rule were removed):{RESET}")
        for s_rule in check.shadowed_rules:
            # Handle different rule structures based on vendor
            if "line" in s_rule:      # ASA
                line_str = f"Line {s_rule['line']}"
                raw = s_rule.get("raw", "")
            elif "seq" in s_rule:     # IOS
                line_str = f"Line {s_rule['seq']}"
                raw = s_rule.get("raw", "")
            elif "id" in s_rule:      # FortiGate
                line_str = f"Policy ID {s_rule['id']}"
                raw = s_rule.get("name", "")
            else:                     # Azure
                line_str = f"Priority {s_rule.get('priority', '?')}"
                raw = s_rule.get("name", "") or s_rule.get("rule", {}).get("name", "")

            action = s_rule.get("action", "unknown").upper()
            icon = "✅" if action in ("PERMIT", "ACCEPT", "ALLOW") else "❌"
            hit = f"[hitcnt={s_rule['hitcnt']}]" if "hitcnt" in s_rule else ""
            
            if s_rule.get("unexpanded_raw"):
                print(f"      {GREY}Original: {s_rule['unexpanded_raw']}{RESET}")

            if raw:
                import textwrap
                flat = " ".join(raw.split())
                import re as _re
                flat = _re.sub(r'\s*\(hitcnt=\d+\)\s*0x[0-9a-f]+\s*$', '', flat).strip()
                wrapped = textwrap.fill(flat, width=96,
                                        initial_indent="        ",
                                        subsequent_indent="        ")
                print(f"      {icon} {action}  {line_str}  {hit}\n{GREY}{wrapped}{RESET}")
            else:
                print(f"      {icon} {action}  {line_str}  {hit}")

    print()


def _print_inbound_header(ir, div, sep):
    """Print the inbound-specific header block: entry method, DNAT, notes."""
    print(f"  {BOLD}INBOUND PATH ANALYSIS:{RESET}")
    print()

    # Entry method
    entry_icons = {
        "ipsec_tunnel": f"{YELLOW}🔒 IPsec Tunnel{RESET}",
        "internet":     f"{CYAN}🌐 Internet{RESET}",
        "unknown":      f"{RED}❓ Unknown entry{RESET}"
    }
    entry_str = entry_icons.get(ir.entry_method, ir.entry_method)
    print(f"    Entry Method : {entry_str}")
    if ir.entry_device:
        print(f"    Entry Device : {BOLD}{ir.entry_device}{RESET}", end="")
        if ir.entry_iface:
            print(f"  (interface: {ir.entry_iface})", end="")
        print()
    if ir.tunnel_name:
        print(f"    Tunnel Name  : {ir.tunnel_name}")
    if ir.tunnel_peer:
        print(f"    Tunnel Peer  : {ir.tunnel_peer}")

    # DNAT
    print()
    if ir.nat_applied:
        nat = ir.nat_detail
        nat_name = nat.name if nat and nat.name else "N/A"
        print(f"    DNAT Applied : {YELLOW}{ir.dst_ip_public}{RESET} → {GREEN}{ir.dst_ip_internal}{RESET}")
        print(f"    NAT Rule     : {nat_name}")
    else:
        print(f"    DNAT         : {GREY}No DNAT mapping found — traffic uses {ir.dst_ip_public} directly{RESET}")

    # Internal destination
    print(f"    Internal dst : {BOLD}{ir.dst_ip_internal or ir.dst_ip_public}{RESET}")
    if ir.hops:
        print("    Forward path : " + " → ".join(hop.hostname for hop in ir.hops))
    print()

    if not ir.complete and ir.error:
        print(f"    {RED}⚠ {ir.error}{RESET}")
        print()

    for note in ir.notes:
        print(f"    {GREY}ℹ {note}{RESET}")
    print()


def path_verdict(path, results):
    if any(hr.blocked for hr in results):
        return "BLOCKED"
    if path and path.loop:
        return "LOOP_UNDETERMINED"
    if not path or not path.complete or not path.hops:
        return "UNKNOWN"
    checked = {hr.hostname for hr in results if hr.verdict == "PERMIT"}
    if not checked or any(hr.verdict == "UNKNOWN" for hr in results):
        return "UNKNOWN"
    if any(h.hostname not in checked for h in path.hops):
        return "UNKNOWN"
    return "PERMIT"


def _print_verdict(sep, overall_blocked, path_result, hop_results, generated, mode):
    print(sep)
    status = path_verdict(path_result, hop_results)
    messages = {"PERMIT": "PERMIT on the evaluated cached path",
                "BLOCKED": "BLOCKED by a modeled ACL or policy decision",
                "LOOP_UNDETERMINED": "Routing loop in cached path",
                "UNKNOWN": "UNKNOWN — incomplete route or ACL evidence"}
    verdict_line = f"  VERDICT: {messages[status]}"

    # Mode action note
    if mode == "dryrun":
        action_line = f"{YELLOW}  ACTION:  Dry-run only — no changes made{RESET}"
    elif mode == "implement" and generated:
        action_line = f"{GREEN}  ACTION:  Playbook written — review and run manually{RESET}"
    else:
        action_line = ""

    print(verdict_line)
    if action_line:
        print(action_line)
    print(sep)
    print()


def _age_str(hours: float) -> str:
    if hours > 24:
        return f"{RED}[STALE!]{RESET}"
    elif hours > 12:
        return f"{YELLOW}[aging]{RESET}"
    return f"{GREEN}[fresh]{RESET}"


# =============================================================================
# JSON REPORT
# =============================================================================

def build_json_report(
    request:        dict,
    path_result,
    hop_results:    list,
    gaps:           list,
    generated:      dict,
    mode:           str,
    inbound_result  = None
) -> str:
    """Build complete JSON report and return as string."""

    def walk_to_dict(wr) -> Optional[dict]:
        if wr is None:
            return None
        return {
            "verdict":      wr.verdict,
            "acl_name":     wr.acl_name,
            "direction":    wr.direction,
            "line_num":     wr.line_num,
            "hitcnt":       wr.hitcnt,
            "matched_rule": wr.matched_rule,
            "notes":        wr.notes
        }

    # Build inbound_summary if available
    inbound_summary = None
    if inbound_result:
        nat_detail = None
        if inbound_result.nat_detail:
            n = inbound_result.nat_detail
            nat_detail = {
                "nat_type":  n.nat_type,
                "device":    n.device,
                "extip":     n.extip,
                "intip":     n.intip,
                "name":      n.name
            }
        inbound_summary = {
            "entry_method":    inbound_result.entry_method,
            "entry_device":    inbound_result.entry_device,
            "entry_iface":     inbound_result.entry_iface,
            "tunnel_name":     inbound_result.tunnel_name,
            "tunnel_peer":     inbound_result.tunnel_peer,
            "nat_applied":     inbound_result.nat_applied,
            "nat_detail":      nat_detail,
            "dst_ip_public":   inbound_result.dst_ip_public,
            "dst_ip_internal": inbound_result.dst_ip_internal,
            "complete":        inbound_result.complete,
            "error":           inbound_result.error,
            "notes":           inbound_result.notes
        }

    path_result = path_result or inbound_result
    hops_list = []
    if path_result:
        hops_list = [
            {
                "hop":               i + 1,
                "hostname":          hop.hostname,
                "vendor":            hop.vendor,
                "site":              hop.site,
                "ingress_interface": hop.ingress_interface,
                "egress_interface":  hop.egress_interface,
                "next_hop_ip":       hop.next_hop_ip,
                "source_files":      hop.source_files,
                "cache_age_hours":   hop.cache_age_hours,
                "via_tunnel":        hop.via_tunnel,
                "notes":             hop.notes
            }
            for i, hop in enumerate(path_result.hops)
        ]

    report_d = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode":      mode,
        "request":   request,
        "inbound":   inbound_summary,
        "path":      hops_list,
        "path_complete": path_result.complete if path_result else None,
        "path_loop":     path_result.loop     if path_result else None,
        "path_error":    path_result.error    if path_result else None,
        "hop_results": [
            {
                "hostname":      hr.hostname,
                "vendor":        hr.vendor,
                "blocked":       hr.blocked,
                "verdict":       hr.verdict,
                "ingress_check": walk_to_dict(hr.ingress_check),
                "egress_check":  walk_to_dict(hr.egress_check)
            }
            for hr in hop_results
        ],
        "gaps": [{"hostname": h, "vendor": v, "gap_info": g} for h, v, g in gaps],
        "generated": generated if generated else {},
        "overall_verdict": path_verdict(path_result, hop_results)
    }

    return json.dumps(report_d, indent=2, default=str)


# =============================================================================
# DISPATCHER
# =============================================================================

def output_branches(fmt, branches):
    if len(branches) == 1:
        return output(fmt, **branches[0])
    states = [path_verdict(row["path_result"] or row.get("inbound_result"), row["hop_results"]) for row in branches]
    overall = states[0] if states and len(set(states)) == 1 else "MIXED" if states else "UNKNOWN"
    if fmt == "json":
        print(json.dumps({"overall_verdict": overall,
                          "branches": [json.loads(build_json_report(**row)) for row in branches]}, indent=2))
        return
    for index, row in enumerate(branches, 1):
        print(f"\nBranch {index}/{len(branches)} — {states[index - 1]}")
        output(fmt, **row)
    print("Cached path outcomes: " + overall + " (" + ", ".join(states) + ")")


def output(fmt: str, **kwargs):
    """Print report in the requested format (human or json)."""
    if fmt == "json":
        print(build_json_report(**kwargs))
    else:
        print_human_report(**kwargs)
