"""Compare configuration, routing and health evidence from two archive generations."""
from collections import Counter
from datetime import datetime
import ipaddress
import json
import re

from config_diff import DYNAMIC, OTHER, ROUTE, compare_config, report_heading


def record_delta(before, after):
    """Compare record content and multiplicity without relying on display order."""
    baseline, current = Counter(before), Counter(after)
    if baseline == current:
        return []
    removed = sorted((baseline - current).elements())
    added = sorted((current - baseline).elements())
    return ["--- baseline", "+++ current", *("-" + row for row in removed), *("+" + row for row in added)]


def comparable_health(old, new):
    try:
        times = [datetime.fromisoformat(row["collected_at"].replace("Z", "+00:00")) for row in (old, new)]
        return times[1] > times[0]
    except (KeyError, ValueError, TypeError):
        return False


def health_changes(old, new):
    details = []
    a, b = old["fields"], new["fields"]
    for field in ("serial", "model", "os_version", "ha_role", "reload_reason"):
        if a.get(field) is not None and b.get(field) is not None and a[field] != b[field]:
            details.append(f"{field}: {a[field]} → {b[field]}")
    uptimes = [f.get("uptime_seconds") for f in (a, b)]
    if all(isinstance(v, (int, float)) and v >= 0 for v in uptimes):
        if uptimes[1] < uptimes[0]:
            details.append(f"Possible reboot or HA member change: reported uptime fell from {uptimes[0]}s to {uptimes[1]}s")
        else:
            elapsed = (datetime.fromisoformat(new["collected_at"]) - datetime.fromisoformat(old["collected_at"])).total_seconds()
            reported = str(b.get("uptime_reported") or "").lower()
            precision = 86400
            for pattern, seconds in ((r"seconds?|\d+s\b|\d+:\d+:\d+", 1), (r"minutes?|\d+m\b|\d+:\d+", 60),
                                     (r"hours?|\d+h\b", 3600), (r"days?|\d+d\b", 86400),
                                     (r"weeks?|\d+w\b", 604800), (r"years?", 31536000)):
                if re.search(pattern, reported):
                    precision = seconds
                    break
            if uptimes[1] + precision < elapsed:
                details.append("Possible reboot or HA member change: current uptime is shorter than the capture interval")
    else:
        details.append("Reboot comparison unavailable: uptime missing")
    states = [{r["id"]: (r.get("status"), r.get("reason"), r.get("saved")) for r in row["commands"]}
              for row in (old, new)]
    for key in sorted(states[0].keys() | states[1].keys()):
        if states[0].get(key) != states[1].get(key):
            details.append(f"Collection {key}: {states[0].get(key)} → {states[1].get(key)}")
    return [*details, *routing_health_changes(old, new)]


def routing_health_changes(old, new):
    details = []
    # Only compare peers for the specific command successfully captured both times.
    captured = [{r["id"] for r in row["commands"] if r.get("saved") and r.get("status") == "captured"}
                for row in (old, new)]
    shared = captured[0] & captured[1]
    for proto in ("ospf", "bgp", "rip", "isis"):
        pair = [row.get("routing", {}).get("protocols", {}).get(proto, {}) for row in (old, new)]
        for field in ("collection_status", "process_status"):
            values = [p.get(field) for p in pair]
            if values[0] != values[1]:
                details.append(f"{proto.upper()} {field}: {values[0]} → {values[1]}")
        if any(p.get("collection_status") != "captured" for p in pair):
            continue
        peers = [[json.dumps({k: v for k, v in peer.items() if k != "uptime_reported"}, sort_keys=True)
                  for peer in p.get("neighbors", []) if peer.get("read_id") in shared] for p in pair]
        diff = record_delta(*peers)
        if diff:
            details.extend([f"{proto.upper()} recognized neighbor rows", *diff])
    return details


def route_lines(text):
    # RIB age fields change even when prefix, next hop and metric stay the same.
    age = r"(?<![\w:])(?:\d+:\d{2}:\d{2}|(?:\d+[wdhms])+)(?![\w:])"
    return [re.sub(age, "<age>", line.rstrip()) for line in text.splitlines() if line.strip()]


def cisco_bgp_summary_records(text):
    """Compare Cisco-style peer columns, retaining queue depth and state/prefix count."""
    header = "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd"
    rows = [" ".join(raw.split()) for raw in route_lines(text)]
    if header not in rows:
        return rows
    records = []
    scope = {}
    in_peers = False
    for row in rows:
        if re.fullmatch(r"BGP table version is \d+(?:, main routing table version (?:is )?\d+)?"
                        r"|\d+ BGP (?:AS-PATH|community) entries|Total number of neighbors \d+", row):
            continue
        forti_router = re.fullmatch(r"VRF (\S+) (BGP router identifier .+)", row)
        if forti_router:
            scope.clear()
            scope["VRF"] = f"VRF: {forti_router[1]}"
            scope["router"] = forti_router[2]
            in_peers = False
        elif row.startswith(("For address family:", "VRF:", "BGP router identifier ")):
            field = "router" if row.startswith("BGP router identifier ") else row.partition(":")[0]
            if field == "VRF":
                scope.clear()
            scope[field] = row
            in_peers = False
        if row == header:
            in_peers = True
            continue
        fields = row.split(maxsplit=9)
        if in_peers and len(fields) == 10 and all(v.isdecimal() for v in fields[3:8]):
            try:
                ipaddress.ip_address(fields[0].lstrip("*"))
            except ValueError:
                pass
            else:
                peer, version, asn = fields[:3]
                queues = f"InQ {fields[6]} OutQ {fields[7]}"
                state = f"received prefixes {fields[9]}" if fields[9].isdecimal() else f"state {fields[9]}"
                context = [scope[k] for k in ("VRF", "For address family", "router") if k in scope]
                records.append(" | ".join([*context, f"Neighbor {peer} BGP {version} AS {asn} {queues} {state}"]))
                continue
        records.append(row)
    return records


TABLE_HEADER = re.compile(
    r'^(?:Routing Table:\s*(?P<ios>\S+)|Routing table for VRF=(?P<forti>\S+)'
    r'|IP Route Table for VRF "(?P<nxos>[^"]+)"|(?P<junos>\S+):\s+\d+ destinations\b)', re.I)
CISCO_ROUTE = re.compile(
    r'^(?P<code>[A-Za-z][A-Za-z0-9*+%]*(?:\s+(?:IA|E[12]|N[12]|L[12]|EX))?)\s+'
    r'(?P<prefix>[\da-fA-F:.]+(?:/\d{1,3})?)(?:\s+(?P<mask>\d+(?:\.\d+){3}))?(?:\s+(?P<path>.*))?$')
PREFIX_ROUTE = re.compile(r'^(?P<prefix>[\da-fA-F:.]+/\d{1,3})(?P<attributes>(?:,|\s).*)?$')
PATH_LINE = re.compile(r'^(?:\[\d+/\d+\]\s+)?(?:\*?via\b|is directly connected\b|>?\s*to\b|>\s*via\b|Reject\b|Discard\b)', re.I)
JUNOS_ATTRIBUTES = re.compile(r'^[*+\-\s]*\[[\w-]+/\d+\]')


def route_records(text):
    """Attach continuation paths to their table, prefix and route attributes."""
    records = []
    table = route = attributes = path_metric = ""
    is_cisco = False

    def emit(value):
        records.append(f"{table} | {value}" if table else value)

    for raw in route_lines(text):
        row = " ".join(raw.split())
        context = TABLE_HEADER.match(row)
        if context:
            table = next(value for value in context.groups() if value is not None)
            route = attributes = ""
            continue
        if route and raw[0].isspace():
            if PATH_LINE.match(row):
                if is_cisco:
                    metric = path_metric if row.startswith("via ") else ""
                    path = " ".join(value for value in (route, metric, row) if value)
                else:
                    path = f"{route}{attributes} | {row}"
                emit(path)
                continue
            if JUNOS_ATTRIBUTES.match(row):
                attributes = " " + row
                emit(route + attributes)
                continue
        route = attributes = ""
        cisco = CISCO_ROUTE.fullmatch(row)
        if cisco:
            parts = cisco.groupdict()
            try:
                ipaddress.ip_network(parts["prefix"] + ("/" + parts["mask"] if parts["mask"] else ""), strict=False)
            except ValueError:
                pass
            else:
                route = " ".join(p for p in (parts["code"], parts["prefix"], parts["mask"]) if p)
                metric = re.match(r"\[\d+/\d+\]\s+via\b", parts["path"] or "")
                path_metric = metric[0].split()[0] if metric else ""
                is_cisco = True
                emit(row)
                continue
        prefix = PREFIX_ROUTE.fullmatch(row)
        if prefix:
            route = prefix["prefix"]
            attributes = prefix["attributes"] or ""
            is_cisco = False
        emit(row)
    return records


def acl_records(text):
    """Drop capture counters and display numbering while preserving each rule."""
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if (raw[0].isspace() and rows and rows[-1].startswith("access-list ")
                and not line.startswith("access-list ")):
            rows[-1] += " " + line
        else:
            rows.append(line)
    records = []
    for line in rows:
        if re.match(r"^access-list cached ACL log flows:\s*total \d+", line, re.I):
            continue
        if re.match(r"^access-list \S+; \d+ elements?(?:;|$)", line):
            continue
        if re.match(r"^access-list \S+ (?:line \d+ )?(?:(?:advanced|extended|standard) )?(?:permit|deny) ", line):
            line = re.sub(r"\s+0x[0-9a-fA-F]+$", "", line)
            line = re.sub(r"\s*\((?:Last Hit=[^)]*|hit(?:cnt|count)=\d+)\)", "", line, flags=re.I)
            line = re.sub(r"(\b(?:object-group|object|host) \S+?)\((?:0x[\da-fA-F]+|\d+)\)(?=\s|$)", r"\1", line)
        line = re.sub(r"^(access-list \S+) line \d+ ", r"\1 ", line)
        if line:
            records.append(line)
    return records


def compare_device(host, previous, current, reader, current_captures=None, report_scope="full"):
    details, summary = [], []
    routing_view = report_scope == "config-and-routing"

    def sources(label, pair):
        if details and details[-1]:
            details.append("")
        details.append(report_heading(label) if routing_view else label)
        for prefix, source in zip(("Baseline", "Current "), pair):
            details.append(f"  {prefix} {source.description()}")
            if source.fallback_note:
                details.append(f"           {source.fallback_note}")
            if source.format_note:
                details.append(f"           {source.format_note}")
        if any(s.status != "available" for s in pair):
            summary.append(f"{label}: comparison unavailable ({pair[0].status} → {pair[1].status})")
            return False
        try:
            retained = pair[0].path.samefile(pair[1].path)
        except OSError:
            summary.append(f"{label}: source moved during comparison")
            return False
        if retained:
            summary.append(f"{label}: same retained file in both snapshots")
            return False
        if pair[0].modified > pair[1].modified:
            summary.append(f"{label}: current file predates baseline; chronological comparison unavailable")
            return False
        return True

    if current_captures is None:
        current_captures = current.config(host, reader, cached_fallback=True), current.health(host, reader)
    current_config, current_health = current_captures
    configs = previous.config(host, reader, cached_fallback=True), current_config
    if sources("Running config", configs):
        brief, diff = compare_config(configs[0].text, configs[1].text)
        summary.extend(brief)
        if diff:
            details.extend(["", *diff])
        if (routing_view and "comparison unavailable" not in brief[0]
                and not any(line.startswith((f"  {ROUTE} |", f"  {DYNAMIC} |", f"  {OTHER} |",
                                             "Partial configuration comparison")) for line in brief)):
            summary.append("No changes in the static routes, routing policy or routing protocols report sections.")
    if routing_view:
        config_summary, config_details = summary, details
        summary = ["Observed routing from saved captures"]
        details = [report_heading("ROUTING DETAILS", "=")]

    health_pair = previous.health(host, reader), current_health
    old, new = [entry[1] for entry in health_pair]
    if not routing_view and sources("System health", [entry[0] for entry in health_pair]):
        details.append(f"Capture times: {old['collected_at']} → {new['collected_at']}")
        if comparable_health(old, new) and old.get("vendor") == new.get("vendor"):
            changes = health_changes(old, new)
            summary.extend(item for item in changes if item.startswith(("Possible reboot", "Reboot comparison")))
            summary.append("Health and neighbor observations: " + ("see differences in detail" if changes else "no comparable fields changed"))
            details.extend(changes)
        else:
            summary.append("Health: generations lack distinct chronological captures from the same platform")
    if new and not routing_view:
        details.append("Health capture: " + new["collected_at"])
        for key in ("uptime_reported", "reload_reason", "ha_role"):
            if new["fields"].get(key) is not None:
                details.append(f"Reported {key}: {new['fields'][key]}")
        issues = [r["id"] + "=" + str(r.get("status")) for r in new["commands"]
                  if r.get("status") in ("failed", "unavailable", "unsupported", "skipped", "empty") or
                  (r.get("status") == "captured" and not r.get("saved"))]
        if issues:
            summary.append("Current collection gaps: " + ", ".join(issues))
    files = ("routing_state.txt", "route_rib.txt") if routing_view else ("routing_state.txt", "route_rib.txt", "acl_state.txt")
    for name in files:
        pair = [a.file(host, name, reader) for a in (previous, current)]
        if name == "route_rib.txt" and all(s.status == "missing" for s in pair):
            continue
        if name == "routing_state.txt" and all(s.status == "missing" for s in pair) and any((a.cache / host / "route_rib.txt").exists() for a in (previous, current)):
            continue
        if name == "acl_state.txt" and all(s.status == "missing" for s in pair):
            continue
        label = f"Installed routes ({name})" if routing_view else name
        if sources(label, pair):
            records = acl_records if name == "acl_state.txt" else route_records
            diff = record_delta(*(records(s.text) for s in pair))
            outcome = "captured records changed" if diff else "no differences in compared records"
            if routing_view and diff:
                removed = sum(line.startswith("-") for line in diff[2:])
                added = sum(line.startswith("+") for line in diff[2:])
                outcome += f" ({removed} removed, {added} added)"
            summary.append(f"{label}: {outcome}")
            if diff:
                details.extend(["", *diff])
        if name in {"routing_state.txt", "route_rib.txt"} and (linked := previous.linked_cache_generations(pair[0])):
            note = f"{name}: {', '.join(linked)} share the same archived file"
            summary.append(note)
            details.append("  " + note)
    if routing_view and sources("Routing protocol observations", [entry[0] for entry in health_pair]):
        if comparable_health(old, new) and old.get("vendor") == new.get("vendor"):
            changes = routing_health_changes(old, new)
            captured = [{name for name, data in row.get("routing", {}).get("protocols", {}).items()
                         if data.get("collection_status") == "captured"} for row in (old, new)]
            outcome = "changes in process, neighbor or collection evidence" if changes else (
                "no differences in compared fields" if captured[0] & captured[1]
                else "no parsed protocol observations captured on both sides")
            summary.append(f"Routing protocol observations: {outcome}")
            if changes:
                details.extend(["", *changes])
        else:
            summary.append("Routing protocol observations: comparison unavailable (captures lack a distinct chronological window from the same platform)")
    # RIP has databases and updates even when the platform exposes no adjacency state.
    # Compare only raw artifacts vouched for by each corresponding health record.
    if comparable_health(old, new) and old.get("vendor") == new.get("vendor"):
        recorded = [{r["id"] for r in row["commands"] if r.get("saved") and r.get("status") == "captured"}
                    for row in (old, new)]
        for key in sorted(recorded[0] & recorded[1]):
            if routing_view and key not in ("bgp_summary", "rip_database"):
                continue
            if not re.fullmatch(r"(?:ospf|isis|rip)_(?:neighbors|statistics|database|interfaces|status)|bgp_summary|(?:system|chassis)_alarms", key):
                continue
            name = ("health_" if key.endswith("_alarms") else "routing_") + key + ".txt"
            pair = [a.file(host, name, reader) for a in (previous, current)]
            if sources(name, pair):
                if key == "rip_database":
                    rows = [route_records(s.text) for s in pair]
                elif key == "bgp_summary" and new.get("vendor") in ("asa", "ios", "fortinet", "fortios"):
                    rows = [cisco_bgp_summary_records(s.text) for s in pair]
                else:
                    rows = [[row.strip() for row in route_lines(s.text)] for s in pair]
                diff = record_delta(*rows)
                if diff:
                    summary.append(f"{key}: captured output changed (may include counters)")
                    details.extend(["", *diff])
    if routing_view:
        routing_summary = [summary[0], *("  " + line for line in summary[1:])]
        return [*routing_summary, "", *config_summary], [
            *details, "", report_heading("CONFIGURATION DETAILS", "="), "", *config_details]
    return summary, details
