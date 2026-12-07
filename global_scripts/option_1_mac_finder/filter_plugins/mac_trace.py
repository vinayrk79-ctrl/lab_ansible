"""Controller-side interpretation of MAC, bundle and neighbor tables."""

import re
from collections import defaultdict


MAC = re.compile(r"(?:[0-9a-f]{12}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2})", re.I)
MAC_TOKEN = re.compile(r"(?<!\S)(" + MAC.pattern + r")(?!\S)", re.I)
HARDWARE_ADDRESS = re.compile(r"^\s*Hardware\b.*?\baddress(?:\s+is\s+|:\s*)(" + MAC.pattern + r")(?![\w.:-])", re.I)
PORT_TYPES = {
    "port-channel": "Po", "portchannel": "Po", "po": "Po",
    "ethernet": "Eth", "eth": "Eth", "et": "Eth",
    "gigabitethernet": "Gi", "gi": "Gi", "fastethernet": "Fa", "fa": "Fa",
    "tengigabitethernet": "Te", "tengige": "Te", "te": "Te",
    "twentyfivegige": "Twe", "twentyfivegigabitethernet": "Twe", "twe": "Twe",
    "tf": "Tf",
    "fortygigabitethernet": "Fo", "fortygige": "Fo", "fo": "Fo",
    "hundredgigabitethernet": "Hu", "hundredgige": "Hu", "hu": "Hu",
    "mgmt": "mgmt", "management": "mgmt",
}
PORT = re.compile(r"\b(" + "|".join(PORT_TYPES) + r")\s*(\d+(?:[/.:]\d+)*)\b", re.I)
SYNTAX = re.compile(r"(?:invalid (?:input|command)|unknown command|unrecognized command|incomplete command|ambiguous command|syntax error)", re.I)
CLI_ERROR = re.compile(r"(?im)^\s*(?:%\s*(?:error|authorization|permission|access denied)|(?:error|permission denied|command authorization failed)\b)")


def mac_formats(value):
    if not isinstance(value, str) or not MAC.fullmatch(value.strip()):
        raise ValueError("Enter a 48-bit MAC in plain, dotted, colon-separated or hyphen-separated format.")
    digits = re.sub(r"[.:-]", "", value.strip()).lower()
    return {"dotted": ".".join(digits[i:i+4] for i in range(0, 12, 4)),
            "colon": ":".join(digits[i:i+2] for i in range(0, 12, 2))}


def platform(os_name, groups):
    if "LAB_A_switches" in groups:
        return "nxos"
    if "LAB_E_dell_switches" in groups:
        return "dell"
    if "LAB_E_cisco_switches" in groups:
        return "ios"
    return {"nxos": "nxos", "ios": "ios", "os10": "dell", "dellos10": "dell"}.get(
        os_name.lower().split(".")[-1], "unsupported")


def stdout(result):
    output = result.get("stdout", "")
    return "\n".join(output) if isinstance(output, list) else output or ""


def error(result):
    if result.get("unreachable"):
        return "unreachable"
    diagnostic = "\n".join(str(result.get(k, "")) for k in ("stderr", "msg"))
    output = stdout(result)
    if SYNTAX.search(diagnostic) or SYNTAX.search(output):
        return "unsupported syntax"
    if result.get("failed") or result.get("rc", 0) or CLI_ERROR.search(output):
        return "command failed"
    if result.get("skipped") or "stdout" not in result:
        return "not collected"
    return ""


def port_name(match):
    return PORT_TYPES[match[1].lower()] + match[2]


def canonical_port(value):
    match = PORT.fullmatch(value.strip())
    return port_name(match) if match else value.strip()


def matching_interfaces(result, dotted):
    """Return matching local interfaces, or None if no hardware addresses could be read."""
    if error(result):
        return None
    current = None
    readable = False
    matches = set()
    for line in stdout(result).splitlines():
        hardware = HARDWARE_ADDRESS.match(line)
        if hardware:
            if current:
                readable = True
                if mac_formats(hardware[1])["dotted"] == dotted:
                    matches.add(current)
            continue
        header = re.match(r"^(\S.*?)\s+is\s+", line, re.I)
        if header:
            name = header[1].strip()
            # Only an interface header can establish a new owner for subsequent hardware lines.
            current = canonical_port(name) if re.fullmatch(r"[A-Za-z][A-Za-z-]*\s*\d+(?:[/:.]\d+)*", name) else None
    return sorted(matches) if readable else None


def mac_table(result, dotted):
    status = error(result)
    rows = []
    if status:
        return {"status": status, "rows": rows}
    output = stdout(result)
    recognizable = re.search(r"(?im)^\s*(?:vlan(?:\s*id|/bd)?\s+mac\s*address\b|"
                             r"(?:destination|mac) address\s+.*\bvlan\b.*\bport)", output)
    target = dotted.replace(".", "")
    for line in output.splitlines():
        for token in MAC_TOKEN.finditer(line):
            if re.sub(r"[.:-]", "", token[1]).lower() != target:
                continue
            prefix, tail = line[:token.start()].strip(), line[token.end():].strip()
            if "show " in prefix.lower():
                continue
            vlan_match = re.search(r"(?:^|\s)(\d+|all|---)$", prefix, re.I)
            if not prefix:
                # Older IOS displays Destination Address, Address Type, VLAN, Destination Port.
                vlan_match = re.match(r"\w+\s+(\d+)\s+", tail)
            vlan = vlan_match[1] if vlan_match else "unknown"
            kind = (tail.split() or ["unknown"])[0].lower()
            peer = "+" in prefix or bool(re.search(r"peer[- ]link|\bvlti\b", tail, re.I))
            destination = re.search(r"\b(?:CPU|Router|Drop|sup-eth\d+|nve\d+)\b", tail, re.I)
            ports = [] if destination else [port_name(m) for m in PORT.finditer(tail)]
            for port in ports or [""]:
                row = {"vlan": vlan, "type": kind, "port": port, "peer": peer}
                if destination:
                    row["destination"] = destination[0]
                if row not in rows:
                    rows.append(row)
    return {"status": "ok" if rows or recognizable else "unrecognized MAC table", "rows": rows}


def bundle_members(output):
    bundles = defaultdict(list)
    current = None
    for line in output.splitlines():
        group = re.match(r"^\s*\d+\s+(Po(?:rt-channel)?\s*\d+)\s*\(", line, re.I)
        if group:
            current = port_name(PORT.fullmatch(group[1]))
            line = line[group.end():]
        elif not re.match(r"^\s*(?:[a-z-]+\s*)?\d+/\d+", line, re.I):
            current = None
        if current:
            for member in re.finditer(r"\b((?:[a-z-]+\s*)?\d+(?:/\d+)+(?:[:.]\d+)?)\s*\(P\)", line, re.I):
                value = member[1].strip()
                # OS10 prints bare node/slot/port numbers after the protocol column.
                match = PORT.search(value)
                if match:
                    bundles[current].append(port_name(match))
                else:
                    bundles[current].append("Eth" + re.search(r"\d+/.+", value)[0])
    return dict(bundles)


def neighbors(output):
    """Start a record at each vendor's entry boundary, independent of TLV order."""
    entries = []
    record = {}
    # IOS starts LLDP records with Local Intf, NX-OS with Chassis id, OS10 with Remote Chassis ID Subtype.
    for line in output.splitlines():
        key, sep, value = line.strip().partition(":")
        if not sep:
            continue
        key, value = key.lower().strip(), value.strip()
        if key in ("device id", "local intf", "remote chassis id subtype") or (
                key == "chassis id" and ("chassis" in record or "local" not in record)):
            if record:
                entries.append(record)
            record = {}
        if key in ("local intf", "local port id", "interface"):
            local, _, remote = value.partition(",")
            match = PORT.fullmatch(local.strip())
            if match:
                record["local"] = port_name(match)
            if remote and ":" in remote:
                record["remote"] = remote.split(":", 1)[1].strip()
        elif key in ("device id", "system name", "remote system name"):
            record["name"] = value
        elif key in ("chassis id", "remote chassis id"):
            record["chassis"] = value
        elif key in ("port id", "remote port id"):
            record["remote"] = value
        elif key in ("ip", "ip address", "ipv4 address", "management address", "management address ipv4",
                     "mgmt address", "mgmt address ipv4", "remote management address (ipv4)"):
            record.setdefault("addresses", []).append(value)
    entries.append(record)
    return [r for r in entries if r.get("local") and (r.get("name") or r.get("chassis") or r.get("addresses"))]


def topology(results):
    members, adjacencies, gaps, context = {}, [], [], {}
    for result in results:
        cmd = result["item"]
        problem = error(result)
        if problem:
            gaps.append(f"{cmd} ({problem})")
            continue
        output = stdout(result)
        if cmd.endswith("summary"):
            members.update(bundle_members(output))
        elif "neighbors" in cmd:
            adjacencies.extend(neighbors(output))
            if re.search(r"(?im)^\s*%?\s*(?:CDP|LLDP) (?:is )?(?:not enabled|disabled|not running)", output):
                gaps.append(cmd + " (discovery disabled)")
        else:
            port = PORT.search(cmd)
            if port:
                details = [line.strip() for line in output.splitlines() if
                           re.match(r"^\s*(?:description\s|switchport (?:mode|access vlan|trunk native vlan)\s|vpc peer-link\s*$)", line, re.I)]
                context[port_name(port)] = details
    return {"members": members, "neighbors": adjacencies, "gaps": gaps, "context": context}


def detail_commands(table, vendor):
    ports = sorted({r["port"] for r in table["rows"] if r["port"] and not r["peer"]})
    if not ports:
        return []
    commands = ["show lldp neighbors detail"]
    if vendor != "dell":
        commands.append("show cdp neighbors detail")
    if any(p.startswith("Po") for p in ports):
        commands.append("show etherchannel summary" if vendor == "ios" else "show port-channel summary")
    for port in ports:
        if vendor == "dell":
            cli_port = re.sub("^Po", "port-channel ", re.sub("^Eth", "ethernet ", port))
            commands.append("show running-configuration interface " + cli_port)
        else:
            commands.append("show running-config interface " + port)
    return commands


def arp_lines(result, formats):
    if error(result):
        return []
    return [line.strip() for line in stdout(result).splitlines()
            if any(token.lower() in formats.values() for token in line.split())]


def asa_role(result):
    problem = error(result)
    if problem:
        return f"HA check {problem}"
    output = stdout(result)
    if re.search(r"(?im)^\s*Failover Off\s*$", output):
        return "standalone"
    if re.search(r"(?im)^\s*Failover Off[^\r\n]*standby", output):
        return "standby"
    role = re.search(r"(?im)^\s*This host:\s*(?:Primary|Secondary)\s*-\s*(Active|Standby)\b", output)
    return role[1].lower() if role else "HA role unresolved"


def lab_e_arp_report(observations, formats):
    matches, standby, unavailable = [], [], []
    readable = 0
    for host, (role, result) in sorted(observations.items()):
        if role == "standby":
            standby.append(host)
        elif role not in ("active", "standalone"):
            unavailable.append(f"{host} ({role})")
        elif problem := error(result):
            unavailable.append(f"{host} (ARP {problem})")
        else:
            readable += 1
            matches.extend(f"{host}  {line}" for line in arp_lines(result, formats))
    lines = [f"Read {readable} of {len(observations)} LAB_E ASA ARP tables."]
    if readable:
        lines.extend(matches or ["No matching MAC in the LAB_E ASA ARP tables read."])
    if standby:
        lines.append("Standby, ARP skipped  " + ", ".join(standby))
    if unavailable:
        lines.append("Unavailable  " + ", ".join(unavailable))
    return lines


def resolve_neighbor(neighbor, exact, short, addresses):
    # NX-OS CDP can append a chassis serial in parentheses to a device ID.
    name = re.sub(r"\([^()]*\)$", "", neighbor.get("name", "").lower()).rstrip(".")
    names = exact.get(name, set())
    if not names and name:
        names = {h for h in short.get(name.split(".")[0], ()) if "." not in name or "." not in h}
    by_address = set()
    for address in neighbor.get("addresses", ()):
        by_address.update(addresses.get(address, ()))
    return (names & by_address) or (names | by_address)


def advertised_hostname(neighbor):
    """A discovery system-name field can also contain NIC model/firmware text."""
    name = neighbor.get("name", "").rstrip(".")
    if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}", name)
            or MAC.fullmatch(name) or name.lower() in {"unknown", "none", "n/a", "unspecified"}):
        return ""
    return name


def trace_findings(observations, dotted):
    hosts = sorted(observations)
    exact, short, addresses = defaultdict(set), defaultdict(set), defaultdict(set)
    tables, details = {}, {}
    for host in hosts:
        exact[host.lower()].add(host)
        short[host.lower().split(".")[0]].add(host)
        data = observations[host]
        addresses[str(data["address"])].add(host)
        tables[host] = data["table"]
        details[host] = data["topology"]

    # Either end can advertise a link. Only reverse a record when both the
    # inventoried identity and the remote interface are unambiguous.
    adjacency = defaultdict(list)
    for host in hosts:
        for neighbor in details[host].get("neighbors", []):
            candidates = resolve_neighbor(neighbor, exact, short, addresses)
            adjacency[host].append((neighbor, candidates, False))
            remote = PORT.fullmatch(neighbor.get("remote", ""))
            if len(candidates) == 1 and remote:
                other, = candidates
                reverse = {"local": port_name(remote), "remote": neighbor["local"]}
                adjacency[other].append((reverse, {host}, True))

    access, locations, links, notes, missing = set(), set(), set(), set(), []
    attachments = []
    owner_hosts = set()
    hits = 0
    for host in hosts:
        table, topo = tables[host], details[host]
        if table["status"] != "ok":
            missing.append(f"{host} ({table['status']})")
        if table["rows"]:
            hits += 1
        for row in table["rows"]:
            port, vlan = row["port"], row["vlan"]
            destination = port or row.get("destination") or "port unresolved"
            label = f"{host}  VLAN {vlan}  {destination}  [{row['type']}]"
            context = topo.get("context", {}).get(port, [])
            local_ports = [port, *topo.get("members", {}).get(port, [])]
            if context:
                label += "  " + ", ".join(context)
            if row["peer"] or "vpc peer-link" in context:
                links.add(label + "  (learned via peer link)")
                continue
            if not port:
                notes.add(label)
                continue
            adjacent = [(n, candidates, reverse) for n, candidates, reverse in adjacency[host]
                        if n["local"] in local_ports]
            endpoints = {}
            continues = False
            unidentified_neighbor = False
            if not adjacent:
                if len(local_ports) > 1:
                    label += "  members " + ", ".join(local_ports[1:])
                elif port.startswith("Po"):
                    label += "  (active members unresolved)"
                candidates = access if "switchport mode access" in context else locations
                candidates.add(label + "  (no neighbor identified)")
            for neighbor, candidates, reverse in adjacent:
                remote_port = canonical_port(neighbor.get("remote", "?"))
                connection = f"{label}  via {neighbor['local']} -> "
                if len(candidates) == 1:
                    other, = candidates
                    if reverse and any(n["local"] == neighbor["local"] and names == candidates
                                       for n, names, rev in adjacent if not rev):
                        continue
                    same_vlan = [r for r in tables[other]["rows"] if vlan.isdigit() and r["vlan"] == vlan]
                    evidence = "MAC seen in same VLAN" if same_vlan else (
                        "no same-VLAN hit" if tables[other]["status"] == "ok" else "MAC table unavailable")
                    source = ", link reported by neighbor" if reverse else ""
                    links.add(f"{connection}{other} {remote_port}  ({evidence}{source})")
                    if any(r["port"] or r["peer"] for r in same_vlan):
                        continues = True
                        continue
                    managed = True
                    remote = other
                else:
                    remote = neighbor.get("name") or neighbor.get("chassis") or "unnamed neighbor"
                    reason = "ambiguous inventory identity" if candidates else "outside inventory or unidentified"
                    locations.add(f"{connection}{remote} {remote_port}  ({reason})")
                    remote = advertised_hostname(neighbor)
                    managed = False
                # An advertised identifier is evidence only when it is the full requested MAC.
                identity = ""
                for field in ("remote", "chassis"):
                    identifier = neighbor.get(field, "")
                    if MAC.fullmatch(identifier) and mac_formats(identifier)["dotted"] == dotted:
                        identity = "advertised port MAC" if field == "remote" else "advertised chassis MAC"
                        break
                if not remote and not identity:
                    unidentified_neighbor = True
                    continue
                endpoint = endpoints.setdefault((remote, remote_port), {
                    "device": remote, "port": remote_port, "identity": "", "managed": managed})
                if identity:
                    endpoint["identity"] = identity
            if not continues or endpoints or unidentified_neighbor:
                endpoints = [endpoints[key] for key in sorted(endpoints)]
                description = next((line.split(None, 1)[1] for line in context
                                    if line.lower().startswith("description ")), "")
                attachments.append({"switch": host, "port": port, "vlan": vlan, "type": row["type"],
                                    "neighbors": endpoints, "description": description})
                for endpoint in endpoints:
                    remote = endpoint["device"]
                    if (endpoint["managed"] and tables[remote]["status"] == "ok"
                            and PORT.fullmatch(endpoint["port"])):
                        owner_hosts.add(remote)
        for gap in topo.get("gaps", []):
            notes.add(host + "  " + gap)
    lines = [f"MAC seen on {hits} switch(es). Read {len(hosts)-len(missing)}/{len(hosts)} switch MAC tables."]
    if hits and not attachments:
        lines.append("Attachment port unresolved.")
    for title, values in (("Access-mode port candidates", access),
                          ("Observed ports without a resolved inventory hop", locations),
                          ("Switch links and peer links", links), ("Incomplete observations", notes),
                          ("Switch tables unavailable", missing)):
        if values:
            lines += [title, *("  " + v for v in sorted(values))]
    # Unverified advertisements do not rule out a local interface MAC in this site.
    named_match = any(n["device"] and n["identity"] for row in attachments for n in row["neighbors"])
    site_identity_check = bool(attachments) and not owner_hosts and not named_match
    if site_identity_check:
        owner_hosts = {host for host in hosts if tables[host]["status"] == "ok"}
    return {"mac": dotted, "details": lines, "coverage": lines[0], "missing": missing, "hits": hits,
            "attachments": attachments, "owner_hosts": sorted(owner_hosts), "site_identity_check": site_identity_check}


def vlan_list(vlans):
    ranges = []
    for number in sorted({int(v) for v in vlans if v.isdigit()}):
        if ranges and number == ranges[-1][1] + 1:
            ranges[-1][1] = number
        else:
            ranges.append([number, number])
    parts = [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges]
    return ", ".join(parts + sorted(v for v in vlans if not v.isdigit()))


def trace_summary(findings, verified, verbose=False):
    # Keep each VLAN associated with its own port and identity evidence.
    groups = defaultdict(set)
    owner_devices = defaultdict(set)
    unnamed_match = False
    for row in findings["attachments"]:
        matched, neighbors = set(), set()
        for neighbor in row["neighbors"]:
            host, port = neighbor["device"], neighbor["port"]
            if neighbor["managed"] and port in (verified.get(host) or ()):
                evidence = f"{host} {port} (interface MAC matched)"
            elif neighbor["identity"] and not host:
                unnamed_match = True
                neighbors.add(f"unnamed device ({neighbor['identity']} matched)")
                continue
            elif neighbor["identity"]:
                evidence = f"{host} ({neighbor['identity']} matched)"
            else:
                neighbors.add(f"{host} {port}" if PORT.fullmatch(port) else host)
                continue
            matched.add(host)
            owner_devices[host].add(evidence)
        key = (row["switch"], row["port"], row["type"], row["description"], tuple(sorted(matched)), tuple(sorted(neighbors)))
        groups[key].add(row["vlan"])

    if findings["site_identity_check"]:
        for host in findings["owner_hosts"]:
            ports = verified.get(host)
            if ports:
                interfaces = ", ".join(ports) if len(ports) <= 3 else f"{len(ports)} interfaces"
                owner_devices[host].add(f"{host} {interfaces} (local interface MAC matched)")

    evidence = ", ".join(sorted(e for device in owner_devices.values() for e in device))
    identity_scopes = {matched for _, _, _, _, matched, _ in groups}
    if len(owner_devices) > 1:
        lines = ["Owner ambiguous. Multiple devices report this MAC. " + evidence]
    elif owner_devices and len(identity_scopes) > 1:
        lines = ["Owner match on some paths only  " + evidence]
    elif owner_devices:
        lines = ["Owner  " + evidence]
    elif not findings["hits"]:
        lines = ["Owner unconfirmed. No matching forwarding entry was returned."]
    elif unnamed_match:
        lines = ["Owner unconfirmed. A neighbor advertised the requested MAC without an identifiable hostname."]
    else:
        lines = ["Owner unconfirmed. No device identity matched this MAC."]
    mac = findings.get("mac", "")
    if not owner_devices and findings["hits"] and mac.startswith("0050.56"):
        lines.append(f"VMware prefix. Look up {mac_formats(mac)['colon']} in vCenter to identify the virtual adapter.")

    port_count = len({(host, port) for host, port, *_ in groups})
    if port_count > 1:
        lines.append(f"Multiple learned locations ({port_count} ports). A unique attachment is unconfirmed.")
    elif not groups and findings["hits"]:
        lines.append("Attachment port unresolved.")
    # If identity varies across paths, retain that association in the grouped rows.
    # Show direct identity matches first when only part of a large result fits.
    ordered = sorted(groups, key=lambda key: (not key[4], key))
    visible = ordered if verbose else ordered[:5]
    for key in visible:
        host, port, kind, description, matched, neighbors = key
        vlans = groups[key]
        label = "Learned on" if kind == "dynamic" else "Table entry on"
        vlan_label = "VLAN" if len(vlans) == 1 else "VLANs"
        line = f"{label} {host} {port}  |  {vlan_label} {vlan_list(vlans)}"
        if kind != "dynamic":
            line += "  |  " + kind
        if len(identity_scopes) > 1 or (len(owner_devices) > 1 and matched):
            line += "  |  " + ("MAC match " + ", ".join(matched) if matched else "No local owner evidence")
        if len(neighbors) > 1 and not verbose:
            line += f"  |  {len(neighbors)} neighbor advertisements (see -v)"
        elif neighbors:
            line += "  |  Neighbor " + ", ".join(neighbors)
        elif description and not matched:
            line += "  |  Port description " + description
        lines.append(line)
    if len(visible) < len(ordered):
        lines.append(f"Showing {len(visible)} of {len(ordered)} location groups. Use -v for all groups.")
    unchecked = sum(verified.get(h) is None for h in findings["owner_hosts"])
    if unchecked:
        lines.append(f"Interface MAC check unavailable on {unchecked} of {len(findings['owner_hosts'])} selected switches.")
    lines.append(findings["coverage"])
    if findings["missing"]:
        lines.append("Unavailable  " + ", ".join(findings["missing"]))
    return lines


class FilterModule:
    def filters(self):
        return {"mac_trace_formats": mac_formats, "mac_trace_platform": platform,
                "mac_trace_table": mac_table, "mac_trace_detail_commands": detail_commands,
                "mac_trace_topology": topology, "mac_trace_findings": trace_findings,
                "mac_trace_summary": trace_summary, "mac_trace_matching_interfaces": matching_interfaces,
                "mac_trace_arp_lines": arp_lines, "mac_trace_asa_role": asa_role,
                "mac_trace_lab_e_arp_report": lab_e_arp_report}
