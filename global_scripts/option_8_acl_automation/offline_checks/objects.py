"""Search configured address and destination-service definitions and their references."""
import ipaddress
import re
import shlex
import socket
from collections import defaultdict, deque
from dataclasses import dataclass, field

from lab_cfg_parsers import _blocks, _junos_lines, _tok, forti_tree


@dataclass
class Entry:
    values: list = field(default_factory=list)
    domains: dict = field(default_factory=dict)
    members: set = field(default_factory=set)
    group: bool = False
    description: str = ""


@dataclass
class Policy:
    label: str
    refs: list
    services: list = field(default_factory=list)
    qualifiers: list = field(default_factory=list)
    literal_addresses: list = field(default_factory=list)


def domain_key(value):
    """Normalize a dotted DNS name for comparison with saved configuration."""
    name = value.lower().removesuffix(".")
    labels = name.split(".")
    label_pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (len(name) <= 253 and len(labels) > 1 and not labels[-1].isdecimal()
            and all(re.fullmatch(label_pattern, label) for label in labels)):
        return name
    return ""


class Catalog:
    def __init__(self):
        self.entries = defaultdict(Entry)
        self.policies = []
        self.notes = set()

    def address(self, key, value, end=None):
        try:
            if end is None:
                net = ipaddress.ip_network(value, strict=False)
                first, last = net.network_address, net.broadcast_address
            else:
                first, last = ipaddress.ip_address(value), ipaddress.ip_address(end)
            if first.version != last.version or int(last) < int(first):
                raise ValueError
        except ValueError:
            self.notes.add(f"{key[0]} / {key[2]}: unresolved address definition")
            return
        label = f"{first}–{last}" if end else str(net.network_address) if net.num_addresses == 1 else str(net)
        self.entries[key].values.append((first, last, label))

    def fqdn(self, key, value):
        normalized = domain_key(value.removeprefix("*."))
        if normalized:
            pattern = "*." + normalized if value.startswith("*.") else normalized
            self.entries[key].domains[pattern] = value
        else:
            self.notes.add(f"{key[0]} / {key[2]}: unsupported or missing FQDN definition")

    def service(self, key, proto, spec, source=""):
        for protocol in (["tcp", "udp"] if proto == "tcp-udp" else [proto]):
            try:
                low, sep, high = spec.partition("-")
                # Service names may themselves contain a hyphen.
                try:
                    start = finish = port_number(spec, protocol)
                except ValueError:
                    if not sep:
                        raise
                    start, finish = port_number(low, protocol), port_number(high, protocol)
                if finish < start:
                    raise ValueError
            except ValueError:
                self.notes.add(f"{key[0]} / {key[2]}: unresolved {protocol} port {spec}")
                continue
            ports = str(start) if start == finish else f"{start}-{finish}"
            label = f"{protocol}/{ports}"
            if spec != ports:
                label += f" ({spec})"
            if source:
                label += f" (source {source})"
            self.entries[key].values.append((protocol, start, finish, label))

    def find(self, query):
        query = query.strip()
        service = re.fullmatch(r"(tcp|udp|sctp)/([^\s/]+)", query, re.I)
        named = re.fullmatch(r"service/(.+)", query, re.I)
        domain = ""
        net = None
        if service:
            proto, port = service[1].lower(), port_number(service[2].lower(), service[1].lower())
        elif not named:
            try:
                net = ipaddress.ip_network(query, strict=False)
            except ValueError:
                domain = domain_key(query)
                if not domain:
                    raise ValueError("Enter an IP, CIDR subnet, FQDN (host.example.com), or service (tcp/443).") from None
        kind = "service" if service or named else "address"
        hits, parents, match_widths = {}, defaultdict(list), {}
        exact = set()
        for key, entry in self.entries.items():
            if key[1] != kind:
                continue
            for member in entry.members:
                parents[(key[0], kind, member)].append(key)
            if named:
                if key[2].casefold() == named[1].casefold():
                    hits[key] = self.service_definitions(key)
                continue
            if domain:
                matches = []
                for pattern, value in entry.domains.items():
                    if domain == pattern:
                        exact.add(key)
                        matches.append(value)
                    elif pattern.startswith("*.") and domain.endswith(pattern[1:]):
                        matches.append(f"{value} (configured wildcard)")
                if matches:
                    hits[key] = matches
                continue
            evidence = []
            for val in entry.values:
                if service:
                    if val[0] == proto and val[1] <= port <= val[2]:
                        evidence.append(val[-1])
                elif val[0].version == net.version and val[0] <= net.broadcast_address and net.network_address <= val[1]:
                    if (val[0], val[1]) == (net.network_address, net.broadcast_address):
                        exact.add(key)
                    width = int(val[1]) - int(val[0]) + 1
                    match_widths[key] = min(match_widths.get(key, width), width)
                    label = val[-1]
                    if width == 1 << val[0].max_prefixlen:
                        label += " (any address)"
                    evidence.append(label)
            if evidence:
                hits[key] = evidence
        queue = deque(hits)
        while queue:
            child = queue.popleft()
            for parent in parents[child]:
                if parent not in hits:
                    hits[parent] = []
                    queue.append(parent)
                reason = f"member {child[2]}"
                if reason not in hits[parent]:
                    hits[parent].append(reason)
        references = {key for rule in self.policies for _, key in rule.refs if key in hits}
        through_group = set()
        queue = deque(references)
        seen = set(references)
        while queue:
            scope, category, name = queue.popleft()
            for member in self.entries[scope, category, name].members:
                child = (scope, category, member)
                if child in hits and child not in seen:
                    through_group.add(child)
                    seen.add(child)
                    queue.append(child)

        def match_order(key):
            width = match_widths.get(key, 0)
            group = self.entries[key].group
            return key not in exact, width in (1 << 32, 1 << 128), group, width, key

        lines = []
        for key in sorted(hits, key=match_order):
            scope, kind, name = key
            label = kind + (" group" if self.entries[key].group else " object")
            evidence = ", ".join(dict.fromkeys(hits[key])) or "no resolved members"
            fields = [f"Name: {name}", label, f"Value: {evidence}"]
            if scope != "device":
                fields.append(f"Scope: {scope}")
            if self.entries[key].description:
                fields.append(f"Description: {self.entries[key].description}")
            if key in exact:
                fields.insert(0, "Exact FQDN match" if domain else "Exact address match")
                if key in references:
                    fields.append("Direct policy or ACL reference")
                elif key in through_group:
                    fields.append("Policy or ACL reference through group")
                else:
                    fields.append("No policy or ACL reference found for this name")
            elif kind == "address":
                fields.insert(0, "Related FQDN match" if domain else "Related address match")
            lines.append(" | ".join(fields))
        rules = self.policy_matches(hits, net)
        if rules:
            if not lines:
                lines.append("No matching named definitions.")
            lines.extend(["Policy and ACL references (exact and related matches)", *rules])
        return lines

    def policy_matches(self, hits, net):
        lines = []
        for rule in self.policies:
            used = list(dict.fromkeys(f"{role} {key[2]}" if role else key[2] for role, key in rule.refs if key in hits))
            if net is not None:
                for role, address in rule.literal_addresses:
                    if address.version == net.version and address.overlaps(net):
                        value = f"host {address.network_address}" if address.num_addresses == 1 else str(address)
                        used.append(f"{role} literal {value}")
            if used:
                fields = [rule.label, f"matches {', '.join(used)}", *rule.qualifiers]
                for role, key in dict.fromkeys(rule.refs):
                    if key[1] == "service":
                        label = f"{role} {key[2]}" if role else key[2]
                        defs = ", ".join(self.service_definitions(key))
                        fields.append(f"{label} ({defs})" if defs else label)
                    elif key not in hits and key in self.entries and self.entries[key].domains:
                        names = ", ".join(self.entries[key].domains.values())
                        fields.append(f"{role} {key[2]} ({names})".strip())
                fields.extend(rule.services)
                lines.append(" | ".join(fields))
        return lines

    def service_definitions(self, key):
        pending, seen, labels = [key], set(), []
        while pending:
            item = pending.pop()
            if item in seen:
                continue
            seen.add(item)
            entry = self.entries.get(item)
            if entry:
                labels.extend(f"{item[2]} {value[-1]}" for value in entry.values)
                pending.extend((item[0], "service", member) for member in sorted(entry.members))
            else:
                labels.append(f"{item[2]} (definition unavailable)")
        return sorted(set(labels))


def port_number(token, proto):
    aliases = {"www": 80, "www-http": 80, "dns": 53, "domain": 53, "isakmp": 500, "non500-isakmp": 4500}
    if token.isdecimal():
        value = int(token)
        if 0 <= value <= 65535:
            return value
    elif token == "secureid-udp" and proto == "udp":
        return 5510
    elif token in aliases:
        return aliases[token]
    else:
        try:
            return socket.getservbyname(token, proto)
        except (OSError, OverflowError):
            pass
    raise ValueError(f"Unknown {proto} port or service '{token}'")


def cisco_ports(cat, key, proto, tokens):
    source = ""
    if "source" in tokens:
        pos = tokens.index("source") + 1
        source = " ".join(tokens[pos:]).split(" destination ")[0]
    if "destination" in tokens:
        tokens = tokens[tokens.index("destination") + 1:]
    elif source:
        tokens = []
    if not tokens:
        cat.service(key, proto, "0-65535", source)
    elif len(tokens) >= 2 and tokens[0] == "eq":
        for token in tokens[1:]:
            if token == "source":
                break
            cat.service(key, proto, token, source)
    elif len(tokens) >= 3 and tokens[0] == "range":
        cat.service(key, proto, "-".join(tokens[1:3]), source)
    elif len(tokens) >= 2 and tokens[0] in ("lt", "gt", "neq"):
        for p in (["tcp", "udp"] if proto == "tcp-udp" else [proto]):
            try:
                value = port_number(tokens[1], p)
            except ValueError:
                cat.notes.add(f"{key[2]}: unresolved {p} port {tokens[1]}")
                continue
            if tokens[0] in ("lt", "neq") and value > 0:
                cat.service(key, p, f"0-{value - 1}", source)
            if tokens[0] in ("gt", "neq") and value < 65535:
                cat.service(key, p, f"{value + 1}-65535", source)


def asa_rule(cat, acl, body, uses):
    """Index named and literal endpoints. Use catalog types to disambiguate source ports."""
    tokens = body.split()
    pos = 0
    refs, ports, literals = [], [], []

    def reference(role, kind):
        nonlocal pos
        if pos + 1 < len(tokens) and tokens[pos] in ("object", "object-group"):
            name = tokens[pos + 1]
            refs.append((role, ("device", kind, name)))
            pos += 2
            return True
        return False

    def address(role):
        nonlocal pos
        if reference(role, "address"):
            return
        if pos == len(tokens):
            raise ValueError
        token = tokens[pos]
        pos += 1
        if token in ("any", "any4", "any6"):
            return
        if token == "host":
            if pos == len(tokens):
                raise ValueError
            host = ipaddress.ip_address(tokens[pos])
            literals.append((role, ipaddress.ip_network(host)))
            pos += 1
            return
        net = ipaddress.ip_network(token, strict=False)
        if "/" not in token and net.version == 4 and pos < len(tokens):
            try:
                net = ipaddress.ip_network(f"{token}/{tokens[pos]}", strict=False)
            except ValueError:
                pass
            else:
                pos += 1
        if net.prefixlen:
            literals.append((role, net))

    def port(role):
        nonlocal pos
        if pos == len(tokens):
            return
        operator = tokens[pos]
        count = {"eq": 1, "lt": 1, "gt": 1, "neq": 1, "range": 2}.get(operator, 0)
        if count:
            if pos + count >= len(tokens):
                raise ValueError
            operands = tokens[pos + 1:pos + count + 1]
            try:
                spec = " ".join(str(port_number(value, protocol)) for value in operands)
            except ValueError:
                spec = " ".join(operands)
            relation = "" if operator == "eq" else operator + " "
            ports.append(f"{role} {protocol}/{relation}{spec}")
            pos += count + 1
        elif role == "destination port" or (pos + 1 < len(tokens)
                and ("device", "service", tokens[pos + 1]) in cat.entries
                and ("device", "address", tokens[pos + 1]) not in cat.entries):
            reference(role, "service")

    protocol = tokens[0] if tokens else ""
    if not protocol:
        return None
    try:
        if not reference("protocol/service", "service"):
            pos += 1
            if protocol not in ("tcp", "udp", "sctp", "6", "17", "132"):
                ports.append(f"protocol {protocol}")
        address("source")
        if protocol in ("tcp", "udp", "sctp", "6", "17", "132"):
            protocol = {"6": "tcp", "17": "udp", "132": "sctp"}.get(protocol, protocol)
            port("source port")
            address("destination")
            port("destination port")
            if not ports and not any(role.endswith("port") for role, _ in refs):
                ports.append(f"protocol {protocol}")
        else:
            address("destination")
    except ValueError:
        return None
    state = "inactive ACE" if "inactive" in tokens[pos:] else "configured ACE"
    if "time-range" in tokens[pos:]:
        state += ", time-range"
    return refs, ports, [state, *uses.get(acl, [])], literals


def cisco_catalog(cat, text):
    scope = "device"
    rules, uses = [], defaultdict(list)
    for head, body in _blocks(text):
        words = head.split()
        if len(words) >= 3 and words[0] in ("object", "object-group"):
            # NX-OS uses object-group ip address NAME and numbered members.
            nx = words[1:3] in (["ip", "address"], ["ip", "port"])
            if nx and len(words) < 4:
                continue
            typ, name = (words[2], words[3]) if nx else (words[1], words[2])
            kind = "address" if typ in ("address", "network") else "service"
            key = scope, kind, name
            cat.entries[key].group = words[0] == "object-group"
            for line in body:
                t = re.sub(r"^\d+\s+", "", line).split()
                if not t:
                    continue
                if t[0] == "description":
                    cat.entries[key].description = " ".join(t[1:])
                    continue
                if t[0] == "group-object" and len(t) >= 2:
                    cat.entries[key].members.add(t[1])
                    continue
                if t[0] in ("network-object", "service-object"):
                    t = t[1:]
                if t[:1] == ["object"] and len(t) >= 2:
                    cat.entries[key].members.add(t[1])
                elif kind == "address" and t:
                    if t[0] == "range" and len(t) == 3:
                        cat.address(key, t[1], t[2])
                    elif t[0] in ("host", "subnet"):
                        cat.address(key, "/".join(t[1:]))
                    elif t[0] == "fqdn":
                        values = t[2:] if t[1:2] in (["v4"], ["v6"]) else t[1:]
                        cat.fqdn(key, values[0] if values else "")
                    elif re.match(r"^[0-9a-fA-F:.]+(?:/\d+)?$", t[0]):
                        cat.address(key, "/".join(t))
                elif t:
                    if t[0] == "service":
                        t = t[1:]
                    if t and t[0] in ("tcp", "udp", "tcp-udp", "sctp"):
                        cisco_ports(cat, key, t[0], t[1:])
                    elif t and t[0] == "port-object" and len(words) > 3:
                        cisco_ports(cat, key, words[3], t[1:])
                    elif nx and t[0] in ("eq", "range", "gt", "lt", "neq"):
                        cisco_ports(cat, key, "tcp-udp", t)
        elif head.startswith("access-list "):
            rules.append((head, head))
        elif head.startswith(("ip access-list ", "ipv6 access-list ")):
            rules.extend((f"{head} / {rule}", rule) for rule in body)
        elif len(words) >= 3 and words[0] == "access-group":
            if words[2] == "global":
                uses[words[1]].append("global filter")
            elif len(words) >= 5 and words[3] == "interface":
                uses[words[1]].append(f"{words[4]} filter {words[2]}")
        elif len(words) >= 7 and words[:2] == ["crypto", "map"] and words[4:6] == ["match", "address"]:
            uses[words[6]].append(f"VPN selector {words[2]} {words[3]}")
    for label, rule in rules:
        if not re.match(r"^(?:access-list \S+ (?:line \d+ )?(?:(?:standard|extended) )?|(?:\d+ )?)(?:permit|deny)\s", rule):
            continue
        extended = re.match(r"^access-list (\S+) (?:line \d+ )?extended (?:permit|deny) (.+)$", rule)
        parsed = asa_rule(cat, *extended.groups(), uses) if extended else None
        if parsed is None:
            names = re.findall(r"\b(?:object-group|object|addrgroup|portgroup)\s+(\S+)", rule)
            refs = [("", (scope, kind, name)) for name in names for kind in ("service", "address")
                    if (scope, kind, name) in cat.entries]
            qualifiers = ["inactive ACE"] if rule.endswith(" inactive") else []
            if rule.startswith("access-list "):
                qualifiers.extend(uses.get(rule.split()[1], []))
            parsed = refs, [], qualifiers
        cat.policies.append(Policy("ACL " + label, *parsed))


def forti_catalog(cat, text):
    def walk(node, scope):
        for section in node.kids:
            if section.name == "vdom":
                for entry in section.kids:
                    walk(entry, "VDOM " + entry.name)
                continue
            if section.kind != "config":
                continue
            walk(section, scope)
            for entry in section.kids:
                if entry.kind != "edit":
                    continue
                s, name = entry.sets, entry.name
                key = scope, "address", name
                if section.name in ("firewall address", "firewall address6"):
                    addr_type = s.get("type", "ipmask")
                    if addr_type in ("ipmask", "ipprefix"):
                        cat.address(key, "/".join(_tok(s.get("subnet") or s.get("ip6", ""))))
                    elif addr_type == "iprange":
                        cat.address(key, s.get("start-ip", ""), s.get("end-ip", ""))
                    elif addr_type in ("fqdn", "wildcard-fqdn"):
                        names = _tok(s.get(addr_type, ""))
                        cat.fqdn(key, names[0] if names else "")
                    else:
                        cat.notes.add(f"{scope} / {name}: {s.get('type')} address needs external resolution")
                elif section.name in ("firewall vip", "firewall vip6"):
                    for value in _tok(s.get("extip", "")) + _tok(s.get("mappedip", "")):
                        cat.address(key, *value.split("-", 1))
                    if s.get("portforward") == "enable" and key in cat.entries:
                        ports = f"{s.get('protocol', 'tcp')} {s.get('extport', '?')} → {s.get('mappedport', '?')}"
                        cat.entries[key].values = [(lo, hi, f"{label} (VIP {ports})")
                                                   for lo, hi, label in cat.entries[key].values]
                elif section.name in ("firewall addrgrp", "firewall addrgrp6", "firewall vipgrp", "firewall service group"):
                    if section.name == "firewall service group":
                        key = scope, "service", name
                    if s.get("exclude") == "enable":
                        cat.notes.add(f"{scope} / {name}: group has exclusions; inspect membership in config")
                    else:
                        cat.entries[key].group = True
                        cat.entries[key].members.update(_tok(s.get("member", "")))
                elif section.name == "firewall service custom":
                    key = scope, "service", name
                    for proto in ("tcp", "udp", "sctp"):
                        for pair in _tok(s.get(proto + "-portrange", "")):
                            dest, _, src = pair.partition(":")
                            cat.service(key, proto, dest, src)
                elif section.name in ("firewall policy", "firewall policy6"):
                    services = _tok(s.get("service", ""))
                    refs = [(role, (scope, "address", v)) for role, prop in (("source", "srcaddr"), ("destination", "dstaddr"))
                            for v in _tok(s.get(prop, ""))]
                    refs.extend(("service", (scope, "service", v)) for v in services)
                    cat.policies.append(Policy(f"{scope} / {section.name} {name} ({s.get('status', 'enable')})", refs))
    walk(forti_tree(text), "device")


def junos_catalog(cat, text):
    apps, policies, books = defaultdict(dict), defaultdict(dict), {}
    lines = _junos_lines(text)
    if not lines and "=== SHOW CONFIGURATION | DISPLAY SET ===" in text:
        lines = _junos_lines(text.partition("=== SHOW CONFIGURATION | DISPLAY SET ===")[0])
    for line in lines:
        try:
            t = [x for x in shlex.split(line)[1:] if x not in ("[", "]")]
        except ValueError:
            continue
        system = "device"
        if t[:1] == ["logical-systems"] and len(t) >= 3:
            system, t = "logical-system " + t[1], t[2:]
        if t[:2] == ["security", "address-book"] and len(t) >= 5:
            book, data = t[2], t[3:]
        elif t[:3] == ["security", "zones", "security-zone"] and t[4:5] == ["address-book"]:
            book, data = "zone " + t[3], t[5:]
            books[system, t[3]] = book
        else:
            book, data = None, []
        if book:
            scope = system + " / " + book
            if len(data) >= 3 and data[:2] == ["attach", "zone"]:
                books[system, data[2]] = book
            elif len(data) >= 3 and data[0] == "address":
                key = scope, "address", data[1]
                if len(data) >= 6 and data[2] == "range-address" and data[4] == "to":
                    cat.address(key, data[3], data[5])
                elif data[2] == "dns-name":
                    cat.fqdn(key, data[3] if len(data) > 3 else "")
                else:
                    cat.address(key, data[2])
            elif len(data) >= 4 and data[0] == "address-set" and data[2] in ("address", "address-set"):
                cat.entries[scope, "address", data[1]].group = True
                cat.entries[scope, "address", data[1]].members.update(data[3:])
        elif t[:2] == ["policy-options", "prefix-list"] and len(t) == 4:
            cat.address((system + " / prefix-list", "address", t[2]), t[3])
        elif t[:2] == ["applications", "application"] and len(t) >= 5:
            term, attrs = (t[4], t[5:]) if t[3] == "term" else ("", t[3:])
            if len(attrs) >= 2:
                apps[system, t[2], term][attrs[0]] = attrs[1:]
        elif t[:2] == ["applications", "application-set"] and len(t) >= 5:
            cat.entries[system, "service", t[2]].group = True
            cat.entries[system, "service", t[2]].members.update(t[4:])
        elif t[:3] == ["security", "policies", "from-zone"] and t[4:5] == ["to-zone"] and t[6:7] == ["policy"] and t[8:9] == ["match"] and len(t) >= 11:
            policies[system, t[3], t[5], t[7]].setdefault(t[9], []).extend(t[10:])
    with_terms = {(system, name) for system, name, term in apps if term}
    for (system, name, term), attrs in apps.items():
        if not term and (system, name) in with_terms:
            continue
        base = {**apps.get((system, name, ""), {}), **attrs}
        for proto in base.get("protocol", []):
            if proto not in ("tcp", "udp", "sctp"):
                continue
            for spec in base.get("destination-port", ["0-65535"]):
                cat.service((system, "service", name), proto, spec, " ".join(base.get("source-port", [])))
    for (system, src, dst, name), attrs in policies.items():
        services = attrs.get("application", [])
        refs = [("application", (system, "service", app)) for app in services]
        for prop, zone in (("source-address", src), ("destination-address", dst)):
            for addr in attrs.get(prop, []):
                local = system + " / " + books.get((system, zone), "global"), "address", addr
                key = local if local in cat.entries else (system + " / global", "address", addr)
                refs.append((prop, key))
        cat.policies.append(Policy(f"{system} / {src} → {dst} / policy {name}", refs))


def build_catalog(text, vendor=""):
    cat = Catalog()
    if vendor in ("fortios", "fortigate") or re.search(r"(?m)^\s*config (?:vdom|firewall |system )", text):
        forti_catalog(cat, text)
    elif vendor == "junos" or re.search(r"(?m)^\s*(?:=== SHOW CONFIGURATION|set (?:security|applications|policy-options) |(?:security|applications|policy-options) \{)", text):
        junos_catalog(cat, text)
    elif vendor in ("asa", "ios", "nxos") or re.search(r"(?m)^(?:object(?:-group)? |hostname |ASA Version |Cisco IOS|ip access-list )", text):
        cisco_catalog(cat, text)
    else:
        cat.notes.add("Unrecognized configuration format; object coverage is unavailable")
    return cat
