"""Compare named firewall resources and precedence within individual rule tables."""
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from difflib import SequenceMatcher
import json
import re

from fortios_config import FORTIOS, FORTI_TOKEN, PEM_START, comparison_lines
from junos_config import junos_commands


ACL = "ACL and policy"
ROUTE = "Static routes and routing policy"
DYNAMIC = "Routing protocols"
INTERFACE = "Interfaces and zones"
OBJECT = "Network and service objects"
GROUP = "Object groups"
NAT = "NAT and PAT"
VPN = "VPN"
POOL = "VPN and address pools"
TRUST = "Certificates and trust"
MANAGEMENT = "Device management and AAA"
LOGGING = "Logging"
THREAT = "Threat prevention"
CAPTURE = "Packet capture settings"
CATALOG = "FortiGuard catalog"
OTHER = "Other configuration"
TOKEN = r'(?:"(?:\\.|[^"\\])*"|[^\s"]+)'
MARKER = "=== SHOW CONFIGURATION | DISPLAY SET ==="
BRACE_MARKER = "=== SHOW CONFIGURATION ==="
JUNOS_BRACE_START = re.compile(r'^(?:(?:inactive:|protect:)\s+)*(?:[\w.-]+(?:\s+(?:"[^"]*"|[\w.\-:/]+))*\s*\{|version\s+\S+;)')
SHOW_ECHO = re.compile(r"^(?P<prompt>[\w@./:-]+(?:\s*\([\w.-]+\))?\s*[#>])\s*"
                       r"show (?:full-configuration|configuration(?:\s*\|\s*display set)?|running-config(?:uration)?)\s*$", re.I)
CAPTURE_ERROR = re.compile(r"^(?:%\s*(?:Invalid input|Incomplete command|Authorization failed|Permission denied|"
                           r"Unrecognized command)|Command fail\. Return code|command parse error|"
                           r"error: (?:permission denied|syntax error|command is not valid))\b|"
                           r"^(?:--More--|---\(more(?: \d+%)?\)---)(?:\s|$)", re.I)
NAMED_ACL = re.compile(r"^(?:ip|ipv6|mac) access-list ")
CISCO_VRF = r"(?:ip vrf|vrf (?:context|definition)) \S+"
CISCO_STATIC = r"(?:ipv6|ip) route(?: vrf \S+)? (?:\S+/\d+|\S+(?: \d+\.\d+\.\d+\.\d+)?)"
CISCO_BANNER = re.compile(r"^(banner (?:motd|login|exec|incoming|slip-ppp|prompt-timeout))\s+(.+)$")
FTD_RULE = re.compile(r"^access-list \S+ (?:remark rule-id (\d+):|advanced \S+ .+? rule-id (\d+)(?=\s|$))")
FTD_NOTE = ("FTD coverage: captured LINA CLI configuration. FMC policy intent, Snort intrusion, "
            "application and file inspection settings require separate policy evidence.")


def report_heading(title, divider="─"):
    return f" {title} ".center(78, divider)


@dataclass
class Snapshot:
    resources: dict = field(default_factory=lambda: defaultdict(lambda: defaultdict(list)))
    orders: dict = field(default_factory=lambda: defaultdict(list))
    notes: set = field(default_factory=set)
    incomplete: bool = False
    dialect: str = ""
    has_body: bool = False
    view: str = ""
    closing_marker: bool = False
    disputed_resources: set = field(default_factory=set)
    disputed_orders: set = field(default_factory=set)

    def record(self, section, key, row):
        self.has_body = True
        self.resources[section][key].append(row)

    def gap(self, note):
        self.notes.add(note)
        self.incomplete = True


# Each pattern matches a resource identity at the start of a command.
# Attribute values and names used inside descriptions cannot select a section.
def identities(pairs):
    return [(section, re.compile(pattern + r"(?=\s|$)", re.I)) for section, pattern in pairs]


CISCO = identities([
    (ACL, r"(?:(?:ip|ipv6|mac) access-list(?: (?:standard|extended|resequence))?|access-list) \S+"),
    (ACL, r"access-group \S+"),
    (ACL, r"(?:access-class|vlan access-map|class-map|policy-map|service-policy)\b.*"),
    (INTERFACE, r"(?:interface|nameif|zone(?:-pair)? security) \S+"),
    ("Security contexts", r"(?:context \S+|admin-context)"),
    ("High availability", r"failover group \d+|(?:failover|monitor-interface)(?: \S+)?"),
    (OBJECT, r"object (?:network|service) \S+"),
    (GROUP, r"object-group \S+ \S+"),
    (ROUTE, r"route \S+ \S+ \S+"),
    (ROUTE, CISCO_STATIC),
    (ROUTE, r"(?:(?:ip|ipv6) prefix-list|route-map|track|sla monitor) \S+"),
    (ROUTE, CISCO_VRF),
    (DYNAMIC, r"(?:ipv6 )?router (?:ospf(?:v?3)?|bgp|eigrp|rip(?:ng)?|is-?is)(?: \S+)?(?: vrf \S+)?"),
    (POOL, r"(?:ip|ipv6) local pool \S+"),
    (TRUST, r"(?:crypto (?:ca|pki) (?:certificate chain|trustpoint|certificate map)|ssl trust-point) \S+"),
    (VPN, r"(?:tunnel-group|group-policy|tunnel-group-map) \S+"),
    (VPN, r"crypto (?:dynamic-map|map) \S+(?: \d+)?"),
    (VPN, r"(?:crypto (?:ipsec|ikev[12]|isakmp)|webvpn|vpn-sessiondb)(?: \S+){0,2}"),
    (NAT, r"(?:ip nat|global|static)\s+\S+"),
    (LOGGING, r"logging (?:buffered|trap|console|monitor|history|facility|timestamp|enable|device-id|source-interface|queue)"),
    (MANAGEMENT, r"aaa (?:authentication|authorization|accounting) \S+"),
    (MANAGEMENT, r"(?:banner|radius server|tacacs server) \S+"),
    (MANAGEMENT, r"line (?:vty|con|console|aux|tty) \d+(?: \d+)?"),
    (MANAGEMENT, r"(?:username \S+|hostname|enable (?:password|secret)|passwd|aaa-server \S+|snmp-server \S+)"),
])

FORTI = identities([
    (ACL, r"firewall (?:policy6?|proxy-policy|security-policy|local-in-policy6?|acl6?|multicast-policy6?|shaping-policy)"),
    ("Destination NAT (VIPs)", r"firewall vip(?:6|grp6?)?"),
    ("Source NAT and PAT", r"firewall (?:ippool6?|central-snat-map)"),
    (GROUP, r"firewall (?:addrgrp6?|service group|internet-service-(?:group|custom-group))"),
    (CATALOG, r"firewall internet-service-(?:name|fortiguard)"),
    (OBJECT, r"firewall (?:address6?|service custom|internet-service-(?:custom|addition|append|extension|definition))"),
    (CAPTURE, r"firewall on-demand-sniffer"),
    (INTERFACE, r"system (?:interface|zone|switch-interface|virtual-switch)"),
    (ROUTE, r"(?:router (?:static6?|policy6?|route-map|prefix-list6?|access-list6?)|system (?:sdwan|virtual-wan-link))"),
    (DYNAMIC, r"router (?:ospf6?|bgp|rip(?:ng)?|isis)"),
    (TRUST, r"vpn certificate"),
    (VPN, r"vpn (?:ipsec|ssl|l2tp|pptp)"),
    (MANAGEMENT, r"(?:system (?:admin|accprofile|api-user|snmp|central-management)|user (?:ldap|local|group|radius|tacacs\+|saml|peer|setting))"),
    (LOGGING, r"log \S+"),
    (THREAT, r"(?:antivirus|ips|webfilter|application|dnsfilter|dlp|emailfilter|file-filter|waf|icap|ssh-filter) \S+"),
    (THREAT, r"firewall (?:ssl-ssh-profile|profile-group|profile-protocol-options)"),
    ("High availability", r"system ha(?:-monitor)?"),
    ("Network services", r"system (?:dns|vdom-dns|dns-database|dhcp6? (?:server|relay)|ntp)"),
    ("Firewall schedules", r"firewall schedule (?:group|onetime|recurring)"),
])

# These nested tables evaluate entries in configured order. FortiOS route-map
# rules, in contrast, use numeric IDs independently of their display order.
FORTI_ORDERED_CHILDREN = {
    ("system sdwan", "config service"), ("system virtual-wan-link", "config service"),
    ("ips sensor", "config entries"), ("webfilter urlfilter", "config entries"),
}

JUNOS = identities([
    (ACL, rf"security policies (?:from-zone {TOKEN} to-zone {TOKEN}|global) policy {TOKEN}"),
    (ACL, rf"firewall (?:family \S+ )?filter {TOKEN}(?: term {TOKEN})?"),
    (NAT, rf"security nat \S+ (?:rule-set {TOKEN}(?: rule {TOKEN})?|pool {TOKEN})"),
    (GROUP, rf"security (?:address-book {TOKEN}|zones security-zone {TOKEN} address-book) address-set {TOKEN}"),
    (OBJECT, rf"security (?:address-book {TOKEN}|zones security-zone {TOKEN} address-book) address {TOKEN}"),
    (GROUP, rf"applications application-set {TOKEN}"),
    (OBJECT, rf"applications application {TOKEN}"),
    (INTERFACE, rf"(?:interfaces|security zones security-zone) {TOKEN}"),
    (POOL, rf"access address-assignment pool {TOKEN}"),
    (TRUST, rf"security (?:pki|certificates) \S+(?: {TOKEN})?"),
    (VPN, rf"security (?:ike|ipsec|dynamic-vpn) \S+ {TOKEN}"),
    (THREAT, rf"security idp idp-policy {TOKEN} rulebase-\S+ rule {TOKEN}"),
    (THREAT, rf"security (?:screen ids-option|idp (?:idp-policy|custom-attack|custom-attack-group)|utm (?:utm-policy|feature-profile \S+)) {TOKEN}"),
    (LOGGING, rf"system syslog (?:(?:file|host|user) {TOKEN}|\S+)"),
    (LOGGING, rf"security log (?:stream {TOKEN}|\S+)"),
    (MANAGEMENT, rf"system (?:login (?:user|class) {TOKEN}|(?:radius-server|tacplus-server) {TOKEN}|services \S+|authentication-order|host-name|root-authentication)"),
    (MANAGEMENT, rf"(?:access profile {TOKEN}|snmp (?:trap-group {TOKEN}|v3 usm local-engine user {TOKEN}|\S+))"),
    (DYNAMIC, rf"protocols (?:bgp group {TOKEN}|ospf3? area {TOKEN})"),
    (DYNAMIC, r"protocols (?:ospf3?|bgp|ripng|rip|isis)"),
    (ROUTE, rf"routing-options (?:rib {TOKEN} )?static route {TOKEN}"),
    (ROUTE, rf"policy-options (?:prefix-list {TOKEN}|policy-statement {TOKEN}(?: term {TOKEN})?)"),
    (ROUTE, rf"policy-options (?:community|as-path|as-path-group|condition) {TOKEN}"),
])
JUNOS_SCOPE = re.compile(rf"^(?:(?:groups|logical-systems|routing-instances) {TOKEN} )+")
JUNOS_ROUTING = re.compile(rf"^(?:routing-options(?: (?:rib {TOKEN}|\S+))?|routing-instances {TOKEN})(?=\s|$)")
JUNOS_INSTANCE = re.compile(rf"(?:^| )routing-instances {TOKEN} $")
JUNOS_INSTANCE_ROUTE = re.compile(r"^(?:instance-type|instance-import|instance-export|route-distinguisher|"
                                  r"vrf-import|vrf-export|vrf-target|vrf-table-label)(?=\s|$)")

CERTIFICATE_FIELDS = {
    ("vpn certificate local", "certificate"), ("vpn certificate ca", "ca"),
    ("vpn certificate remote", "remote"), ("vpn certificate crl", "crl"),
    ("vpn certificate local", "csr"),
}


def forti_settings(table, section, line):
    parts = line.split(None, 2)
    if len(parts) != 3 or parts[0] != "set":
        return [line]
    _, name, value = parts
    if (table, name) in CERTIFICATE_FIELDS and value not in ('""', "''"):
        return [f"set {name} <encoded material present>"]
    if table == "system snmp community" and name == "name":
        return ["set name <protected value set>" if value not in ('""', "''") else line]
    group_members = section == GROUP and name in {"member", "exclude-member"}
    policy_members = section == ACL and name in {"srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "srcintf", "dstintf", "service"}
    if (group_members or policy_members) and re.fullmatch(rf"{FORTI_TOKEN}(?:\s+{FORTI_TOKEN})*", value):
        return [f"set {name} {member}" for member in re.findall(FORTI_TOKEN, value)]
    return [line]


def identify(line, patterns, fallback):
    for section, pattern in patterns:
        match = pattern.match(line)
        if match:
            return section, match[0]
    return OTHER, fallback


def parse_forti(lines, model):
    path = []
    for raw in comparison_lines(lines, model.notes):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if CAPTURE_ERROR.match(line):
            model.gap("The saved configuration includes a command or authorization failure.")
            continue
        # Preserve quoted names while normalizing whitespace between CLI tokens.
        if re.match(r"^(?:config|edit)\s", line):
            if not re.fullmatch(rf"{FORTI_TOKEN}(?:\s+{FORTI_TOKEN})*", line):
                model.gap("FortiOS capture contains an invalid table or entry declaration.")
                continue
            line = " ".join(re.findall(FORTI_TOKEN, line))
        if line in ("end", "next"):
            # 'end' may commit an edit and leave its config in one command.
            if line == "end" and path and path[-1].startswith("edit "):
                path.pop()
            kind = "edit " if line == "next" else "config "
            if path and path[-1].startswith(kind):
                path.pop()
            else:
                model.gap("FortiOS capture has unmatched table delimiters.")
            continue
        if line in ("config", "edit") or (line.startswith("edit ") and
                (not path or not path[-1].startswith("config ") or not re.fullmatch(FORTI_TOKEN, line[5:]))):
            model.gap("FortiOS capture contains an invalid table or entry declaration.")
            continue
        if not path and line.startswith(("set ", "unset ")):
            model.gap("FortiOS capture contains a setting outside its table.")
            continue
        header = line.startswith(("config ", "edit "))
        if header:
            path.append(line)
        tables = [p[7:] for p in path if p.startswith("config ") and p not in ("config vdom", "config global")]
        table = tables[0] if tables else ""
        section, _ = identify(table, FORTI, table)
        table_path = " / ".join(path)
        if line.startswith("config "):
            model.has_body = True
            continue
        if line.startswith("edit "):
            # Policy ID identifies a record. Its position belongs to the containing
            # table, including VDOM and any enclosing edit, not to the whole file.
            parent = path[-2] if len(path) > 1 else ""
            # Backups can declare the VDOM list first and reopen each VDOM
            # around its configuration. A repeated wrapper names the same VDOM.
            if parent == "config vdom" and table_path in model.resources[section]:
                continue
            if (parent == "config " + table and
                    (section == ACL or table in ("firewall central-snat-map", "router policy", "router policy6"))
                    or (table, parent) in FORTI_ORDERED_CHILDREN):
                model.orders[section, " / ".join(path[:-1])].append(line)
            model.record(section, table_path, table_path)
        else:
            for setting in forti_settings(table, section, line):
                model.record(section, table_path or "Global settings", " / ".join([*path, setting]))
    if path or any("unterminated" in note for note in model.notes):
        model.gap("FortiOS capture ended inside a table or multiline setting.")


CATALOG_ROOT = re.compile(rf"(?:^| / )config firewall internet-service-(?P<table>name|fortiguard) / edit {FORTI_TOKEN}(?= / |$)")


def forti_catalog_entries(model):
    entries = defaultdict(dict)
    for key, rows in model.resources.pop(CATALOG, {}).items():
        root = CATALOG_ROOT.search(key)
        if root:
            entries[key[:root.end()]][key] = rows
        else:
            model.resources[OBJECT][key] = rows
    return entries


def forti_generated_entry(root, entries):
    settings = [row[len(root) + 3:] for rows in entries.values() for row in rows if row != root]
    table = CATALOG_ROOT.search(root)["table"]
    if table == "name":
        # Location-based and explicitly customized definitions remain configuration.
        return bool(any(re.fullmatch(r"set internet-service-id \d+", row) for row in settings)
                    and all(re.fullmatch(r"set (?:type default|internet-service-id \d+|(?:city|country|region)-id 0)", row)
                            for row in settings))
    # A FortiGuard edit can include local FQDN overrides. Recognize only the
    # built-in marker and the empty IPv4/IPv6 skeleton seen in full backups.
    marker = 'set comment "Built-in fqdn entry from Fortiguard"'
    skeleton = r"config entry / edit (?:(?:4|6)(?: / set protocol 0)?|4 / set addr-mode ipv4|6 / set addr-mode ipv6)"
    return marker in settings and all(row == marker or re.fullmatch(skeleton, row) for row in settings)


def forti_catalog_changes(old, new):
    before, after = forti_catalog_entries(old), forti_catalog_entries(new)
    counts = Counter()
    for root in before.keys() | after.keys():
        a, b = before.get(root, {}), after.get(root, {})
        if (not a or forti_generated_entry(root, a)) and (not b or forti_generated_entry(root, b)):
            if a.keys() != b.keys() or any(Counter(rows) != Counter(b[key]) for key, rows in a.items()):
                counts["modified" if a and b else "added" if b else "removed"] += 1
        else:
            old.resources[OBJECT].update(a)
            new.resources[OBJECT].update(b)
    return ", ".join(f"{counts[action]} {action}" for action in ("added", "removed", "modified") if counts[action])


PROTECTED = "<protected value set>"
PASSWORD = re.compile(
    rf"(?P<field>\b(?:password|passwd|secret|pre-shared-key|encrypted-password|authentication-key|"
    rf"authentication-password|privacy-password|privacy-key|key-string|ldap-login-password|"
    rf"radius-common-pw|tacacs-server key|radius-server key|failover (?:ipsec pre-shared-key|key)|"
    rf"isakmp key|message-digest-key \d+ md5|ospf authentication-key|snmp-server community|"
    rf"ntp authentication-key \d+ (?:md5|sha\d*)))(?P<level> level \d+)?"
    rf"\s+(?:(?:[0456789]|hex|hexadecimal|ascii-text|cipher|encrypted)\s+)?{TOKEN}", re.I)
HASH = re.compile(r'\$(?:1|2[aby]|[45689]|14)\$[^\s";]+', re.I)


def mask_value(match):
    return match["field"] + (match["level"] or "") + " " + PROTECTED


IOS_SNMP_ENDPOINT = re.compile(rf"^snmp-server host \S+(?: vrf \S+)?(?: informs| traps)?"
                               rf"(?: version (?P<version>1|2c|3))? (?P<value>{TOKEN})(?=\s|$)")


def protected_cli(line, junos=False, parent="", ios=False):
    if junos:
        # Junos types a PSK as ascii-text or hexadecimal. Community names
        # are credentials only under SNMP, not under routing policy.
        line = re.sub(rf"(\bsnmp community) {TOKEN}", r"\1 " + PROTECTED, line)
        line = re.sub(rf"(\bsecurity certificates local {TOKEN} (?:certificate|private-key)) .+$",
                      r"\1 <encoded material present>", line)
    elif re.match(r"^(?:snmp-server (?:host|host-group)|snmp-server user)\s", line):
        endpoint = IOS_SNMP_ENDPOINT.match(line)
        if endpoint and (ios or endpoint["version"]):
            if endpoint["version"] == "3":
                return line  # The notification target names a USM user and security level.
            return line[:endpoint.start("value")] + PROTECTED + line[endpoint.end("value"):]
        line = re.sub(rf"(\bcommunity|\bauth \S+|\bpriv(?:acy)? (?:aes(?: \d+)?|des|3des)) "
                      rf"(?:(?:0|8) )?{TOKEN}", r"\1 " + PROTECTED, line, flags=re.I)
    elif line.startswith("key ") and parent.startswith(("aaa-server ", "tacacs server ", "radius server ")):
        return "key " + PROTECTED
    elif parent.startswith("context ") and line.startswith("config-url "):
        return re.sub(r"(://[^/@:\s]+:)[^/\s]*@", r"\1" + PROTECTED + "@", line)
    elif re.match(r"^(?:radius-server|tacacs-server|aaa-server) host ", line) or line.startswith("aaa-server "):
        return re.sub(rf"(\bkey) (?:[067] )?{TOKEN}", r"\1 " + PROTECTED, line)
    elif re.match(r"^username \S+\s", line, re.I):
        owner, name, attributes = line.split(None, 2)
        attributes = PASSWORD.sub(mask_value, attributes)
        return f"{owner} {name} " + HASH.sub("<protected hash>", attributes)
    # Restrict value masking to credential commands. An address object named
    # "password", or a reference to it in an ACL, is ordinary configuration.
    if junos:
        credential = re.search(r"\b(?:system login|system root-authentication|snmp|access profile|"
                               r"radius-server|tacplus-server|protocols|security ike|authentication-key-chains)\b", line)
    else:
        credential = re.match(r"^(?:username|enable|password|passwd|secret|neighbor|(?:ip )?ospf|"
                              r"key-string|(?:ikev[12] )?(?:local-authentication |remote-authentication )?pre-shared-key|"
                              r"crypto isakmp key|snmp-server|standby \d+ authentication|failover|tacacs-server|radius-server|"
                              r"ldap-login-password|radius-common-pw|ntp authentication-key|authentication-key)\b", line, re.I)
    if credential:
        line = PASSWORD.sub(mask_value, line)
    return HASH.sub("<protected hash>", line)


CAPTURE_NOISE = re.compile(r"^(?::(?:$| (?:Saved|Written by|Serial Number:|Hardware:))|"
                           r"Cryptochecksum:|Building configuration\.\.\.|Current configuration\s*:|"
                           r"! ?(?:Last configuration change|NVRAM config last updated|Time:|Command:))", re.I)


def banner_rows(name, value, delimiter, remaining, model):
    """Keep each literal IOS banner line, including spaces and empty lines."""
    yield name
    first, closing, _ = value[len(delimiter):].partition(delimiter)
    if first:
        yield name + " / " + json.dumps(first, ensure_ascii=False)
    if closing:
        return
    for raw in remaining:
        content, closing, _ = raw.partition(delimiter)
        if content or not closing:
            yield name + " / " + json.dumps(content, ensure_ascii=False)
        if closing:
            return
    model.gap("Cisco IOS banner ended without its closing delimiter.")


def cli_lines(lines, model, cisco=False, ios=False):
    """Consume encoded material before indentation, classification or rendering."""
    chain = certificate = False
    pem_end = None
    remaining = iter(lines)
    for raw in remaining:
        line = raw.strip()
        if pem_end:
            if pem_end in line:
                pem_end = None
            continue
        if cisco and not certificate:
            banner = CISCO_BANNER.match(raw)
            if banner:
                value = banner[2]
                delimiter = "^C" if value.startswith("^C") else value[0]
                if ios or delimiter in ("^C", "\x03"):
                    yield from banner_rows(banner[1], value, delimiter, remaining, model)
                    continue
            if CAPTURE_ERROR.match(line):
                model.gap("The Cisco configuration includes a command or authorization failure.")
                return
        pem = PEM_START.search(line)
        if pem:
            end = f"-----END {pem[1]}-----"
            pem_end = None if end in line else end
            yield raw[:raw.index(pem[0])].rstrip(' "') + " <encoded material present>"
            continue
        if certificate:
            if line == "quit":
                certificate = False
                continue
            if not line or re.fullmatch(r"[\da-fA-F\s]+", line):
                continue
            model.gap("Cisco certificate record ended without its quit delimiter.")
            certificate = False
        if line.startswith(("crypto ca certificate chain ", "crypto pki certificate chain ")):
            chain = True
        elif chain and re.match(r"^certificate(?: (?:ca|self-signed|ra-sign|ra-encrypt))? \S+$", line):
            certificate = True
            yield " " + re.sub(r" \S+$", " <encoded material present>", line)
            continue
        elif line and not raw[0].isspace():
            chain = False
        if line and not CAPTURE_NOISE.match(line):
            yield raw
    if certificate or pem_end:
        model.gap("Capture ended inside certificate or key material.")


def parse_cisco(lines, model):
    stack = []
    context = ""
    ios = model.view == "IOS-style version header"
    for raw in cli_lines(lines, model, cisco=True, ios=ios):
        line = raw.strip()
        depth = len(raw) - len(raw.lstrip())
        while stack and stack[-1][0] >= depth:
            stack.pop()
        if line in ("!", "end", "exit", "exit-address-family", ": end") or line.startswith("!"):
            continue
        if re.fullmatch(r"changeto (?:context \S+|system)", line):
            context = line + " / "
            stack.clear()
            continue
        parents = [p for _, p in stack]
        root = parents[0] if parents else ""
        line = protected_cli(line, parent=root, ios=ios)
        line = re.sub(r"^(access-list \S+) line \d+ ", r"\1 ", line)
        if re.match(r"^access-list \S+ (?:(?:advanced|extended|standard) )?(?:permit|deny|trust) ", line):
            line = re.sub(r"\s*\(hitcnt=\d+\)(?:\s+0x[\da-fA-F]+)?$", "", line)
        if NAMED_ACL.match(root):
            line = re.sub(r"^(?:sequence )?\d+ (?=(?:permit|deny|remark)\b)", "", line)
        section, key = identify(root or line, CISCO, root or "Global commands")
        scope = None
        if re.match(r"^(?:FTD Version|NGFW Version|Cisco (?:Firepower|Secure Firewall) Threat Defense)\b", line, re.I):
            model.notes.add(FTD_NOTE)
        if section == "Security contexts":
            model.notes.add("ASA security context declarations describe the system configuration. "
                            "Each context requires its own captured configuration.")
        if rule := re.fullmatch(r"route-map (\S+) (?:permit|deny) (\d+)", root or line):
            key = f"route-map {rule[1]} sequence {rule[2]}"
        if not parents and line.startswith("access-group "):
            binding = re.fullmatch(r"access-group \S+ (global|(?:in|out) interface \S+)(?: (.*))?", line)
            if binding:
                plane = " control-plane" if "control-plane" in (binding[2] or "").split() else ""
                key = "ACL binding " + binding[1] + plane
        elif not parents and line.startswith("service-policy "):
            binding = re.fullmatch(r"service-policy \S+ (global|interface \S+)(?: fail-close)?", line)
            if binding:
                key = "Service policy binding " + binding[1]
        if (root or line).startswith("access-list ") or (
            parents and NAMED_ACL.match(root)
        ):
            scope = key
            ftd = FTD_RULE.match(line)
            if ftd:
                key += " rule-id " + (ftd[1] or ftd[2])
                model.notes.add(FTD_NOTE)
        if re.match(r"^nat (?:\(|(?:\d+ |after-auto )*source )", line):
            section = NAT
            if root.startswith("object network "):
                key = root + " (object NAT)"
            else:
                manual = re.match(r"^(nat(?: \([^)]+\))?) (?:\d+ )?(after-auto )?(?:\d+ )?(?=source )", line)
                if manual:
                    scope = "After-auto manual NAT" if manual[2] else "Manual NAT"
                    line = manual[1] + " " + (manual[2] or "") + line[manual.end():]
                    translation = line.partition(" description ")[0]
                    if " destination static " in translation:
                        key = scope + " (twice NAT with destination translation)"
                    elif " pat-pool " in translation or re.search(r"source dynamic \S+ interface\b", translation):
                        key = scope + " (source PAT)"
                    else:
                        key = scope
                else:
                    key = "NAT rules"
        elif section == OTHER:
            # Retain order for unmodelled syntax within its command family.
            # Unrelated top-level families can move freely in a backup.
            key = root or line.split(None, 1)[0]
            scope = " / ".join(parents) or key
        elif section == DYNAMIC:
            # Peers and prefixes can be reused across address families of one process.
            path = [*parents, line]
            for index, command in enumerate(path[1:], 1):
                if command.startswith(("address-family ", "vrf ")):
                    key = " / ".join(path[:index + 1])
        elif parents and re.fullmatch(CISCO_VRF, root):
            route = re.match(CISCO_STATIC + r"(?=\s|$)", line)
            if route:
                key = " / ".join([*parents, route[0]])
            elif not line.startswith(("route-target ", "rd ", "address-family ")):
                scope = " / ".join(parents)
        elif key.startswith("banner ") and line != key:
            scope = key
        elif root.startswith("policy-map "):
            child = parents[1] if len(parents) > 1 else line
            if child.startswith("class "):
                key = root + " / " + child
                if len(parents) == 1:
                    scope = root
        row = context + " / ".join([*parents, line])
        # ASA may reopen an existing object later solely to print its NAT.
        # Keep that object's existence once, and still visit every child.
        if parents or not line.startswith("object network ") or context + key not in model.resources[section]:
            model.record(section, context + key, row)
        if scope:
            model.orders[section, context + scope].append(row)
        stack.append((depth, line))


JUNOS_ORDERED_FIELDS = {"import", "export", "vrf-import", "vrf-export", "instance-import", "instance-export",
                        "authentication-order", "apply-groups", "input-list", "output-list"}
JUNOS_MEMBER_FIELDS = {"source-address", "destination-address", "source-port", "destination-port",
                       "application", "application-set", "protocol", "address", "address-set"}


def junos_rows(command):
    """Expand leaf lists whose per-member meaning is known in both capture forms."""
    if "[" in command and command[-1] == "]":
        index = command.index("[")
        if (index >= 2 and index + 2 < len(command)
                and command[index - 1] in JUNOS_ORDERED_FIELDS | JUNOS_MEMBER_FIELDS):
            for value in command[index + 1:-1]:
                yield [*command[:index], value]
            return
    yield command


def parse_junos(lines, model):
    seen = set()
    for command in junos_commands(lines, model):
        for words in junos_rows(command):
            # Mask a quoted PEM payload as a unit, including embedded newlines.
            words = ["<encoded material present>" if word.lstrip('" \n').startswith("-----BEGIN ") else word
                     for word in words]
            source = " ".join(words)
            line = protected_cli(source, junos=True)
            if line != source or "<redacted>" in words or "<encoded material present>" in words:
                model.notes.add("Junos recognized credentials, annotated secrets and encoded payloads compare by presence.")
            verb, body = line.split(" ", 1)
            prefix = JUNOS_SCOPE.match(body)
            scope = prefix[0] if prefix else ""
            statement = body[len(scope):]
            section, identity = identify(statement, JUNOS, statement.split()[0])
            retain_order = section == OTHER
            if retain_order:
                if routing := JUNOS_ROUTING.match(statement):
                    section, identity = ROUTE, routing[0]
                elif JUNOS_INSTANCE.search(scope) and JUNOS_INSTANCE_ROUTE.match(statement):
                    section = ROUTE
            key = scope + identity
            model.record(section, key, line)
            order = re.fullmatch(rf"(.+) (?:policy|rule|term) {TOKEN}", key)
            if verb == "set" and order and key not in seen and section in (ACL, NAT, ROUTE, THREAT):
                model.orders[section, order[1]].append(key)
                seen.add(key)
            if verb == "set" and len(words) >= 3 and words[-2] in JUNOS_ORDERED_FIELDS:
                # Each list belongs to one statement, including its group, VRF and neighbor.
                parent = protected_cli(" ".join(words[1:-1]), junos=True)
                model.orders[section, parent].append(line)
            elif retain_order and verb == "set":
                model.orders[section, key].append(line)


def junos_view(lines, label):
    model = Snapshot(dialect="Junos", view=label)
    parse_junos(lines, model)
    return model


def dual_junos_snapshot(lines, split):
    brace = junos_view(lines[:split], "hierarchical CLI")
    flat = junos_view(lines[split + 1:], "display set")
    if brace.incomplete or not brace.has_body:
        flat.notes.add("The hierarchical Junos view was empty or incomplete.")
        return flat
    if flat.incomplete or not flat.has_body:
        brace.notes.add("The display-set Junos view was empty or incomplete.")
        return brace
    flat.view = "display set, cross-checked against hierarchical CLI"
    for section in brace.resources.keys() | flat.resources.keys():
        left, right = brace.resources.get(section, {}), flat.resources.get(section, {})
        for key in left.keys() | right.keys():
            if Counter(left.get(key, ())) != Counter(right.get(key, ())):
                flat.disputed_resources.add((section, key))
    for table in brace.orders.keys() | flat.orders.keys():
        if brace.orders.get(table, []) != flat.orders.get(table, []):
            flat.disputed_orders.add(table)
    return flat


def snapshot(text):
    model = Snapshot()
    lines = text.splitlines()
    if len(lines) >= 4 and lines[1].startswith("# CONFIG BACKUP:") and lines[2].startswith("# DATE:"):
        lines = lines[4:]
    # Inspect the capture preamble only. Banners and quoted fields can contain
    # complete commands from a different platform.
    first = ""
    prompt = ""
    body_start = 0
    for index, raw in enumerate(lines):
        candidate = raw.strip()
        if not candidate or candidate.startswith(("!", ":")) or CAPTURE_NOISE.match(candidate):
            continue
        if candidate.startswith("#") and not candidate.startswith("#config-version="):
            continue
        echo = SHOW_ECHO.fullmatch(candidate)
        if echo:
            prompt = echo["prompt"].strip()
            body_start = index + 1
            continue
        first = candidate
        break
    if prompt:
        lines = lines[body_start:]
        while lines and not lines[-1].strip():
            lines.pop()
        if lines and lines[-1].strip() == prompt:
            lines.pop()
    if first in (BRACE_MARKER, MARKER):
        if MARKER in lines:
            return dual_junos_snapshot(lines, lines.index(MARKER))
        return junos_view(lines, "hierarchical CLI")
    if first.startswith(("{", "[", "<", "---", "$ANSIBLE_VAULT;")):
        model.gap("The saved input is a structured export or envelope outside the supported CLI formats.")
        return model
    if FORTIOS.match(first):
        model.dialect = "FortiOS"
        parse_forti(lines, model)
    elif re.match(r"^(?:set|deactivate|activate|protect|unprotect)\s", first):
        return junos_view(lines, "display set")
    elif first.startswith("/*") or (not first.startswith("banner ") and JUNOS_BRACE_START.match(first)):
        return junos_view(lines, "hierarchical CLI")
    else:
        model.dialect = "CLI"
        last = next((raw.strip() for raw in reversed(lines) if raw.strip() and raw.strip() != "!"), "")
        model.closing_marker = last in ("end", ": end")
        if re.match(r"^version \d+\.\d+", first):
            model.view = "IOS-style version header"
        elif first.startswith("ASA Version "):
            model.view = "ASA version header"
        elif first.startswith(("FTD Version ", "NGFW Version ", "Cisco Firepower Threat Defense", "Cisco Secure Firewall Threat Defense")):
            model.view = "Threat Defense version header"
        parse_cisco(lines, model)
    return model


def placements(before, after):
    """Return changed entries with their old and new zero-based positions."""
    if before == after:
        return []
    # Pure insertion/deletion (including repeated remarks) can be proven
    # in one pass and cannot have changed the relative order of survivors.
    if len(before) != len(after):
        inserting = len(before) < len(after)
        shorter, longer = (before, after) if inserting else (after, before)
        matched, changes = 0, []
        for i, row in enumerate(longer):
            if matched < len(shorter) and row == shorter[matched]:
                matched += 1
            else:
                changes.append((row, None, i) if inserting else (row, i, None))
        if matched == len(shorter):
            return changes
    available = defaultdict(deque)
    for i, row in enumerate(before):
        available[row].append(i)
    current = [None] * len(after)
    # For example, removing the first A from A B A must leave B A in place.
    # Use neighbouring rules to disambiguate identical occurrences only when
    # their multiplicity changed. Trim equal edges before sequence alignment.
    counts = Counter(after)
    if any(len(indices) != counts[row] and min(len(indices), counts[row]) > 0
           and max(len(indices), counts[row]) > 1 for row, indices in available.items()):
        start, old_end, new_end = 0, len(before), len(after)
        while start < min(old_end, new_end) and before[start] == after[start]:
            current[start] = start
            start += 1
        while min(old_end, new_end) > start and before[old_end - 1] == after[new_end - 1]:
            old_end -= 1
            new_end -= 1
            current[new_end] = old_end
        # Use rare surrounding commands as anchors in large ambiguous runs.
        matcher = SequenceMatcher(None, before[start:old_end], after[start:new_end])
        for a, b, size in matcher.get_matching_blocks():
            for offset in range(size):
                current[start + b + offset] = start + a + offset
        used = set(current)
        for row, indices in available.items():
            available[row] = deque(i for i in indices if i not in used)
    for i, row in enumerate(after):
        if current[i] is None and available[row]:
            current[i] = available[row].popleft()

    # With the old positions assigned, a longest increasing subsequence gives
    # the largest group that retained relative order in O(n log n).
    tails, indices, previous = [], [], {}
    for i, position in enumerate(current):
        if position is None:
            continue
        j = bisect_left(tails, position)
        previous[i] = indices[j - 1] if j else None
        if j == len(tails):
            tails.append(position)
            indices.append(i)
        else:
            tails[j], indices[j] = position, i
    fixed = set()
    i = indices[-1] if indices else None
    while i is not None:
        fixed.add(i)
        i = previous[i]
    matched = set(current)
    results = [(row, i, None) for i, row in enumerate(before) if i not in matched]
    for i, old in enumerate(current):
        if i in fixed:
            continue
        results.append((after[i], old, i))
    return results


def section_order(old, new, section):
    insertions, removals, moves = defaultdict(deque), defaultdict(deque), []
    scopes = {scope for cat, scope in old.orders.keys() | new.orders.keys() if cat == section}
    for scope in sorted(scopes):
        if (section, scope) in old.disputed_orders or (section, scope) in new.disputed_orders:
            continue
        baseline = old.orders.get((section, scope), [])
        entries = new.orders.get((section, scope), [])
        for row, prior, i in placements(baseline, entries):
            key = scope + " / " + row if new.dialect == "FortiOS" else row
            if prior is None:
                insertions[key].append(f"Position {i + 1} in {scope}")
            elif i is None:
                removals[key].append(f"Baseline position {prior + 1} in {scope}")
            else:
                anchor = f"after {entries[i - 1]}" if i else "first"
                action = "Capture order changed in" if section == OTHER else "Moved in"
                moves.append(f"{action} {scope} | {row} is now {anchor} (was #{prior + 1}, now #{i + 1})")
    return insertions, removals, moves


def changed_units(section, key, records):
    """Count content records, excluding the declaration printed in the resource heading."""
    units = Counter()
    table = key.rsplit(" / ", 1)[-1]
    flat_acl = section == ACL and re.fullmatch(r"access-list \S+(?: rule-id \d+)?", table)
    ftd_remark = key.rpartition(" rule-id ")[0] + " remark " if flat_acl and " rule-id " in table else None
    named_acl = section == ACL and NAMED_ACL.match(table)
    for row in records:
        if row == key:
            continue
        setting = row.rsplit(" / ", 1)[-1]
        if ftd_remark and row.startswith(ftd_remark):
            unit = "ACL remark"
        elif flat_acl or (named_acl and re.match(r"^(?:permit|deny|remark|evaluate|dynamic)\b",
                                              row.removeprefix(key + " / "))):
            unit = "ACL entry"
        elif section == GROUP and setting.startswith((
                "network-object ", "group-object ", "service-object ", "port-object ",
                "protocol-object ", "icmp-object ", "set member ", "set exclude-member ")):
            unit = "group member"
        elif section == NAT and setting.startswith(("nat ", "ip nat ")):
            unit = "NAT rule"
        else:
            unit = "configuration line"
        units[unit] += 1
    return units


def count_label(count, action, unit):
    singular, plural = unit
    return f"{count} {singular if count == 1 else plural} {action}" if count else ""


def unit_tally(added, removed, include_lines=True):
    labels = []
    units = [("ACL entry", "ACL entries"), ("ACL remark", "ACL remarks"),
             ("group member", "group members"), ("NAT rule", "NAT rules")]
    if include_lines:
        units.append(("configuration line", "configuration lines"))
    for singular, plural in units:
        for count, action in ((added[singular], "added"), (removed[singular], "removed")):
            label = count_label(count, action, (singular, plural))
            if label:
                labels.append(label)
    return ", ".join(labels)


def capture_coverage(before, after, old, new):
    left, right = before.splitlines(), after.splitlines()
    delta = Counter(left)
    delta.subtract(right)
    removed = sum(n for n in delta.values() if n > 0)
    added = -sum(n for n in delta.values() if n < 0)
    if added or removed:
        outcome = f"{removed} baseline-only, {added} current-only (including repeated occurrences)"
    elif left != right:
        outcome = "same line contents and counts, different sequence"
    else:
        outcome = "identical line contents and sequence"
    rows = [report_heading("Capture coverage"), f"Physical lines: baseline {len(left)}, current {len(right)}",
            "Literal line comparison: " + outcome,
            "This count includes headers, whitespace, comments and protected material. Line endings are normalized."]
    for side, model in (("Baseline", old), ("Current", new)):
        rows.append(f"{side} parser: {model.dialect or 'unavailable'}" + (f" ({model.view})" if model.view else ""))
        for section, key in sorted(model.disputed_resources):
            rows.append(f"  {side} Junos views disagree on resource: {section} | {key}")
        for section, scope in sorted(model.disputed_orders):
            rows.append(f"  {side} Junos views disagree on order: {section} | {scope}")
    sections = sorted(old.resources.keys() | new.resources.keys())
    if sections:
        rows.append("Normalized records by module (baseline → current). One setting can produce multiple records.")
        for section in sections:
            counts = [sum(map(len, m.resources.get(section, {}).values())) for m in (old, new)]
            rows.append(f"  {section}: {counts[0]} → {counts[1]}")
    if OTHER in sections:
        rows.append("Other configuration retains unclassified commands. Their device-specific meaning is unverified.")
    return rows


def strict_record_subset(candidate, reference):
    sizes = [sum(len(rows) for module in model.resources.values() for rows in module.values())
             for model in (candidate, reference)]
    return sizes[0] < sizes[1] and all(
        Counter(rows) <= Counter(reference.resources.get(section, {}).get(key, ()))
        for section, module in candidate.resources.items() for key, rows in module.items())


def compare_config(before, after):
    old, new = snapshot(before), snapshot(after)
    coverage = capture_coverage(before, after, old, new)
    notes = sorted(old.notes | new.notes)
    if old.incomplete or new.incomplete or not old.has_body or not new.has_body:
        reasons = []
        for side, model in (("Baseline", old), ("Current", new)):
            if model.incomplete or not model.has_body:
                reasons.extend(f"{side}: {note}" for note in sorted(model.notes or {"Empty configuration body."}))
        return ["Running config: comparison unavailable (incomplete or empty configuration body)", *reasons], [*coverage, *reasons]
    if old.dialect != new.dialect:
        return ["Running config: comparison unavailable (different configuration formats)"], [*coverage, *notes]
    if old.dialect == "CLI" and old.view and new.view and old.view != new.view:
        return ["Running config: comparison unavailable (different Cisco platform headers)"], [*coverage, *notes]
    if old.dialect == "CLI" and old.closing_marker != new.closing_marker:
        marked, unmarked = (old, new) if old.closing_marker else (new, old)
        # Historical collectors can omit the terminator. Its absence combined
        # with a strict subset of records makes apparent removals uncertain.
        if strict_record_subset(unmarked, marked):
            side = "current" if old.closing_marker else "baseline"
            reason = f"The {side} CLI capture lacks the other capture's closing marker and contains only a subset of its records."
            return ["Running config: comparison unavailable (possible partial Cisco capture)", reason], [*coverage, reason, *notes]
    catalog = forti_catalog_changes(old, new) if old.dialect == "FortiOS" else ""
    disputed = old.disputed_resources | new.disputed_resources
    summary, detail = [], []
    for section in sorted(old.resources.keys() | new.resources.keys()):
        a, b = old.resources[section], new.resources[section]
        counts, rows = Counter(), []
        additions, removals = Counter(), Counter()
        insertions, removals_at, moves = section_order(old, new, section)
        for key in sorted(a.keys() | b.keys()):
            if (section, key) in disputed:
                continue
            baseline, current = Counter(a.get(key, ())), Counter(b.get(key, ()))
            if baseline == current:
                continue
            removed = list((baseline - current).elements())
            added = list((current - baseline).elements())
            added_units = changed_units(section, key, added)
            removed_units = changed_units(section, key, removed)
            additions.update(added_units)
            removals.update(removed_units)
            action = "Updated" if key in a and key in b else "Added" if key in b else "Removed"
            counts[action.lower()] += 1
            delta = unit_tally(added_units, removed_units)
            if rows:
                rows.append("")
            rows.append(f"{action}  {key}" + (f" | {delta}" if delta else ""))
            for sign, changed, positions in (("-", removed, removals_at), ("+", added, insertions)):
                if positions.get(key) and key not in changed:
                    rows.append(positions[key].popleft())
                for row in changed:
                    if positions.get(row):
                        rows.append(positions[row].popleft())
                    rows.append(sign + row)
        if moves:
            counts["moved"] = len(moves)
            if rows:
                rows.append("")
            rows.extend(moves)
        if rows:
            tally = [
                count_label(counts[action], "reordered in capture" if action == "moved" and section == OTHER else action,
                            ("entry", "entries") if action == "moved" else ("resource", "resources"))
                for action in ("added", "removed", "updated", "moved")
            ]
            summary.append(f"  {section} | " + ", ".join(filter(None, tally)))
            if units := unit_tally(additions, removals, include_lines=False):
                summary.append(f"    {units}")
            if detail:
                detail.append("")
            detail.extend([report_heading(section), *rows])
    outcome = "changes by section" if summary or catalog else "no differences in compared settings"
    if disputed or old.disputed_orders or new.disputed_orders:
        if not summary:
            outcome = "no changes confirmed in agreed records"
        summary.append("Partial configuration comparison: Junos views disagree. Disputed resources or ordering are listed in the details.")
    summary.insert(0, "Running config: " + outcome)
    if catalog:
        line = f"FortiGuard catalog | generated definitions changed ({catalog})"
        summary.append(line)
        if detail:
            detail.append("")
        detail.append(line)
    if detail and notes:
        detail.append("")
    if FTD_NOTE in notes:
        summary.append(FTD_NOTE)
    return summary, [*detail, *notes, *([""] if detail or notes else []), *coverage]
