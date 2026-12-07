"""Option 8 regressions. All device data and report writers are temporary fixtures."""
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

# This suite runs in its own interpreter. Block production readers for the
# entire process, including lazy imports inside the routing and ACL engines.
sys.modules["lab_vault_helper"] = None
sys.modules["lab_ip_locator_core"] = None

import check
from archive import Archive, Source, device_identity
from changes import acl_records, cisco_bgp_summary_records, compare_device, health_changes, record_delta, route_lines, route_records
from config_diff import ACL, GROUP, INTERFACE, LOGGING, MANAGEMENT, NAT, OBJECT, VPN, compare_config
from cisco_diff_checks import CiscoDiffChecks
from fortios_diff_checks import FortiOSDiffChecks
from junos_diff_checks import JunosDiffChecks
from objects import build_catalog
from lab_capture_text import CaptureFormatError, read_capture_text

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import path_resolver as pr
import direction_detector
import acl_engine
from acl_walker import HopCheckResult, WalkResult, asa_inbound_result, walk_fortigate
from interface_resolver import resolve_fortigate
from inbound_resolver import InboundResolver
from ipsec_resolver import IPsecResolver
import report
from vendors import asa_parser, fortigate_parser, ios_parser


def setUpModule():
    root = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(root.cleanup)
    env = patch.dict(os.environ, {"LAB_ANSIBLE_WAREHOUSE": root.name,
                                  "LAB_ANSIBLE_CONFIG_FILE": str(Path(root.name) / "no-config")})
    env.start()
    unittest.addModuleCleanup(env.stop)
    if pr.locator_core is not None or direction_detector.locator_core is not None:
        raise AssertionError("Production locator imported in fixture suite")


class ObjectChecks(unittest.TestCase):
    def test_fortinet_scopes_policy_service_and_cycle(self):
        config = """config vdom
edit blue
 config firewall address
  edit "App server"
   set subnet 192.0.2.7 255.255.255.255
  next
 end
 config firewall addrgrp
  edit Apps
   set member "App server" Outer
  next
  edit Outer
   set member Apps
  next
 end
 config firewall service custom
  edit Web
   set tcp-portrange 443-445:1024-65535
  next
 end
 config firewall service group
  edit HTTPS
   set member Web
  next
 end
 config firewall policy
  edit 3
   set dstaddr Outer
   set service HTTPS
  next
 end
next
edit red
 config firewall address
  edit "App server"
   set subnet 198.51.100.7 255.255.255.255
  next
 end
next
end"""
        catalog = build_catalog(config)
        output = "\n".join(catalog.find("192.0.2.0/24"))
        for part in ("Name: App server", "Name: Apps | address group", "Name: Outer | address group", "policy 3", "Web tcp/443-445"):
            self.assertIn(part, output)
        self.assertIn("Policy or ACL reference through group", catalog.find("192.0.2.7")[0])
        self.assertNotIn("red", output)
        self.assertIn("HTTPS", "\n".join(catalog.find("tcp/444")))
        self.assertIn("Web tcp/443-445", "\n".join(catalog.find("service/https")))
        self.assertFalse(catalog.find("tcp/1024"))
        self.assertFalse(catalog.find("udp/443"))
        with self.assertRaises(ValueError):
            catalog.find("tcp/65536")

    def test_cisco_hosts_groups_ranges_and_policy(self):
        cfg = """object network WEB
 range 2001:db8::2 2001:db8::8
object-group network INNER
 network-object object WEB
object-group network OUTER
 group-object INNER
object-group service TLS tcp
 port-object eq https
access-list EDGE extended permit tcp any object-group OUTER object-group TLS"""
        catalog = build_catalog(cfg)
        self.assertIn("ACL access-list EDGE", "\n".join(catalog.find("2001:db8::/126")))
        self.assertFalse(catalog.find("2001:db8::9"))
        self.assertIn("Name: TLS | service group", "\n".join(catalog.find("tcp/443")))
        ios = build_catalog("object-group network LAB\n host 192.0.2.1\n 198.51.100.0 255.255.255.0")
        self.assertTrue(ios.find("198.51.100.255"))

    def test_asa_lookup_explains_bindings_ports_and_inactive_rules(self):
        cfg = """ASA Version 9.20
object network APP
 host 192.0.2.9
 nat (inside,outside) static 198.51.100.8
object network ANY-OBJECT
 subnet 0.0.0.0 0.0.0.0
object network APP-FQDN
 fqdn v4 app.example.invalid
object-group network CLIENTS
 network-object 192.0.2.0 255.255.255.0
 network-object object APP
object-group service SOURCE-PORTS tcp
 port-object range 1024 65535
object-group service TOKEN udp
 port-object eq secureid-udp
access-list EDGE extended permit tcp any object-group SOURCE-PORTS object-group CLIENTS eq https log
access-list EDGE remark object APP
access-list VPN extended permit ip object APP any inactive
access-list EDGE extended permit object-group TOKEN object-group CLIENTS any
access-group EDGE in interface inside
crypto map OUTSIDE 10 match address VPN
"""
        catalog = build_catalog(cfg, "asa")
        rows = catalog.find("192.0.2.9")
        self.assertIn("Exact address match | Name: APP | address object | Value: 192.0.2.9", rows[0])
        out = "\n".join(rows)
        for part in ("Name: CLIENTS | address group | Value: 192.0.2.0/24", "0.0.0.0/0 (any address)", "inside filter in",
                     "matches destination CLIENTS", "source port SOURCE-PORTS", "destination port tcp/443",
                     "inactive ACE | VPN selector OUTSIDE 10", "matches source APP",
                     "matches source CLIENTS", "udp/5510 (secureid-udp)"):
            self.assertIn(part, out)
        self.assertNotIn("remark", out)
        self.assertEqual(catalog.notes, set())
        self.assertTrue(catalog.find("udp/5510"))
        self.assertNotIn("Name: TOKEN | service group", "\n".join(catalog.find("tcp/5510")))

    def test_exact_object_name_is_displayed_without_acl_usage(self):
        cfg = """ASA Version 9.20
object network obj-192.0.2.9
 description Example application server
 host 192.0.2.9
object network LAN
 subnet 192.0.2.0 255.255.255.0
access-list INSIDE extended permit tcp object LAN any eq https
"""
        exact, related, _, rule = build_catalog(cfg, "asa").find("192.0.2.9")
        self.assertIn("Exact address match | Name: obj-192.0.2.9", exact)
        self.assertIn("Description: Example application server", exact)
        self.assertIn("No policy or ACL reference found for this name", exact)
        self.assertIn("Related address match | Name: LAN", related)
        self.assertIn("matches source LAN", rule)
        self.assertNotIn("obj-192.0.2.9", rule)

    def test_domain_lookup_keeps_asa_object_name_groups_and_acls(self):
        cfg = """ASA Version 9.20
object network STORAGE-APP
 fqdn v4 app.blob.example.invalid
object network STORAGE-V6
 fqdn v6 app.blob.example.invalid
object-group network CLOUD-STORAGE
 network-object object STORAGE-APP
access-list INSIDE extended permit tcp any object-group CLOUD-STORAGE eq https
"""
        catalog = build_catalog(cfg)
        rows = catalog.find("APP.Blob.Example.Invalid.")
        self.assertIn("Exact FQDN match | Name: STORAGE-APP", rows[0])
        self.assertIn("Policy or ACL reference through group", rows[0])
        self.assertIn("Exact FQDN match | Name: STORAGE-V6", rows[1])
        out = "\n".join(rows)
        self.assertIn("Name: CLOUD-STORAGE | address group | Value: member STORAGE-APP", out)
        self.assertIn("matches destination CLOUD-STORAGE", out)
        self.assertFalse(catalog.find("other.blob.example.invalid"))
        self.assertFalse(catalog.find("192.0.2.1"))
        with self.assertRaises(ValueError):
            catalog.find("192.0.2.999")

    def test_asa_acl_literal_host_and_subnet_match_independently_of_object(self):
        cfg = """ASA Version 9.20
object network CLIENT
 host 192.0.2.9
object network STORAGE
 fqdn v4 app.blob.example.invalid
access-list INSIDE extended permit tcp host 192.0.2.9 object STORAGE eq ssh
access-list INSIDE extended permit tcp any 198.51.100.0 255.255.255.0 eq https
access-list INSIDE extended deny ip any host 2001:db8::9 inactive
access-list INSIDE extended deny ip any any
access-group INSIDE in interface inside
"""
        catalog = build_catalog(cfg, "asa")
        rows = catalog.find("192.0.2.9")
        self.assertIn("Name: CLIENT", rows[0])
        self.assertIn("No policy or ACL reference found for this name", rows[0])
        self.assertIn("matches source literal host 192.0.2.9", rows[-1])
        self.assertIn("destination STORAGE (app.blob.example.invalid)", rows[-1])
        self.assertIn("destination port tcp/22", rows[-1])
        self.assertIn("matches destination STORAGE", catalog.find("app.blob.example.invalid")[-1])
        only_rule = catalog.find("198.51.100.3")
        self.assertEqual(only_rule[0], "No matching named definitions.")
        self.assertIn("matches destination literal 198.51.100.0/24", only_rule[-1])
        self.assertIn("matches destination literal host 2001:db8::9 | inactive ACE",
                      catalog.find("2001:db8::/64")[-1])
        self.assertFalse(catalog.find("192.0.2.10"))

    def test_domain_lookup_in_fortigate_and_junos(self):
        forti = build_catalog("""config firewall address
 edit "Cloud wildcard"
  set type fqdn
  set fqdn "*.blob.example.invalid"
 next
 edit "Cloud endpoint"
  set type fqdn
  set fqdn "app.blob.example.invalid"
 next
end""")
        rows = forti.find("app.blob.example.invalid")
        self.assertIn("Exact FQDN match | Name: Cloud endpoint", rows[0])
        self.assertIn("*.blob.example.invalid (configured wildcard)", rows[1])
        self.assertFalse(forti.find("blob.example.invalid"))
        self.assertFalse(forti.find("notblob.example.invalid"))
        junos = build_catalog("set security address-book global address STORE dns-name app.blob.example.invalid ipv4-only")
        self.assertIn("Exact FQDN match | Name: STORE", junos.find("app.blob.example.invalid")[0])

    def test_junos_books_applications_and_inactive_entries(self):
        config = """set security address-book blue attach zone trust
set security address-book blue address WEB 192.0.2.4/32
set security address-book blue address-set GROUP address WEB
set security address-book red address WEB 198.51.100.4/32
set applications application App term web protocol tcp
set applications application App term web destination-port 8000-8002
set applications application-set APPS application App
set security policies from-zone trust to-zone dmz policy WebRule match source-address GROUP
set security policies from-zone trust to-zone dmz policy WebRule match application APPS
set policy-options prefix-list REMOVED 192.0.2.4/32
deactivate policy-options prefix-list REMOVED"""
        cat = build_catalog(config)
        rows = "\n".join(cat.find("192.0.2.4"))
        self.assertIn("Name: GROUP | address group", rows)
        self.assertIn("WebRule", rows)
        self.assertIn("tcp/8000-8002", rows)
        self.assertNotIn("REMOVED", rows)
        self.assertNotIn("WebRule", "\n".join(cat.find("198.51.100.4")))
        self.assertIn("Name: APPS | service group", "\n".join(cat.find("tcp/8001")))


class ConfigDiffChecks(unittest.TestCase):
    def test_every_insertion_and_removal_position_in_a_named_acl(self):
        rules = [f"access-list EDGE extended permit tcp any host 192.0.2.{i} eq 443" for i in range(1, 65)]
        rules[20] = rules[19]
        inserted = "access-list EDGE extended deny tcp any any eq 22"
        other = "object network UNRELATED\n host 198.51.100.5\naccess-list OTHER extended permit ip any any\n"
        base = other + "\n".join(rules)
        for index in range(len(rules) + 1):
            edited = other + "\n".join([*rules[:index], inserted, *rules[index:]])
            for old, new, sign, label in ((base, edited, "+", "Position"), (edited, base, "-", "Baseline position")):
                with self.subTest(position=index + 1, sign=sign):
                    brief, detail = compare_config(old, new)
                    self.assertEqual([r for r in brief if " | " in r], ["  ACL and policy | 1 resource updated"])
                    self.assertEqual([r for r in detail if r.startswith(("-", "+", "Moved in "))], [sign + inserted])
                    self.assertIn(f"{label} {index + 1} in access-list EDGE", detail)

    def test_every_source_line_is_counted_including_protected_and_fallback_content(self):
        old = "hostname edge\n! old annotation\nenable secret 5 fixture-old\nfuture-feature lab\n token one\n token one\n"
        new = old.replace("old annotation", "new annotation").replace("fixture-old", "fixture-new").removesuffix(" token one\n")
        brief, detail = compare_config(old, new)
        self.assertIn("  Other configuration | 1 resource updated", brief)
        self.assertIn("Physical lines: baseline 6, current 5", detail)
        self.assertIn("Literal line comparison: 3 baseline-only, 2 current-only (including repeated occurrences)", detail)
        self.assertIn("  Other configuration: 3 → 2", detail)
        self.assertEqual([r for r in detail if r.startswith(("-", "+"))], ["-future-feature lab / token one"])
        self.assertNotIn("fixture-", "\n".join(brief + detail))

    def test_dual_junos_disagreement_is_local_to_the_disputed_resource(self):
        def capture(brace_host, set_host, port):
            return (f"=== SHOW CONFIGURATION ===\nsystem {{ host-name {brace_host}; }}\n"
                    f"interfaces {{ ge-0/0/0 {{ description {port}; }} }}\n"
                    f"=== SHOW CONFIGURATION | DISPLAY SET ===\nset system host-name {set_host}\n"
                    f"set interfaces ge-0/0/0 description {port}")
        old = capture("old", "old", "old-port")
        brief, detail = compare_config(old, capture("new", "stale", "new-port"))
        self.assertTrue(any(r.startswith("Partial configuration comparison") for r in brief))
        self.assertTrue(any("Current Junos views disagree on resource" in r and "host-name" in r for r in detail))
        self.assertEqual([r for r in detail if r.startswith(("-", "+"))], [
            "-set interfaces ge-0/0/0 description old-port", "+set interfaces ge-0/0/0 description new-port"])
        partial = capture("new", "new", "old-port").split("=== SHOW CONFIGURATION | DISPLAY SET ===")[0]
        partial += "=== SHOW CONFIGURATION | DISPLAY SET ===\nerror: permission denied"
        brief, detail = compare_config(old, partial)
        self.assertEqual([r for r in detail if r.startswith(("-", "+"))], [
            "-set system host-name old", "+set system host-name new"])
        self.assertTrue(any("display-set Junos view was empty or incomplete" in r for r in detail))

    def test_capture_format_and_order_evidence_are_independent_of_semantic_changes(self):
        for text in ('{"items": [{"name": "private-example"}]}', "<configuration/>", "---\npolicy: test"):
            brief, detail = compare_config("hostname edge", text)
            self.assertIn("comparison unavailable", brief[0])
            self.assertFalse(any(r.startswith(("-", "+")) for r in detail))
            self.assertNotIn("private-example", "\n".join(detail))
        before = "object network A\n host 192.0.2.1\nobject network B\n host 192.0.2.2"
        after = "object network B\n host 192.0.2.2\nobject network A\n host 192.0.2.1"
        brief, detail = compare_config(before, after)
        self.assertIn("no differences in compared settings", brief[0])
        self.assertIn("Literal line comparison: same line contents and counts, different sequence", detail)

    def test_platform_change_and_paged_capture_do_not_produce_mass_removals(self):
        asa = "ASA Version 9.20\nhostname edge\nobject network WEB\n host 192.0.2.1"
        for current in ("version 17.9\nhostname edge", "FTD Version 7.4\nhostname edge", asa + "\n--More--"):
            brief, detail = compare_config(asa, current)
            self.assertIn("comparison unavailable", brief[0])
            self.assertFalse(any(r.startswith(("-", "+")) for r in detail))
        forti = "config system global\n set hostname edge\nend"
        wrapped = "edge # show full-configuration\n" + forti + "\nedge #\n"
        self.assertIn("no differences in compared settings", compare_config(forti, wrapped)[0][0])
        banner = "version 17.9\nbanner motd ^C\n#config-version=fixture\nconfig system global\n^C\nhostname edge"
        _, detail = compare_config(banner, banner.replace("config system global", "config firewall policy"))
        self.assertEqual([r for r in detail if r.startswith(("-", "+"))],
                         ['-banner motd / "config system global"', '+banner motd / "config firewall policy"'])

    def test_possible_truncated_cisco_capture_is_not_reported_as_bulk_deletion(self):
        prefix = "ASA Version 9.20\nhostname edge\n"
        full = prefix + "object network APP\n host 192.0.2.8\naccess-list EDGE extended permit ip any any\n: end"
        for old, new in ((prefix, full), (full, prefix)):
            brief, detail = compare_config(old, new)
            self.assertIn("possible partial Cisco capture", brief[0])
            self.assertFalse(any(r.startswith(("-", "+")) for r in detail))
        brief, detail = compare_config(full, prefix + ": end")
        self.assertIn("changes by section", brief[0])
        self.assertIn("-object network APP / host 192.0.2.8", detail)
        self.assertIn("no differences", compare_config(full, full.removesuffix(": end"))[0][0])

    def test_order_disagreement_only_withholds_order_in_its_junos_policy_table(self):
        def capture(brace_names, flat_names, hostname):
            prefix = "security policies from-zone blue to-zone red policy "
            rules = " ".join(f"policy {name} {{ then {{ permit; }} }}" for name in brace_names)
            flat = "\n".join(f"set {prefix}{name} then permit" for name in flat_names)
            return (f"=== SHOW CONFIGURATION ===\nsecurity {{ policies {{ from-zone blue to-zone red {{ {rules} }} }} }}\n"
                    f"system {{ host-name {hostname}; }}\n=== SHOW CONFIGURATION | DISPLAY SET ===\n"
                    f"{flat}\nset system host-name {hostname}")
        brief, detail = compare_config(capture("AB", "AB", "before"), capture("AB", "BA", "after"))
        self.assertTrue(any("Partial configuration comparison" in r for r in brief))
        self.assertTrue(any("Current Junos views disagree on order" in r for r in detail))
        self.assertEqual([r for r in detail if r.startswith(("-", "+", "Moved in "))],
                         ["-set system host-name before", "+set system host-name after"])

    def test_edits_stay_in_their_own_asa_resource(self):
        acl_end = "access-list EDGE extended deny ip any any"
        ace = "access-list EDGE extended permit udp any any eq 53"
        group_last = " network-object object INTERNAL"
        member = "network-object host 192.0.2.20"
        config = f"""hostname edge
interface Ethernet0/1
 nameif inside
 security-level 100
object network WEB
 fqdn v4 web.example.invalid
object network INTERNAL
 host 192.0.2.10
object-group network SOURCES
 network-object host 192.0.2.15
{group_last}
object-group service WEB-PORTS tcp
 port-object eq 80
 port-object eq 443
access-list EDGE extended permit tcp any object WEB eq 443
{acl_end}
access-group EDGE in interface inside
nat (inside,outside) source static WEB PUBLIC-WEB
nat (inside,outside) after-auto source dynamic SOURCES interface
group-policy REMOTE attributes
 vpn-tunnel-protocol ikev2 ssl-client
snmp-server location lab
logging buffered warnings
logging trap informational
aaa authentication ssh console AUTH LOCAL
aaa accounting ssh console AUTH
"""
        edits = (
            (ACL, acl_end, f"{ace}\n{acl_end}", "", ace),
            (GROUP, group_last, f" {member}\n{group_last}", "", f"object-group network SOURCES / {member}"),
            (GROUP, "eq 80", "eq 8080", "object-group service WEB-PORTS tcp / port-object eq 80",
             "object-group service WEB-PORTS tcp / port-object eq 8080"),
            (OBJECT, "web.example.invalid", "shop.example.invalid", "object network WEB / fqdn v4 web.example.invalid",
             "object network WEB / fqdn v4 shop.example.invalid"),
            (INTERFACE, "security-level 100", "security-level 90", "interface Ethernet0/1 / security-level 100",
             "interface Ethernet0/1 / security-level 90"),
            (NAT, "static WEB PUBLIC-WEB", "static WEB NEW-PUBLIC", "nat (inside,outside) source static WEB PUBLIC-WEB",
             "nat (inside,outside) source static WEB NEW-PUBLIC"),
            (NAT, "dynamic SOURCES interface", "dynamic INTERNAL interface",
             "nat (inside,outside) after-auto source dynamic SOURCES interface",
             "nat (inside,outside) after-auto source dynamic INTERNAL interface"),
            (VPN, "ikev2 ssl-client", "ikev2", "group-policy REMOTE attributes / vpn-tunnel-protocol ikev2 ssl-client",
             "group-policy REMOTE attributes / vpn-tunnel-protocol ikev2"),
            (MANAGEMENT, "location lab", "location lab-west", "snmp-server location lab", "snmp-server location lab-west"),
            (LOGGING, "buffered warnings", "buffered errors", "logging buffered warnings", "logging buffered errors"),
            (MANAGEMENT, "authentication ssh console AUTH LOCAL", "authentication ssh console AUTH2 LOCAL",
             "aaa authentication ssh console AUTH LOCAL", "aaa authentication ssh console AUTH2 LOCAL"),
        )
        for section, before, after, removed, added in edits:
            with self.subTest(edit=before):
                self.assertEqual(config.count(before), 1)
                brief, detail = compare_config(config, config.replace(before, after))
                self.assertEqual([row for row in brief if " | " in row], [f"  {section} | 1 resource updated"])
                expected = ["-" + removed] if removed else []
                self.assertEqual([row for row in detail if row.startswith(("-", "+"))], [*expected, "+" + added])
                self.assertFalse(any(row.startswith("Moved in ") for row in detail))
                if added == ace:
                    self.assertIn("Position 2 in access-list EDGE", detail)

    def test_independent_asa_logging_and_aaa_settings_can_change_display_order(self):
        commands = ["logging buffered warnings", "logging trap informational", "aaa authentication ssh console AUTH LOCAL",
                    "aaa accounting ssh console AUTH"]
        before = "\n".join(commands)
        self.assertQuiet(before, "\n".join(reversed(commands)))
        _, detail = compare_config(before, before.replace("AUTH LOCAL", "AUTH"))
        self.assertIn("+aaa authentication ssh console AUTH", detail)

    def test_split_asa_object_nat_and_acl_binding_identity(self):
        obj = "object network WEB\n host 192.0.2.1\n"
        nat = " nat (inside,outside) static 203.0.113.4"
        one = obj + nat
        split = obj + "object network WEB\n" + nat
        self.assertQuiet(one, split)
        brief, _ = compare_config(obj, split)
        self.assertEqual(brief[1:], ["  NAT and PAT | 1 resource added", "    1 NAT rule added"])
        old = "access-group OLD in interface outside\naccess-group ADMIN in interface outside control-plane"
        brief, rows = compare_config(old, old.replace("OLD", "NEW"))
        self.assertEqual(brief[1:], ["  ACL and policy | 1 resource updated"])
        self.assertIn("Updated  ACL binding in interface outside | 1 configuration line added, 1 configuration line removed", rows)
        self.assertEqual([r for r in rows if r.startswith(("+", "-"))], [
            "-access-group OLD in interface outside", "+access-group NEW in interface outside"])
        vpn = "group-policy Remote attributes\n address-pools value PRIMARY SECONDARY"
        self.assertIn("  VPN | 1 resource updated", compare_config(vpn, vpn.replace("PRIMARY SECONDARY", "SECONDARY PRIMARY"))[0])

    def assertQuiet(self, before, after):
        self.assertEqual(compare_config(before, after)[0], ["Running config: no differences in compared settings"])

    def test_asa_cert_renewal_and_credentials_keep_privilege_binding_and_key_presence(self):
        before = """hostname edge
crypto ca trustpoint portal
 enrollment terminal
crypto ca certificate chain portal
 certificate ca 01
  aabb ccdd
  quit
 certificate 02
  0011 2233
  quit
ssl trust-point portal outside
username operator password 8 synthetic-user-a privilege 3
enable password synthetic-enable-a encrypted
aaa-server AUTH (inside) host 192.0.2.2
 key synthetic-aaa-a
tunnel-group REMOTE ipsec-attributes
 ikev2 remote-authentication pre-shared-key synthetic-psk-a
snmp-server host inside 192.0.2.2 community 8 synthetic-snmp-a version 2c
router bgp 65535
 neighbor 192.0.2.1 password 7 synthetic-bgp-a
Cryptochecksum:fixture-a
"""
        rotated = (before.replace("synthetic-", "rotated-").replace("fixture-a", "fixture-b")
                   .replace("certificate ca 01", "certificate ca 99").replace("aabb ccdd", "ffff\n  0000"))
        self.assertQuiet(before, rotated)
        changed = (rotated.replace("privilege 3", "privilege 5")
                   .replace("trust-point portal outside", "trust-point new-portal outside")
                   .replace(" key rotated-aaa-a\n", ""))
        _, detail = compare_config(before, changed)
        output = "\n".join(detail)
        for expected in ("privilege 3", "privilege 5", "+ssl trust-point new-portal outside",
                         "key <protected value set>"):
            self.assertIn(expected, output)
        for hidden in ("synthetic-", "rotated-", "ccdd", "ffff", "certificate ca"):
            self.assertNotIn(hidden, output)

    def test_asa_sections_and_unordered_object_group(self):
        blocks = ["interface Ethernet0/1\n nameif inside\n security-level 100",
                  "object network APP\n host 192.0.2.1\n nat (inside,outside) static 203.0.113.2 service tcp 443 8443",
                  "object-group network WEB\n network-object object APP\n network-object host 192.0.2.2",
                  "route outside 198.51.100.0 255.255.255.0 203.0.113.1 1",
                  "router ospf 1\n passive-interface inside",
                  "ip local pool USERS 192.0.2.4-192.0.2.8",
                  "group-policy REMOTE attributes\n address-pools value USERS",
                  "access-list OUT extended permit tcp any object-group WEB eq 443"]
        old = "\n".join(blocks)
        new = "\n".join(reversed(blocks)).replace("nameif inside\n security-level 100", "security-level 100\n nameif inside")
        new = new.replace("network-object object APP\n network-object host 192.0.2.2",
                          "network-object host 192.0.2.2\n network-object object APP")
        self.assertQuiet(old, new)
        brief, detail = compare_config(old, new.replace("192.0.2.2\n", "192.0.2.3\n").replace("443 8443", "443 9443"))
        self.assertEqual(set(brief[1:]), {"  Object groups | 1 resource updated", "  NAT and PAT | 1 resource updated",
                                         "    1 group member added, 1 group member removed",
                                         "    1 NAT rule added, 1 NAT rule removed"})
        self.assertFalse(any("interface Ethernet" in row for row in detail))
        sections = compare_config("hostname edge", old)[0]
        for section in ("Interfaces and zones", "Routing protocols", "Static routes", "VPN and address pools",
                        "VPN |", "Network and service objects", "ACL and policy"):
            self.assertIn(section, "\n".join(sections))

    def test_asa_resource_and_entry_counts_are_distinct(self):
        before = ("access-list EDGE extended permit ip any any\n"
                  "object-group service WEB tcp\n port-object eq 80\n"
                  "nat (inside,outside) source static A B destination static C D\n")
        after = (before.replace(" port-object eq 80", " port-object eq 443")
                 + "access-list EDGE extended deny tcp any any eq 22\n"
                 + "object-group network NEW\n network-object host 192.0.2.1\n"
                 + "nat (inside,outside) source static E F destination static G H\n")
        brief, detail = compare_config(before, after)
        self.assertIn("  ACL and policy | 1 resource updated", brief)
        self.assertIn("    1 ACL entry added", brief)
        self.assertIn("Updated  access-list EDGE | 1 ACL entry added", detail)
        self.assertIn("  Object groups | 1 resource added, 1 resource updated", brief)
        self.assertIn("    2 group members added, 1 group member removed", brief)
        self.assertIn("Added  object-group network NEW | 1 group member added", detail)
        self.assertIn("Updated  object-group service WEB | 1 group member added, 1 group member removed", detail)
        self.assertIn("    1 NAT rule added", brief)
        self.assertIn("Updated  Manual NAT (twice NAT with destination translation) | 1 NAT rule added", detail)

    def test_acl_replacement_has_baseline_and_current_positions(self):
        old_rule = "deny tcp any any eq 22"
        new_rule = "deny tcp any any eq 23"
        before = f"ip access-list extended EDGE\n 10 {old_rule}\n 20 permit ip any any"
        brief, detail = compare_config(before, before.replace(old_rule, new_rule))
        self.assertIn("    1 ACL entry added, 1 ACL entry removed", brief)
        removed = detail.index("-ip access-list extended EDGE / " + old_rule)
        added = detail.index("+ip access-list extended EDGE / " + new_rule)
        self.assertEqual(detail[removed - 1], "Baseline position 1 in ip access-list extended EDGE")
        self.assertEqual(detail[added - 1], "Position 1 in ip access-list extended EDGE")

    def test_removed_policy_table_keeps_baseline_positions(self):
        before = "config firewall policy\nedit 5\nset action accept\nnext\nend\nconfig system global\nend"
        _, detail = compare_config(before, "config system global\nend")
        removed = detail.index("-config firewall policy / edit 5")
        self.assertEqual(detail[removed - 1], "Baseline position 1 in config firewall policy")

    def test_routing_context_changes_are_reported_as_configured_routing(self):
        cases = (("vrf definition LAB\n rd 65000:1", "65000:1", "65000:2", "Static routes and routing policy"),
                 ("vrf context LAB\n ip route 192.0.2.0/24 198.51.100.1", "198.51.100.1", "198.51.100.2",
                  "Static routes and routing policy"),
                 ("ipv6 router ospf 1\n router-id 192.0.2.1", "192.0.2.1", "192.0.2.2", "Routing protocols"),
                 ("set routing-options router-id 192.0.2.1", "192.0.2.1", "192.0.2.2", "Static routes and routing policy"),
                 ("set routing-instances LAB vrf-import OLD", "OLD", "NEW", "Static routes and routing policy"))
        for before, old, new, section in cases:
            with self.subTest(config=before):
                brief, detail = compare_config(before, before.replace(old, new))
                self.assertIn(f"  {section} | 1 resource updated", brief)
                self.assertTrue(any(row.startswith("-") and old in row for row in detail))
                self.assertTrue(any(row.startswith("+") and new in row for row in detail))

    def test_manual_nat_order_across_subtypes_and_after_auto_boundary(self):
        pat = "nat (inside,outside) 1 source dynamic A interface"
        twice = "nat (dmz,outside) 2 source static B C destination static D E"
        late = "nat (inside,outside) after-auto 1 source static F G"
        old = "\n".join([pat, twice, late])
        self.assertQuiet(old, "\n".join([late, pat, twice]).replace(") 1 source", ") 11 source"))
        inserted = "nat source dynamic X Y"
        brief, detail = compare_config(old, "\n".join([twice, inserted, pat, late]))
        self.assertIn("1 entry moved", "\n".join(brief))
        self.assertEqual(sum(row.startswith("Moved in Manual NAT") for row in detail), 1)
        self.assertEqual(detail[detail.index("+" + inserted) - 1], "Position 2 in Manual NAT")
        self.assertFalse(any("after-auto" in row for row in detail))
        _, detail = compare_config(old, old.replace("after-auto ", ""))
        self.assertTrue(any(row.startswith("-nat") and "after-auto" in row for row in detail))

    def test_fortios_policy_ids_vdom_members_and_multiline(self):
        def domain(name, ids):
            rules = [f"edit {i}\nset srcaddr \"Web host\" App\nset action accept\nnext" for i in ids]
            return "\n".join(["edit " + name, "config firewall policy", *rules, "end", "next"])
        blue, red = domain("blue", [11, 22]), domain("red", [11, 22])
        def config(*domains):
            return "\n".join(["config vdom", *domains, "end"])
        before = config(blue, red)
        self.assertQuiet(before, config(red, blue).replace('"Web host" App', 'App "Web host"'))
        _, inserted = compare_config(before, config(red, domain("blue", [11, 33, 22])))
        path = "config vdom / edit blue / config firewall policy / edit 33"
        self.assertEqual([row for row in inserted if row.startswith(("-", "+", "Moved in "))], [
            f"+{path}", f'+{path} / set srcaddr "Web host"', f"+{path} / set srcaddr App", f"+{path} / set action accept",
        ])
        self.assertIn("Position 2 in config vdom / edit blue / config firewall policy", inserted)
        updated = domain("blue", [22, 33, 11]).replace("set action accept", "set action deny", 1)
        brief, detail = compare_config(before, config(red, updated))
        self.assertIn("1 entry moved", "\n".join(brief))
        self.assertTrue(any("edit blue / config firewall policy / edit 22 / set action deny" in row for row in detail))
        self.assertFalse(any("edit red" in row for row in detail))
        self.assertIn("Position 2 in config vdom / edit blue / config firewall policy", detail)

    def test_fortiguard_catalog_churn_does_not_drown_out_policy_and_capture_profiles(self):
        def catalog(entries):
            return "\n".join(["config firewall internet-service-name", *(
                f'edit "{name}"\nset type default\nset internet-service-id {identifier}\nnext'
                for name, identifier in entries), "end"])

        def fqdn(name, extra=""):
            return (f'edit "{name}"\nset comment "Built-in fqdn entry from Fortiguard"\nconfig entry\n'
                    f'edit 4\nset addr-mode ipv4\nset protocol 0\n{extra}next\n'
                    'edit 6\nset addr-mode ipv6\nset protocol 0\nnext\nend\nnext')

        service = fqdn("FQDN-Vendor-Updates")
        start = 'config firewall internet-service-fortiguard\n'
        base = ("config firewall policy\nedit 4\nset logtraffic utm\n"
                'set internet-service-fortiguard "FQDN-Vendor-Updates"\nnext\nend\n')
        names = [(f"Catalog-{i}", 1000 + i) for i in range(120)]
        reordered = names[-41:] + names[:-41]
        before = base + catalog(names) + "\n" + start + service + "\nend"
        self.assertQuiet(before, base + catalog(reordered) + "\n" + start + service + "\nend")

        profile = "\nconfig firewall on-demand-sniffer\nedit any_root\nset interface any\nset hosts 192.0.2.10\nnext\nend"
        after = (base.replace("logtraffic utm", "logtraffic all") + catalog([("Vendor-Cloud", 2048), *reordered])
                 + "\n" + start + service + "\n" + fqdn("FQDN-Vendor-Cloud") + "\nend" + profile)
        brief, detail = compare_config(before, after)
        self.assertEqual(brief, ["Running config: changes by section", "  ACL and policy | 1 resource updated",
                                "  Packet capture settings | 1 resource added",
                                "FortiGuard catalog | generated definitions changed (2 added)"])
        rendered = "\n".join(detail)
        self.assertIn("-config firewall policy / edit 4 / set logtraffic utm", rendered)
        self.assertIn("+config firewall policy / edit 4 / set logtraffic all", rendered)
        self.assertIn("config firewall on-demand-sniffer / edit any_root", rendered)
        for noise in ("Moved", "Catalog-", "FQDN-Vendor-Cloud"):
            self.assertNotIn(noise, rendered)

        changed = after.replace(service, fqdn("FQDN-Vendor-Updates", 'set dst "Local-Override"\n'))
        changed = changed.replace('set internet-service-fortiguard "FQDN-Vendor-Updates"',
                                  'set internet-service-fortiguard "FQDN-Vendor-Cloud"')
        changed += ('\nconfig firewall internet-service-name\nedit "Local-Location"\n'
                    'set type location\nset country-id 124\nset internet-service-id 2048\nnext\nend')
        brief, detail = compare_config(after, changed)
        self.assertIn("  ACL and policy | 1 resource updated", brief)
        rendered = "\n".join(detail)
        for expected in ('set dst "Local-Override"', 'edit "Local-Location"', 'set internet-service-fortiguard "FQDN-Vendor-Cloud"'):
            self.assertIn(expected, rendered)
        self.assertNotIn("generated definitions changed", rendered)

    def test_junos_policy_order_scoped_nat_term_order_and_credentials(self):
        scope = "set security policies from-zone trust to-zone wan policy "
        a = scope + "APP then permit"
        b = scope + "DENY then deny"
        c = a.replace("to-zone wan", "to-zone dmz")
        key = 'set security ike policy VPN pre-shared-key ascii-text "synthetic key A"'
        old = "\n".join([a, b, c, key])
        self.assertQuiet(old, "\n".join([c, a, b, key.replace("key A", "key B")]))
        insert = scope + "REVIEW then reject"
        _, detail = compare_config(old, "\n".join([a, insert, b, c, key]))
        self.assertEqual([row for row in detail if row.startswith(("-", "+", "Moved in "))], ["+" + insert])
        self.assertIn("Position 2 in security policies from-zone trust to-zone wan", detail)
        _, detail = compare_config(old, "\n".join([b, a, c, key.replace("policy VPN", "policy NEW")]))
        self.assertEqual(sum(row.startswith("Moved in security policies from-zone trust to-zone wan") for row in detail), 1)
        self.assertNotIn("synthetic", "\n".join(detail))
        for prefix, action1, action2 in (
                ("set security nat destination rule-set inbound rule ", "destination-nat pool WEB", "destination-nat off"),
                ("set firewall family inet filter F term ", "accept", "discard")):
            first, second = prefix + "A then " + action1, prefix + "B then " + action2
            brief, _ = compare_config("\n".join([first, second]), "\n".join([second, first]))
            self.assertIn("1 entry moved", "\n".join(brief))

    def test_large_group_and_duplicate_acl_insertions_only_show_actual_changes(self):
        members = [f'"Host {i}"' for i in range(500)]
        def group(values):
            return "\n".join(["config firewall addrgrp", "edit WEB", "set member " + " ".join(values), "next", "end"])
        _, details = compare_config(group(members), group(["NEW", *reversed(members)]))
        self.assertEqual([row for row in details if row.startswith(("+", "-"))],
                         ["+config firewall addrgrp / edit WEB / set member NEW"])
        a, b = "access-list WAN remark change window", "access-list WAN extended permit ip any any"
        before = "\n".join([a, b, a])
        for left, right in [(before, "\n".join([b, a])), (before, "\n".join([a, a, b, a, a]))]:
            brief, _ = compare_config(left, right)
            self.assertNotIn("entry moved", "\n".join(brief))

    def test_incomplete_material_and_cross_format_are_unavailable(self):
        good = "hostname edge"
        broken = "hostname edge\ncrypto ca certificate chain T\n certificate 01\n  aabb"
        for after in (broken, 'config vpn certificate local\nedit name\nset private-key "unterminated'):
            brief, detail = compare_config(good, after)
            self.assertIn("unavailable", brief[0])
            self.assertNotIn("aabb", "\n".join(detail))
        self.assertIn("unavailable", compare_config(good, "set system host-name edge")[0][0])
        for error in ("% Invalid input detected at '^' marker.", "Command fail. Return code -3"):
            self.assertIn("unavailable", compare_config(good, error)[0][0])

    def test_asa_context_hitcounts_and_ios_enable_level(self):
        blue = "changeto context blue\naccess-list WAN line 2 extended permit ip any any (hitcnt=1) 0xa"
        red = blue.replace("blue", "red").replace("permit", "deny")
        self.assertQuiet(blue + "\n" + red, red + "\n" + blue.replace("line 2", "line 3").replace("hitcnt=1", "hitcnt=5"))
        _, detail = compare_config(blue + "\n" + red, blue.replace("permit", "deny") + "\n" + red)
        self.assertIn("changeto context blue", "\n".join(detail))
        self.assertNotIn("changeto context red", "\n".join(detail))
        old = "enable secret level 5 5 syntheticA"
        self.assertQuiet(old, old.replace("syntheticA", "syntheticB"))
        brief, detail = compare_config(old, old.replace("level 5", "level 10"))
        self.assertIn("changes by section", brief[0])
        self.assertNotIn("synthetic", "\n".join(detail))


class WarehouseChecks(unittest.TestCase):
    def test_inbound_starts_at_destination_and_uses_exact_peers(self):
        def route(prefix, iface, gateway="directly_connected"):
            return dict(prefix=prefix, prefix_len=int(prefix.split("/")[1]), interface=iface, next_hop=gateway)

        def device(interfaces, routes, vendor="ios"):
            addresses = {name: dict(ip=ip, prefix=prefix) for name, ip, prefix in interfaces}
            return dict(interfaces=addresses, routes=routes, vendor=vendor, site="LAB", cache_age=292.0)

        source, destination = "203.0.113.8", "192.0.2.5"
        dest_net, source_net, transit = "192.0.2.0/24", "203.0.113.0/24", "198.51.100.0/24"
        owner = device([("inside", "192.0.2.1", dest_net), ("transit", "198.51.100.2", transit)], [
            route(dest_net, "inside"), route(source_net, "transit", "198.51.100.1"),
            route("0.0.0.0/0", "transit", "198.51.100.7")], "fortigate")
        outside_net = "203.0.113.128/25"
        edge = device([("inside", "198.51.100.1", transit), ("outside", "203.0.113.129", outside_net)], [
            route(dest_net, "inside", "198.51.100.2"), route("0.0.0.0/0", "outside", "203.0.113.254")], "asa")
        devices = {"owner-fw": owner, "edge-a": edge}
        # Six other devices share the transit network and also know the destination.
        # An interface covering the next-hop subnet doesn't make it the next hop.
        for i in range(3, 9):
            devices[f"other-{i}"] = device([("transit", f"198.51.100.{i}", transit),
                                           ("wide", f"192.0.0.{i}", "198.19.21.0/16")], [
                route(dest_net, "transit", "198.51.100.2"), route(source_net, "transit", "198.51.100.254")])
        resolver = InboundResolver(devices, self.reader, self.cache)
        direction = direction_detector.detect_direction(source, destination, devices)
        self.assertEqual((direction.direction, direction.dst_owner), ("inbound", "owner-fw"))
        bypass_acl = HopCheckResult(hostname="edge-a", vendor="asa")
        bypass_acl.ingress_check = WalkResult(verdict="PERMIT", acl_name="OUTSIDE", direction="in")
        owner_check = HopCheckResult(hostname="owner-fw", vendor="fortigate")
        owner_check.ingress_check = WalkResult(verdict="PERMIT", acl_name="policy", direction="in")
        with (patch.object(resolver, "_detect_ipsec_entry", return_value=None),
              patch.object(IPsecResolver, "resolve_ipsec", return_value=None),
              patch.object(resolver, "_check_entry_acl", return_value=[bypass_acl]) as entry_checks,
              patch.object(acl_engine, "check_single_hop_acl", return_value=owner_check)):
            first = resolver.resolve(source, destination, dst_port=8443, destination_owner=direction.dst_owner)
            self.assertEqual([(h.hostname, h.ingress_interface) for h in first.hops],
                             [("edge-a", "outside"), ("owner-fw", "transit")])
            self.assertTrue(first.complete)
            self.assertEqual(first.alternatives, [])
            self.assertEqual(entry_checks.call_count, 1)
            self.assertTrue(any("Return route on owner-fw: 203.0.113.0/24 via 198.51.100.1" in n for n in first.notes))
            with redirect_stdout(io.StringIO()) as output:
                report.output_branches("human", [dict(
                    request=dict(src=source, dst=destination, proto="tcp", port=8443, direction="inbound"),
                    path_result=None, hop_results=first.acl_results, gaps=[], generated={}, mode="check",
                    inbound_result=first)])
            self.assertIn(f"{source} → {destination}", output.getvalue())
            self.assertNotIn("Branch 1/", output.getvalue())
            self.assertNotIn("other-", output.getvalue())

            # Equal-cost return gateways lead to two distinct entry devices.
            devices["edge-b"] = device([("inside", "198.51.100.9", transit),
                                        ("outside", "203.0.113.130", outside_net)], edge["routes"], "asa")
            owner["routes"].append(route(source_net, "transit", "198.51.100.9"))
            first = resolver.resolve(source, destination, destination_owner="owner-fw")
            self.assertEqual({b.entry_device for b in (first, *first.alternatives)}, {"edge-a", "edge-b"})

            # Missing peer ownership stops the trace on the chosen link. It
            # cannot turn every device sharing that subnet into an ingress.
            owner["routes"] = [route(dest_net, "inside"), route(source_net, "transit", "198.51.100.254")]
            first = resolver.resolve(source, destination, destination_owner="owner-fw")
            self.assertEqual((first.entry_device, first.entry_iface, first.alternatives), ("owner-fw", "transit", []))
            self.assertTrue(any("Gateway 198.51.100.254 has no exact match" in n for n in first.notes))

            # A managed peer with missing return evidence isn't a new edge.
            owner["routes"] = [route(dest_net, "inside"), route(source_net, "transit", "198.51.100.1")]
            edge["routes"] = [route(dest_net, "inside", "198.51.100.2")]
            first = resolver.resolve(source, destination)
            self.assertFalse(first.complete)
            self.assertIsNone(first.entry_device)
            self.assertTrue(any("edge-a / inside has no cached return route" in n for n in first.notes))

    def test_ios_json_route_captures_keep_inbound_vrf_scoped(self):
        self.put(self.cache, "edge/_meta.json", json.dumps(dict(vendor="ios", site="LAB")))
        self.put(self.cache, "edge/running_config.txt", """version 17.9
interface Ethernet1
 vrf forwarding BLUE
 ip address 192.0.2.1 255.255.255.0
 ip address 198.19.22.1 255.255.255.0 secondary
!
interface Ethernet2
 vrf forwarding BLUE
 ip address 198.51.100.2 255.255.255.0
!
interface Ethernet3
 vrf forwarding RED
 ip address 203.0.113.2 255.255.255.0
!""")
        self.put(self.cache, "edge/routing_state.txt", json.dumps(["""Routing Table: BLUE
C 198.19.22.0/24 is directly connected, Ethernet1
S 0.0.0.0/0 [1/0] via 198.51.100.1
Routing Table: RED
C 203.0.113.0/24 is directly connected, Ethernet3
"""]))
        devices = pr.build_device_map(self.cache, self.reader)
        self.assertEqual(len(devices["edge"]["routes"]), 3)
        resolver = InboundResolver(devices, self.reader, self.cache)
        with (patch.object(resolver, "_detect_ipsec_entry", return_value=None),
              patch.object(IPsecResolver, "resolve_ipsec", return_value=None)):
            result = resolver.resolve("203.0.113.8", "198.19.22.5", destination_owner="edge")
        self.assertTrue(result.complete)
        self.assertEqual((result.entry_iface, result.hops[0].egress_interface), ("Ethernet2", "Ethernet1"))
        self.assertEqual(result.alternatives, [])
        self.assertTrue(any("Return route on edge: 0.0.0.0/0 via 198.51.100.1" in n for n in result.notes))

    def test_ios_literal_banner_delimiters_through_archive_reader(self):
        prefix = "version 17.9\nbanner motd \x03\n"
        for configs, body in ((self.old_configs, "before"), (self.configs, "after")):
            self.put(configs, "LAB/routers/edge.cfg", prefix + body + "\n\x03\nend")
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("  Device management and AAA | 1 resource updated", brief)
        self.assertIn('-banner motd / "before"', detail)
        self.assertIn('+banner motd / "after"', detail)
        for value in (prefix + "unfinished", prefix + "text\x00\n\x03", prefix + "text\n\x03\n\x03"):
            self.put(self.configs, "LAB/routers/edge.cfg", value)
            self.assertEqual(current.config("edge", self.reader).status, "unsupported binary or encoded capture")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.configs = self.root / "running_configs/encrypted"
        self.cache = self.root / "device_cache/encrypted"
        self.old_configs = self.root / "history/running_configs/encrypted/v1"
        self.old_cache = self.root / "history/device_cache/encrypted/v1"

    def put(self, root, path, value):
        dest = root / path
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_text(value)
        return dest

    def reader(self, path):
        path = Path(path)
        self.assertTrue(path.is_relative_to(self.root))
        return read_capture_text(path, lambda *_: self.fail("Unexpected vault envelope in plaintext fixture"))

    def snapshots(self):
        for index, (configs, cache) in enumerate(((self.old_configs, self.old_cache), (self.configs, self.cache))):
            body = "hostname edge\nobject network WEB\n host 192.0.2.2\n"
            if index:
                body += "access-list EDGE permit ip any any\nrouter ospf 1\n passive-interface Ethernet1\n"
            self.put(configs, "LAB/firewalls/edge.cfg", body)
            snap = dict(vendor="asa", inventory_alias="edge", collected_at=f"2026-01-0{index+1}T12:00:00Z",
                        fields=dict(uptime_seconds=(80000, 600)[index]),
                        commands=[dict(id="rip_database", status="captured", saved=True),
                                  dict(id="cpu", status=("captured", "failed")[index], saved=not index)])
            self.put(cache, "edge/system_health.json", json.dumps(snap))
            self.put(cache, "edge/routing_rip_database.txt", ("R 192.0.2.0/24", "R 203.0.113.0/24")[index])
            self.put(cache, "edge/routing_state.txt", f"S 192.0.2.0/24 via 198.51.100.{index+1}")
        self.put(self.cache.parent, "_last_harvest_report.json", json.dumps(
            dict(failed_hosts=[dict(host="edge")], report_generated="2026-01-02")))

    def test_full_report_and_lookup_through_cli(self):
        self.snapshots()
        cfg = self.configs / "LAB/firewalls/edge.cfg"
        config = cfg.read_text().replace("hostname edge", "hostname branch-fw-a")
        cfg.write_text(config + "object network STORAGE\n fqdn v4 app.blob.example.invalid\n")
        def writer(path, value):
            Path(path).write_text("FIXTURE\n" + value)
            return True
        fixture = SimpleNamespace(read_archive_file=self.reader, write_vault_text=writer)
        env = {"LAB_ANSIBLE_WAREHOUSE": str(self.root), "LAB_ANSIBLE_CONFIG_FILE": str(self.root / "no-config"),
               "LAB_ANSIBLE_RUNNING_CONFIGS": str(self.configs), "LAB_ANSIBLE_DEVICE_CACHE": str(self.cache)}
        with patch.dict(os.environ, env), patch.dict(sys.modules, {"lab_vault_helper": fixture}):
            for args in (["objects", "--device", "edge", "--query", "192.0.2.2"],
                         ["objects", "--device", "edge", "--query", "app.blob.example.invalid"],
                         ["changes", "--all"]):
                with patch.object(sys, "argv", ["check.py", *args]), redirect_stdout(io.StringIO()) as output:
                    check.main()
                if args[0] == "objects":
                    name = "STORAGE" if args[-1] == "app.blob.example.invalid" else "WEB"
                    self.assertIn(f"Name: {name} | address object", output.getvalue())
                    self.assertIn("Device: branch-fw-a\nInventory alias: edge", output.getvalue())
        summary, = self.root.glob("reports/firewall_offline_checks/*/summary.txt")
        self.assertEqual(summary.stat().st_mode & 0o777, 0o600)
        brief = summary.read_text()
        self.assertIn("branch-fw-a | inventory alias edge | device-0001.txt.vault", brief)
        for expected in ("ACL and policy", "Routing protocols", "Possible reboot", "cpu=failed",
                         "device cache did not refresh", "rip_database"):
            self.assertIn(expected, brief)
        self.assertNotIn("access-list EDGE", brief)
        detail = next(summary.parent.glob("*.vault")).read_text()
        for expected in ("+access-list EDGE", "+router ospf 1 / passive-interface", "+S 192.0.2.0/24", "+R 203.0.113.0/24"):
            self.assertIn(expected, detail)

    def test_legacy_operations_flag_includes_routing_and_opens_selected_details(self):
        self.snapshots()
        def writer(path, value):
            Path(path).write_text(value)
            return True
        fixture = SimpleNamespace(read_archive_file=self.reader, write_vault_text=writer)
        env = {"LAB_ANSIBLE_WAREHOUSE": str(self.root), "LAB_ANSIBLE_CONFIG_FILE": str(self.root / "no-config"),
               "LAB_ANSIBLE_RUNNING_CONFIGS": str(self.configs), "LAB_ANSIBLE_DEVICE_CACHE": str(self.cache)}
        args = ["check.py", "changes", "--device", "edge", "--config-only"]
        output = io.StringIO()
        with (patch.dict(os.environ, env), patch.dict(sys.modules, {"lab_vault_helper": fixture}),
              patch.object(sys, "argv", args), patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(output, "isatty", return_value=True), redirect_stdout(output),
              patch("builtins.input") as prompt):
            check.main()
        prompt.assert_not_called()
        self.assertIn("+access-list EDGE", output.getvalue())
        rendered = output.getvalue()
        self.assertIn("Firewall configuration and routing changes", rendered)
        self.assertIn("Installed routes (routing_state.txt): captured records changed (1 removed, 1 added)", rendered)
        self.assertIn("+S 192.0.2.0/24 via 198.51.100.2", rendered)
        self.assertLess(rendered.index("Observed routing from saved captures"), rendered.index("\n  Running config:"))
        self.assertNotIn("cpu=failed", output.getvalue())
        summary, = self.root.glob("reports/firewall_offline_checks/*/summary.txt")
        self.assertNotIn("access-list EDGE", summary.read_text())
        self.assertIn("ACL and policy", summary.read_text())
        report = next(summary.parent.glob("*.vault")).read_text()
        headings = {}
        for name in ("SUMMARY", "ROUTING DETAILS", "Installed routes (routing_state.txt)",
                     "Routing protocol observations", "CONFIGURATION DETAILS", "Running config",
                     "ACL and policy", "Routing protocols"):
            line, = [line for line in report.splitlines() if line.strip(" =─") == name]
            self.assertEqual(len(line), 78)
            self.assertLessEqual(abs(line.index(name) - (len(line) - line.index(name) - len(name))), 1)
            headings[name] = line
            self.assertIn(f"\n\n{line}\n", report)
        self.assertIn(f"{headings['SUMMARY']}\n\n  Observed routing from saved captures\n    Installed routes", report)
        self.assertIn(f"{headings['ROUTING DETAILS']}\n\n{headings['Installed routes (routing_state.txt)']}\n  Baseline", report)
        self.assertIn("\n\n--- baseline\n+++ current\n-S 192.0.2.0/24", report)
        self.assertIn(f"{headings['Routing protocol observations']}\n  Baseline", report)
        self.assertIn(f"{headings['CONFIGURATION DETAILS']}\n\n{headings['Running config']}\n  Baseline", report)
        self.assertIn("Literal line comparison:", report)
        self.assertIn("Normalized records by module", report)

    def test_interactive_full_report_opens_multiple_devices_and_pipe_keeps_summary_only(self):
        self.snapshots()
        self.put(self.old_configs, "LAB/firewalls/other.cfg", "hostname other")
        self.put(self.configs, "LAB/firewalls/other.cfg", "hostname other\nobject network SECOND\n host 192.0.2.3")

        def writer(path, value):
            Path(path).write_text(value)
            return True

        fixture = SimpleNamespace(read_archive_file=self.reader, write_vault_text=writer)
        env = {"LAB_ANSIBLE_WAREHOUSE": str(self.root), "LAB_ANSIBLE_CONFIG_FILE": str(self.root / "no-config"),
               "LAB_ANSIBLE_RUNNING_CONFIGS": str(self.configs), "LAB_ANSIBLE_DEVICE_CACHE": str(self.cache)}
        output = io.StringIO()
        with (patch.dict(os.environ, env), patch.dict(sys.modules, {"lab_vault_helper": fixture}),
              patch.object(sys.stdin, "isatty", return_value=True)):
            with (patch.object(sys, "argv", ["check.py", "changes"]), patch.object(output, "isatty", return_value=True),
                  patch("builtins.input", side_effect=["", "1", "2", ""]), redirect_stdout(output)):
                check.main()
            self.assertIn("[1] edge | inventory alias edge", output.getvalue())
            self.assertIn("[2] other | inventory alias other", output.getvalue())
            self.assertIn("+access-list EDGE", output.getvalue())
            self.assertIn("+object network SECOND", output.getvalue())
            with (patch.object(sys, "argv", ["check.py", "changes", "--device", "edge"]),
                  patch("builtins.input") as prompt, redirect_stdout(io.StringIO()) as piped):
                check.main()
            prompt.assert_not_called()
            self.assertIn("ACL and policy", piped.getvalue())
            self.assertNotIn("+access-list EDGE", piped.getvalue())

    def test_operations_report_keeps_routing_section_without_saved_captures(self):
        for configs in (self.old_configs, self.configs):
            self.put(configs, "LAB/firewalls/edge.cfg", "hostname edge")
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, detail = compare_device("edge", previous, current, self.reader, report_scope="config-and-routing")
        self.assertEqual(brief[0], "Observed routing from saved captures")
        self.assertEqual(detail[0].strip(" ="), "ROUTING DETAILS")
        self.assertIn("  Installed routes (routing_state.txt): comparison unavailable (missing → missing)", brief)
        self.assertIn("  Routing protocol observations: comparison unavailable (missing → missing)", brief)
        self.assertIn("No changes in the static routes, routing policy or routing protocols report sections.", brief)

    def test_operations_view_shows_fortigate_routing_changes_and_availability(self):
        self.snapshots()
        for index, (config, cache) in enumerate(((self.old_configs, self.old_cache), (self.configs, self.cache))):
            interface = f"192.0.2.{index + 1}"
            self.put(config, "LAB/firewalls/edge.cfg",
                     f"config router static\nedit 7\nset gateway {interface}\nnext\nend\n"
                     f"config router bgp\nset as 65000\nconfig neighbor\nedit 192.0.2.3\n"
                     f"set remote-as {65001 + index}\nnext\nend\nend")
            self.put(cache, "edge/routing_state.txt",
                     f"Routing table for VRF=10\nB 203.0.113.0/24 [20/0] via {interface}, port1, 00:00:0{index}\n"
                     f"Routing table for VRF=20\nS* 0.0.0.0/0 [10/0] via 198.51.100.1, port2, 00:00:0{index}")
            health = dict(vendor="fortios", inventory_alias="edge", collected_at=f"2026-01-0{index+1}T12:00:00Z",
                          fields=dict(uptime_seconds=(80000, 600)[index]),
                          commands=[dict(id="bgp_summary", status="captured", saved=True)],
                          routing=dict(protocols={"bgp": dict(collection_status="captured", neighbors=[
                              dict(peer="192.0.2.3", state=("Established", "Idle")[index], read_id="bgp_summary")])}))
            self.put(cache, "edge/system_health.json", json.dumps(health))
            self.put(cache, "edge/routing_bgp_summary.txt", "\n".join([
                "VRF 10 BGP router identifier 192.0.2.254, local AS number 65000",
                f"BGP table version is {index + 1}",
                "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd",
                f"192.0.2.3 4 65001 {index} {index} {index} 0 0 00:00:0{index} " + ("3", "Idle")[index],
                "Total number of neighbors 1"]))

        def writer(path, value):
            Path(path).write_text(value)
            return True

        fixture = SimpleNamespace(read_archive_file=self.reader, write_vault_text=writer)
        env = {"LAB_ANSIBLE_WAREHOUSE": str(self.root), "LAB_ANSIBLE_CONFIG_FILE": str(self.root / "no-config"),
               "LAB_ANSIBLE_RUNNING_CONFIGS": str(self.configs), "LAB_ANSIBLE_DEVICE_CACHE": str(self.cache)}
        args = ["check.py", "changes", "--device", "edge", "--config-and-routing"]
        output = io.StringIO()
        with (patch.dict(os.environ, env), patch.dict(sys.modules, {"lab_vault_helper": fixture}),
              patch.object(sys, "argv", args), patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(output, "isatty", return_value=True), redirect_stdout(output)):
            check.main()
        rendered = output.getvalue()
        for expected in ("Static routes and routing policy | 1 resource updated", "Routing protocols | 1 resource updated",
                         "Installed routes (routing_state.txt): captured records changed (1 removed, 1 added)",
                         "-10 | B 203.0.113.0/24 [20/0] via 192.0.2.1",
                         "+10 | B 203.0.113.0/24 [20/0] via 192.0.2.2",
                         "BGP recognized neighbor rows", "VRF: 10", "state Idle"):
            self.assertIn(expected, rendered)
        for hidden in ("-20 |", "+20 |", "Possible reboot", "BGP table version is"):
            self.assertNotIn(hidden, rendered)
        self.put(self.old_cache, "edge/routing_state.txt", "Command fail. Return code -61")
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, detail = compare_device("edge", previous, current, self.reader, report_scope="config-and-routing")
        self.assertIn("  Installed routes (routing_state.txt): comparison unavailable (route command failed in capture → available)", brief)
        self.assertFalse(any(row.startswith("+10 |") for row in detail))
        self.assertIn("  Static routes and routing policy | 1 resource updated", brief)

    def test_legacy_route_text_compares_across_encodings(self):
        self.snapshots()
        old = self.old_cache / "edge/routing_state.txt"
        new = self.cache / "edge/routing_state.txt"
        routes = 'VRF: “blue”\r\nS 192.0.2.0/24 via 198.51.100.1\r\n'
        raw = routes.encode("cp1252")
        self.assertEqual(raw[5], 0x93)
        old.write_bytes(raw)
        new.write_bytes(routes.encode("utf-8-sig"))
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, _ = compare_device("edge", previous, current, self.reader)
        self.assertIn("routing_state.txt: no differences in compared records", brief)
        new.write_bytes(routes.replace("198.51.100.1", "198.51.100.2").encode("utf-8"))
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("routing_state.txt: captured records changed", brief)
        self.assertIn("+S 192.0.2.0/24 via 198.51.100.2", detail)
        self.assertEqual(old.read_bytes(), raw)

    def test_vault_envelope_decodes_only_decrypted_bytes(self):
        path = self.root / "capture.txt"
        envelope = b"$ANSIBLE_VAULT;1.1;AES256\nsynthetic-envelope\n"
        path.write_bytes(envelope)
        decrypt = Mock(return_value=b"VRF: \x93blue\x94\r\n")
        self.assertEqual(read_capture_text(path, decrypt), "VRF: “blue”\n")
        decrypt.assert_called_once_with(path, envelope)
        decrypt.side_effect = OSError("fixture decryption failure")
        with self.assertRaises(OSError):
            read_capture_text(path, decrypt)

    def test_capture_format_status_distinguishes_known_envelopes(self):
        path = self.root / "capture.txt"
        decrypt = Mock(return_value=b"$ANSIBLE_VAULT;1.1;AES256\ninner-envelope")
        cases = [
            (b"$ANSIBLE_VAULT;1.1;AES256\nouter-envelope", "nested Ansible Vault envelope"),
            (b"\xef\xbb\xbf$ANSIBLE_VAULT;1.1;AES256\nenvelope", "unrecognized Ansible Vault header"),
            (b"\x1f\x8bfixture", "unsupported compressed capture"),
            (b"Salted__fixture", "unsupported OpenSSL-encrypted capture"),
        ]
        for raw, expected in cases:
            path.write_bytes(raw)
            with self.assertRaisesRegex(CaptureFormatError, expected):
                read_capture_text(path, decrypt)
        decrypt.assert_called_once()

    def test_linked_route_snapshots_are_identified_without_opening_other_generations(self):
        self.snapshots()
        route = self.old_cache / "edge/routing_state.txt"
        route.write_bytes(b"VRF\x00fixture")
        for generation in ("v2", "v3"):
            other = self.old_cache.with_name(generation) / "edge"
            other.mkdir(parents=True)
            os.link(route, other / "routing_state.txt")
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        reader = Mock(side_effect=self.reader)
        brief, detail = compare_device("edge", previous, current, reader, report_scope="config-and-routing")
        self.assertIn("  routing_state.txt: v1, v2, v3 share the same archived file", brief)
        self.assertIn("           Unexpected byte 0x00 at offset 3 in a file without a recognized Vault header.", detail)
        self.assertFalse(any("/v2/" in call.args[0] or "/v3/" in call.args[0] for call in reader.call_args_list))
        self.assertTrue(any(row.startswith("+access-list EDGE") for row in detail))

    def test_binary_diagnostic_reports_decryption_stage(self):
        path = self.root / "capture.txt"
        path.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nsynthetic")
        with self.assertRaises(CaptureFormatError) as caught:
            read_capture_text(path, Mock(return_value=b"ABC\x00fixture"))
        self.assertEqual(caught.exception.detail, "Unexpected byte 0x00 at offset 3 after Vault decryption.")

    def test_unreadable_primary_config_uses_same_generation_cached_copy(self):
        self.snapshots()
        primary = self.old_configs / "LAB/firewalls/edge.cfg"
        primary.write_bytes(b"\x00synthetic binary")
        self.put(self.old_cache, "edge/running_config.txt", "hostname edge\n")
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        self.assertEqual(previous.config("edge", self.reader).status, "unsupported binary or encoded capture")
        brief, detail = compare_device("edge", previous, current, self.reader, report_scope="config-and-routing")
        self.assertIn("Running config: changes by section", brief)
        self.assertIn("+access-list EDGE permit ip any any", detail)
        self.assertTrue(any("Baseline available" in row and "v1/edge/running_config.txt" in row for row in detail))
        self.assertTrue(any("Primary capture unsupported binary or encoded capture" in row and str(primary) in row
                            for row in detail))

    def test_archived_command_list_and_plain_routes_compare_individually(self):
        self.snapshots()
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        routes = [f"S 192.0.2.{n}/32 via 198.51.100.1" for n in range(1, 201)]
        for envelope in ([{"unexpected": "field"}], [], [[]], [""], [["nested"], ["extra command"]]):
            self.put(self.old_cache, "edge/routing_state.txt", json.dumps(envelope))
            source = previous.file("edge", "routing_state.txt", self.reader)
            self.assertNotEqual(source.status, "available")
        for envelope in (["\n".join(routes)], [routes]):
            self.put(self.old_cache, "edge/routing_state.txt", json.dumps(envelope))
            self.put(self.cache, "edge/routing_state.txt", "\n".join(reversed(routes)))
            brief, _ = compare_device("edge", previous, current, self.reader)
            self.assertIn("routing_state.txt: no differences in compared records", brief)
            self.put(self.cache, "edge/routing_state.txt", "\n".join([*routes, "S 203.0.113.0/24 via 198.51.100.2"]))
            _, detail = compare_device("edge", previous, current, self.reader)
            route_detail = detail[detail.index("routing_state.txt"):detail.index("routing_rip_database.txt")]
            self.assertEqual([row for row in route_detail if row.startswith(("+S", "-S"))],
                             ["+S 203.0.113.0/24 via 198.51.100.2"])
            self.assertNotIn(routes[0], "\n".join(route_detail))

    def test_asa_acl_display_metadata_and_recompilation(self):
        self.snapshots()
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        old = ("access-list cached ACL log flows: total 12, denied 2 (deny-flow-max 4096)\n"
               "access-list WAN; 1 element\n"
               "access-list WAN line 1 advanced permit ip v4-object-group WEB(0xf0000001) "
               "host 192.0.2.1(0xf0010001) (hitcount=16) (Last Hit=04:38:46 UTC Feb 6 2024) 0x111")
        new = (old.replace("total 12", "total 13").replace("1 element", "1 element; name hash: 0x1234")
               .replace("line 1", "line 3").replace("0001)", "0002)").replace("16)", "23)")
               .replace("04:38:46", "05:04:15").replace("0x111", "0x222"))
        self.put(self.old_cache, "edge/acl_state.txt", json.dumps([old]))
        self.put(self.cache, "edge/acl_state.txt", new)
        brief, _ = compare_device("edge", previous, current, self.reader)
        self.assertIn("acl_state.txt: no differences in compared records", brief)
        self.assertEqual(acl_records(new.replace("permit ip", "deny ip")),
                         ["access-list WAN advanced deny ip v4-object-group WEB host 192.0.2.1"])
        self.assertIn("access-list WAN remark audit 0x1234", acl_records("access-list WAN line 3 remark audit 0x1234"))
        warning = "WARNING: OOB Access-list config change detected. Possible modification from,"
        self.put(self.cache, "edge/acl_state.txt", json.dumps([warning]))
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("acl_state.txt: comparison unavailable (available → incomplete ACL capture during recompilation)", brief)
        self.assertFalse(any(row.startswith("-access-list WAN") for row in detail))

    def test_full_report_discloses_unusable_route_source_and_compares_config(self):
        self.snapshots()
        baseline = self.old_cache / "edge/routing_state.txt"
        env = {"LAB_ANSIBLE_WAREHOUSE": str(self.root), "LAB_ANSIBLE_CONFIG_FILE": str(self.root / "no-config"),
               "LAB_ANSIBLE_RUNNING_CONFIGS": str(self.configs), "LAB_ANSIBLE_DEVICE_CACHE": str(self.cache)}
        fixture = SimpleNamespace(read_archive_file=self.reader, write_vault_text=lambda path, text: Path(path).write_text(text))
        for raw, reason in ((b"VRF: \x93\0binary", "unsupported binary or encoded capture"),
                            (b"VRF: \x81", "unsupported text encoding")):
            baseline.write_bytes(raw)
            output = io.StringIO()
            with (patch.dict(os.environ, env), patch.dict(sys.modules, {"lab_vault_helper": fixture}),
                  patch.object(sys, "argv", ["check.py", "changes"]), patch.object(sys.stdin, "isatty", return_value=True),
                  patch("builtins.input", side_effect=["1"]), patch.object(output, "isatty", return_value=True),
                  redirect_stdout(output)):
                check.main()
            self.assertIn(f"routing_state.txt: comparison unavailable ({reason} → available)", output.getvalue())
            self.assertIn("+access-list EDGE", output.getvalue())
            self.assertNotIn("+S 192.0.2.0/24", output.getvalue())
            self.assertNotIn("[ERROR]", output.getvalue())

    def test_device_name_uses_evidence_and_preserves_alias_fallback(self):
        config = Source(Path("branch.cfg"), "available", "hostname prior-example", "2025-01-01T09:00:00+00:00")
        health = Source(Path("system_health.json"), "available")
        data = {"fields": {"hostname": "actual-example"}, "collected_at": "2025-01-01T10:00:00Z"}
        name, evidence = device_identity("edge", config, (health, data))
        self.assertEqual(name, "actual-example")
        self.assertIn("name conflict", evidence)
        config.modified = "2025-01-01T11:00:00+00:00"
        self.assertEqual(device_identity("edge", config, (health, data))[0], "prior-example")
        ambiguous = Source(Path("branch.cfg"), "available", "hostname a\nhostname b")
        name, evidence = device_identity("edge", ambiguous, (Source(None, "missing"), {}))
        self.assertEqual(name, "edge")
        self.assertIn("device hostname unverified", evidence)

    def test_history_gaps_retained_file_and_failed_write(self):
        cfg = self.put(self.configs, "LAB/routers/edge.cfg", "hostname edge")
        old = self.old_configs / "LAB/routers/edge.cfg"
        old.parent.mkdir(parents=True)
        os.link(cfg, old)
        prev, now = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, _ = compare_device("edge", prev, now, self.reader)
        self.assertIn("same retained file", "\n".join(brief))
        self.assertIn("comparison unavailable", "\n".join(brief))
        with self.assertRaises(OSError):
            check.write_report(["edge"], prev, now, "v1", self.root / "reports", self.reader,
                               lambda *_: False, ("no harvest", {}))
        self.assertFalse(list((self.root / "reports/firewall_offline_checks").iterdir()))
        self.assertIn("2001:db8:20::/64", route_lines("2001:db8:20::/64 via x 00:02:10")[0])

    def test_route_order_and_ecmp_order_do_not_change_report(self):
        self.snapshots()
        before = """Routing Table: BLUE
O IA 203.0.113.0/24 [110/5] via 192.0.2.1, 00:00:10, Ethernet1
                    [110/5] via 192.0.2.2, 00:00:10, Ethernet2
C 198.51.100.0/24 is directly connected, Ethernet3
Routing Table: RED
S 203.0.113.0/24 [1/0] via 192.0.2.3, Ethernet4
"""
        after = """Routing Table: RED
S 203.0.113.0/24 [1/0] via 192.0.2.3, Ethernet4
Routing Table: BLUE
C 198.51.100.0/24 is directly connected, Ethernet3
O IA 203.0.113.0/24 [110/5] via 192.0.2.2, 00:00:20, Ethernet2
                    [110/5] via 192.0.2.1, 00:00:20, Ethernet1
"""
        self.put(self.old_cache, "edge/routing_state.txt", before)
        self.put(self.cache, "edge/routing_state.txt", after)
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, _ = compare_device("edge", previous, current, self.reader)
        self.assertIn("routing_state.txt: no differences in compared records", brief)
        self.put(self.cache, "edge/routing_state.txt", after.replace("via 192.0.2.2", "via 192.0.2.4"))
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("routing_state.txt: captured records changed", brief)
        self.assertIn("+BLUE | O IA 203.0.113.0/24 [110/5] via 192.0.2.4, <age>, Ethernet2", detail)

    def test_config_object_and_acl_insertions_do_not_flood_the_report(self):
        self.snapshots()
        objects = [f"object network APP-{i}\n host 192.0.2.{i}" for i in range(1, 250)]
        rules = [f"permit tcp object APP-{i} any eq 443" for i in range(1, 250)]
        new_object = "object network APP-NEW\n host 198.51.100.99"
        new_rule = "deny tcp host 198.51.100.99 any eq 22"

        def config(object_blocks, aces, increment):
            rule_lines = [f" {i * increment} {rule}" for i, rule in enumerate(aces, 1)]
            return "\n".join(["hostname edge", *object_blocks, "ip access-list extended EDGE", *rule_lines])

        before = config(objects, rules, 10)
        after = config([*objects[:5], new_object, *objects[5:]], [*rules[:5], new_rule, *rules[5:]], 20)
        self.put(self.old_configs, "LAB/firewalls/edge.cfg", before)
        self.put(self.configs, "LAB/firewalls/edge.cfg", after)
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        _, detail = compare_device("edge", previous, current, self.reader)
        config_detail = detail[:detail.index("System health")]
        self.assertEqual([line for line in config_detail if line.startswith("+") and not line.startswith("+++")],
                         ["+ip access-list extended EDGE / " + new_rule,
                          "+object network APP-NEW", "+object network APP-NEW / host 198.51.100.99"])
        self.assertFalse(any(line.startswith("-") and not line.startswith("---") for line in config_detail))

    def test_acl_resequence_alone_is_quiet_and_precedence_change_is_reported(self):
        self.snapshots()
        before = "ip access-list extended EDGE\n 10 deny tcp any any eq 22\n 20 permit ip any any"
        renumbered = "ip access-list extended EDGE\n 5 deny tcp any any eq 22\n 15 permit ip any any"
        self.assertIn("Running config: no differences in compared settings", compare_config(before, renumbered)[0])
        after = "ip access-list extended EDGE\n 5 permit ip any any\n 15 deny tcp any any eq 22"
        self.put(self.old_configs, "LAB/firewalls/edge.cfg", before)
        self.put(self.configs, "LAB/firewalls/edge.cfg", after)
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("  ACL and policy | 1 entry moved", brief)
        self.assertTrue(any(row.startswith("Moved in ip access-list extended EDGE") for row in detail))

    def test_fortigate_report_normalizes_passwords_keys_and_certificate_wrapping(self):
        self.snapshots()
        before = '''#config-version=fixture
#conf_file_ver=111
config system admin
    edit "admin-fixture"
        set password ENC synthetic-password-a
        set auth-pwd "synthetic-auth-a"
    next
end
config vpn certificate local
    edit "portal"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
synthetic-key-a
-----END ENCRYPTED PRIVATE KEY-----"
        set certificate "
-----BEGIN CERTIFICATE-----
YWJjZA==
-----END CERTIFICATE-----
"
        set password ""
    next
end
config firewall policy
    edit 42
        set action accept
    next
end
'''
        after = (before.replace("conf_file_ver=111", "conf_file_ver=222")
                 .replace("synthetic-password-a", "synthetic-password-b")
                 .replace("synthetic-auth-a", "synthetic-auth-b")
                 .replace("synthetic-key-a", "synthetic-key-b")
                 .replace("YWJjZA==", "YWJj\nZA=="))
        self.put(self.old_configs, "LAB/firewalls/edge.cfg", before)
        self.put(self.configs, "LAB/firewalls/edge.cfg", after)
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("Running config: no differences in compared settings", brief)
        self.assertTrue(any("protected fields are compared by presence" in row for row in detail))
        changed = (after.replace("YWJj\nZA==", "ZWZnaA==")
                   .replace("set action accept", "set action deny")
                   .replace('set password ""', 'set password "synthetic-new"'))
        self.put(self.configs, "LAB/firewalls/edge.cfg", changed)
        _, detail = compare_device("edge", previous, current, self.reader)
        self.assertFalse(any("set certificate " in row for row in detail))
        self.assertIn("+config firewall policy / edit 42 / set action deny", detail)
        self.assertIn('+config vpn certificate local / edit "portal" / set password <protected value set>', detail)
        for secret in ("synthetic-password", "synthetic-key", "synthetic-auth", "synthetic-new", "-----BEGIN", "ZWZnaA=="):
            self.assertNotIn(secret, "\n".join(detail))

    def test_junos_path_swap_between_prefixes_remains_a_change(self):
        before = """inet.0: 2 destinations, 2 routes
198.51.100.0/24 *[Static/5] 00:03:00
                    > to 192.0.2.1 via ge-0/0/0.0
203.0.113.0/24 *[Static/5] 00:03:00
                    > to 192.0.2.2 via ge-0/0/0.0
"""
        after = before.replace("192.0.2.1", "192.0.2.3").replace("192.0.2.2", "192.0.2.1").replace("192.0.2.3", "192.0.2.2")
        diff = record_delta(route_records(before), route_records(after))
        self.assertIn("+inet.0 | 198.51.100.0/24 *[Static/5] <age> | > to 192.0.2.2 via ge-0/0/0.0", diff)

    def test_operational_acl_ignores_renumbering_and_config_keeps_order(self):
        first = "access-list EDGE extended deny tcp any any eq 22"
        second = "access-list EDGE extended permit ip any any"
        before = f"{first}\n{second}"
        after = f"{second}\n{first}"
        self.assertIn("  ACL and policy | 1 entry moved", compare_config(before, after)[0])
        captures = [before.replace(" EDGE ", " EDGE line 1 ", 1), after.replace(" EDGE ", " EDGE line 9 ", 1)]
        self.assertFalse(record_delta(*(acl_records(capture) for capture in captures)))

    def test_raw_protocol_output_ignores_row_order_but_keeps_value_changes(self):
        self.snapshots()
        self.put(self.old_cache, "edge/routing_rip_database.txt", "R 198.51.100.0/24\nR 203.0.113.0/24")
        self.put(self.cache, "edge/routing_rip_database.txt", "R 203.0.113.0/24\nR 198.51.100.0/24")
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, _ = compare_device("edge", previous, current, self.reader)
        self.assertFalse(any(line.startswith("rip_database:") for line in brief))
        self.put(self.cache, "edge/routing_rip_database.txt", "R 203.0.113.0/24\nR 192.0.2.0/24")
        brief, detail = compare_device("edge", previous, current, self.reader)
        self.assertIn("rip_database: captured output changed (may include counters)", brief)
        self.assertIn("-R 198.51.100.0/24", detail)
        self.assertIn("+R 192.0.2.0/24", detail)

    def test_cisco_bgp_message_counters_vs_neighbor_state(self):
        header = "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd"
        before = "\n".join(["For address family: IPv4 Unicast", "BGP table version is 10, main routing table version 10",
                            header, "192.0.2.1 4 65001 101 102 10 0 0 01:05:00 80"])
        after = before.replace("10,", "20,").replace("version 10", "version 20").replace("101 102 10", "201 202 20").replace("01:05", "22:15")
        original = cisco_bgp_summary_records(before)
        self.assertEqual(original, cisco_bgp_summary_records(after))
        for changed, expected in [(after.replace("0 0 22:", "1 0 22:"), "InQ 1"),
                                  (after.replace("00 80", "00 Idle (Admin)"), "state Idle (Admin)"),
                                  (after.replace("00 80", "00 81"), "received prefixes 81"),
                                  (after.replace("65001", "65100"), "AS 65100")]:
            diff = record_delta(original, cisco_bgp_summary_records(changed))
            self.assertTrue(any(row.startswith("+") and expected in row for row in diff), diff)
        self.assertIn("unrecognized peer output", cisco_bgp_summary_records(after + "\nunrecognized peer output"))
        self.snapshots()
        for cache, text in ((self.old_cache, before), (self.cache, after)):
            path = cache / "edge/system_health.json"
            health = json.loads(path.read_text())
            health["commands"].append(dict(id="bgp_summary", status="captured", saved=True))
            path.write_text(json.dumps(health))
            self.put(cache, "edge/routing_bgp_summary.txt", text)
        previous, current = Archive(self.old_configs, self.old_cache), Archive(self.configs, self.cache)
        brief, _ = compare_device("edge", previous, current, self.reader)
        self.assertFalse(any(row.startswith("bgp_summary:") for row in brief))
        self.put(self.cache, "edge/routing_bgp_summary.txt", after.replace("00 80", "00 Idle (Admin)"))
        _, detail = compare_device("edge", previous, current, self.reader)
        self.assertTrue(any(row.startswith("+") and "state Idle (Admin)" in row for row in detail))

    def test_real_walk_on_both_inbound_ecmp_interfaces(self):
        cfg = """hostname edge
interface Ethernet1
 ip address 192.0.2.1 255.255.255.0
 ip access-group GOOD out
!
interface Ethernet2
 ip address 198.51.100.1 255.255.255.0
 ip access-group BAD out
!
ip access-list extended GOOD
 10 permit tcp any any eq 443
!
ip access-list extended BAD
 10 deny tcp any any eq 443
!"""
        self.put(self.cache, "edge/running_config.txt", cfg)
        dev = {"edge": dict(vendor="ios", site="LAB", cache_age=1, interfaces={},
                            routes=[dict(prefix="203.0.113.0/24", prefix_len=24,
                                         interface=iface, next_hop="directly_connected") for iface in ("Ethernet1", "Ethernet2")])}
        resolver = InboundResolver(dev, self.reader, self.cache)
        dev["edge"]["routes"].append(dict(prefix="192.0.2.0/24", prefix_len=24, interface="outside",
                                          next_hop="directly_connected"))
        with patch.object(resolver, "_detect_ipsec_entry", return_value=None), \
                patch.object(IPsecResolver, "resolve_ipsec", return_value=None):
            first = resolver.resolve("192.0.2.9", "203.0.113.5", "tcp", 443)
        branches = [first, *first.alternatives]
        self.assertEqual([report.path_verdict(b, b.acl_results) for b in branches], ["PERMIT", "BLOCKED"])
        payload = [dict(path_result=None, inbound_result=b, hop_results=b.acl_results,
                        gaps=[], generated={}, mode="check", request={}) for b in branches]
        with redirect_stdout(io.StringIO()) as output:
            report.output_branches("json", payload)
        data = json.loads(output.getvalue())
        self.assertEqual(data["overall_verdict"], "MIXED")
        self.assertEqual([r["path"][0]["egress_interface"] for r in data["branches"]], ["Ethernet1", "Ethernet2"])
        args = dict(warehouse_override=self.cache, dc="LAB")
        synthetic = dict(paths=dict(vault_helper_path=None, vault_pass_file=None))
        with patch.object(acl_engine, "load_config", return_value=synthetic), \
                patch.object(acl_engine, "make_vault_reader", return_value=self.reader), \
                patch.object(pr, "build_device_map", return_value=dev), \
                patch.object(IPsecResolver, "resolve_ipsec", return_value=None), \
                patch.object(direction_detector, "detect_direction", return_value=SimpleNamespace(
                    direction="internal", notes=[], src_iface="outside")), redirect_stdout(io.StringIO()) as output:
            acl_engine.run("192.0.2.9", "203.0.113.5", "tcp", "443", **args)
        self.assertIn("MIXED (PERMIT, BLOCKED)", output.getvalue())


class FlowChecks(unittest.TestCase):
    def test_fortigate_rule_applies_only_to_its_branch(self):
        config = """config firewall policy
    edit 50
        set srcintf "inside"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set action accept
    next
end"""
        def result(iface, text):
            res = resolve_fortigate("192.0.2.3", "203.0.113.5", text, "inside", iface)
            return walk_fortigate(res["candidate_policies"], {}, {}, "192.0.2.3", "203.0.113.5", "tcp", 443)
        self.assertEqual(result("wan1", config).verdict, "PERMIT")
        self.assertEqual(result("wan2", config).verdict, "IMPLICIT_DENY")
        self.assertEqual(result(None, config).verdict, "UNKNOWN")
        self.assertEqual(result("wan1", "").verdict, "UNKNOWN")

    def test_neighbor_state_change_and_missed_collection(self):
        def health(state, status, up):
            return dict(fields={}, commands=[dict(id="bgp_summary", status=status, saved=status == "captured")],
                        routing=dict(protocols={"bgp": dict(collection_status=status, neighbors=[
                            dict(peer="192.0.2.3", state=state, read_id="bgp_summary", uptime_reported=up)])}))
        old = health("Established", "captured", "10h")
        self.assertNotIn("neighbor rows", "\n".join(health_changes(old, health("Established", "captured", "12h"))))
        diff = "\n".join(health_changes(old, health("Idle", "captured", "0")))
        self.assertIn('BGP recognized neighbor rows', diff)
        self.assertIn('"state": "Idle"', diff)
        self.assertNotIn("neighbor rows", "\n".join(health_changes(old, health("Idle", "failed", "0"))))

    def test_menu_dispatch_without_starting_hub_or_backend(self):
        menu = Path(__file__).with_name("menu.sh")
        command = 'clear() { :; }; python3() { echo "called $*"; }; source "$1"; firewall_offline_menu'
        result = subprocess.run(["bash", "-c", command, "fixture", str(menu)],
                                input="2\n\n3\nv2\n\n1\n2\n192.0.2.1\n198.51.100.1\ntcp\n443\n1\n\nb\n",
                                capture_output=True, text=True, timeout=5, check=True)
        for target in ("check.py objects", "check.py changes --baseline v2", "--mode check --dc LAB_B"):
            self.assertIn(target, result.stdout)

    def test_absent_acl_and_incomplete_branch(self):
        hop = pr.FirewallHop("edge", "asa", "LAB")
        path = pr.PathResult("192.0.2.4", "203.0.113.5", [hop])
        hr = HopCheckResult("edge", "asa")
        self.assertEqual(report.path_verdict(path, [hr]), "UNKNOWN")
        hr.ingress_check = WalkResult("PERMIT")
        path.complete = False
        self.assertEqual(report.path_verdict(path, [hr]), "UNKNOWN")
        deny, allow = WalkResult("EXPLICIT_DENY"), WalkResult("PERMIT")
        self.assertIs(asa_inbound_result(deny, allow), deny)
        self.assertIs(asa_inbound_result(WalkResult("IMPLICIT_DENY"), allow), allow)

    def test_rib_continuations_and_longest_prefix(self):
        examples = [(ios_parser, "O IA 203.0.113.0/24 [110/5] via 192.0.2.1, 00:01:20, Ethernet1"),
                    (asa_parser, "O E2 203.0.113.0 255.255.255.0 [110/5] via 192.0.2.1, 00:01:20, Ethernet1"),
                    (fortigate_parser, "O 203.0.113.0/24 [110/5] via 192.0.2.1, Ethernet1")]
        for parser, first in examples:
            routes = parser.parse_routing_table(first + "\n     [110/5] via 192.0.2.2, Ethernet2")
            default = dict(prefix="0.0.0.0/0", prefix_len=0)
            self.assertEqual([r["interface"] for r in pr.lpm("203.0.113.5", [default, *routes])],
                             ["Ethernet1", "Ethernet2"])


if __name__ == "__main__":
    unittest.main()
