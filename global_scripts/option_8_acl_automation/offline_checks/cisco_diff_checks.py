"""Synthetic Cisco parser checks. Expected changes are explicit fixture lines."""
import unittest

from config_diff import compare_config


class CiscoDiffChecks(unittest.TestCase):
    def test_ftd_rule_id_scopes_content_but_acl_controls_position(self):
        def rule(rule_id, port):
            return [f"access-list EDGE remark rule-id {rule_id}: L4 RULE: rule-{rule_id}",
                    f"access-list EDGE advanced permit tcp any any eq {port} rule-id {rule_id}"]

        a, b, c = rule(101, 80), rule(102, 443), rule(103, 22)
        old = "\n".join([*a, *b])
        _, edits = compare_config(old, old.replace("eq 443", "eq 8443"))
        self.assertTrue(any(row.startswith("Updated  access-list EDGE rule-id 102") for row in edits))
        self.assertEqual([row for row in edits if row.startswith(("-", "+"))],
                         ["-" + b[-1], "+" + b[-1].replace("443", "8443")])
        self.assertTrue(any("FTD coverage" in row for row in edits))
        brief, inserted = compare_config(old, "\n".join([*a, *c, *b]))
        self.assertIn("    1 ACL entry added, 1 ACL remark added", brief)
        self.assertEqual([row for row in inserted if row.startswith(("-", "+", "Moved in "))], ["+" + row for row in c])
        self.assertIn("Position 3 in access-list EDGE", inserted)
        brief, moved = compare_config(old, "\n".join([*b, *a]))
        self.assertTrue(any("entries moved" in row for row in brief))
        self.assertTrue(any("Moved in access-list EDGE" in row for row in moved))

    def test_asa_management_inspection_and_route_maps_keep_context_and_stanza(self):
        # A capture which explicitly identifies the system and both execution spaces.
        system = ("changeto system\nadmin-context RED\ncontext RED\n allocate-interface Ethernet0/1\n"
                  "context BLUE\n allocate-interface Ethernet0/2\n"
                  " config-url ftp://lab.example.invalid/blue.cfg\n"
                  "failover group 1\n primary\n preempt 100\nfailover group 2\n secondary\n preempt 100\n")
        shared = ("access-list FILTER extended permit tcp any any eq 443\n"
                  "class-map WEB\n match access-list FILTER\n"
                  "policy-map INSPECT\n class WEB\n  inspect ftp\n class class-default\n  inspect dns\n"
                  "service-policy INSPECT interface outside\n"
                  "route-map EXPORT permit 10\n set metric 10\nroute-map EXPORT permit 20\n set metric 20\n")
        def config(system, blue):
            return system + "changeto context RED\n" + shared + "changeto context BLUE\n" + blue

        before = config(system, shared)
        edits = (("eq 443", "eq 8443", "access-list FILTER", "access-list FILTER extended permit tcp any any "),
                 ("match access-list FILTER", "match access-list FILTER2", "class-map WEB", "class-map WEB / "),
                 ("inspect ftp", "inspect sip", "policy-map INSPECT / class WEB", "policy-map INSPECT / class WEB / "),
                 ("INSPECT interface outside", "INSPECT2 interface outside", "Service policy binding interface outside", "service-policy "),
                 ("set metric 20", "set metric 25", "route-map EXPORT sequence 20", "route-map EXPORT permit 20 / "))
        for old, new, key, prefix in edits:
            with self.subTest(resource=key):
                _, detail = compare_config(before, config(system, shared.replace(old, new)))
                self.assertTrue(any(row.startswith("Updated  changeto context BLUE / " + key + " |") for row in detail))
                self.assertEqual([row for row in detail if row.startswith(("-", "+", "Moved in "))],
                                 ["-changeto context BLUE / " + prefix + old, "+changeto context BLUE / " + prefix + new])

        _, detail = compare_config(before, config(system.replace("secondary\n preempt 100", "secondary\n preempt 150"), shared))
        self.assertEqual([row for row in detail if row.startswith(("-", "+"))],
                         ["-changeto system / failover group 2 / preempt 100", "+changeto system / failover group 2 / preempt 150"])
        _, detail = compare_config(before, config(system.replace("example-old", "example-new").replace("/blue.cfg", "/blue2.cfg"), shared))
        self.assertTrue(any(row.startswith("Updated  changeto system / context BLUE |") for row in detail))
        self.assertFalse(any("example-old" in row or "example-new" in row for row in detail))

    def test_ios_bgp_and_ospf_disambiguate_reused_peer_and_process(self):
        def family(name, address):
            return (f" address-family ipv4 vrf {name}\n  neighbor 192.0.2.1 remote-as 65001\n"
                    f"  bgp router-id {address}\n exit-address-family")

        blue = family("BLUE", "192.0.2.2")
        red = family("RED", "192.0.2.3")
        before = f"router bgp 65000\n{blue}\n{red}"
        after = f"router bgp 65000\n{red}\n" + blue.replace("65001", "65002")
        _, detail = compare_config(before, after)
        root = "router bgp 65000 / address-family ipv4 vrf BLUE"
        self.assertTrue(any(row.startswith("Updated  " + root) for row in detail))
        self.assertEqual([row for row in detail if row.startswith(("-", "+", "Moved in "))],
                         ["-" + root + " / neighbor 192.0.2.1 remote-as 65001",
                          "+" + root + " / neighbor 192.0.2.1 remote-as 65002"])
        before = "router ospf 1 vrf BLUE\n router-id 192.0.2.1\nrouter ospf 1 vrf RED\n router-id 192.0.2.2"
        _, detail = compare_config(before, before.replace("192.0.2.2", "192.0.2.3"))
        self.assertTrue(any(row.startswith("Updated  router ospf 1 vrf RED") for row in detail))
        self.assertFalse(any("BLUE" in row for row in detail))

    def test_vrf_prefix_identity_and_route_target_reordering(self):
        before = ("vrf definition BLUE\n rd 65000:1\n route-target import 65000:2\n route-target export 65000:3\n"
                  "ip route vrf BLUE 192.0.2.0/24 198.51.100.1\nip route vrf RED 192.0.2.0/24 198.51.100.1")
        after = before.replace("import 65000:2\n route-target export 65000:3", "export 65000:3\n route-target import 65000:2")
        after = after.replace("BLUE 192.0.2.0/24 198.51.100.1", "BLUE 192.0.2.0/24 198.51.100.2")
        brief, detail = compare_config(before, after)
        self.assertIn("  Static routes and routing policy | 1 resource updated", brief)
        self.assertFalse(any("Moved" in row or "RED" in row for row in detail))
        self.assertEqual([row for row in detail if row.startswith(("-", "+"))],
                         ["-ip route vrf BLUE 192.0.2.0/24 198.51.100.1", "+ip route vrf BLUE 192.0.2.0/24 198.51.100.2"])

    def test_ios_banner_body_is_literal_including_command_noise_and_delimiters(self):
        before = ("version 17.9\nbanner motd ^C\nAuthorized\n!\n% Invalid input\n"
                  "interface Ethernet1\nend\n^C\ninterface Ethernet1\n description LAN")
        brief, detail = compare_config(before, before.replace("\n!\n", "\n! new warning\n"))
        self.assertTrue(any("Device management and AAA | 1 resource updated" in row for row in brief))
        self.assertEqual([row for row in detail if row.startswith(("-", "+"))],
                         ['-banner motd / "!"', '+banner motd / "! new warning"'])
        brief, _ = compare_config(before, before.replace("end\n^C\n", "end\n"))
        self.assertIn("comparison unavailable", brief[0])
        brief, _ = compare_config("hostname edge", "hostname edge\n% Invalid input detected")
        self.assertIn("comparison unavailable", brief[0])

    def test_ios_snmp_targets_protect_community_and_retain_destination_attributes(self):
        for opts in ("", " vrf BLUE informs version 2c", " traps version 1"):
            with self.subTest(options=opts):
                before = f"version 17.9\nsnmp-server host 192.0.2.9{opts} fixture-community udp-port 162"
                _, detail = compare_config(before, before.replace("fixture-community", "new-community").replace("162", "1162"))
                self.assertFalse(any("fixture-community" in line or "new-community" in line for line in detail))
                self.assertTrue(any("<protected value set> udp-port 1162" in row for row in detail))
        before = "version 17.9\nsnmp-server host 192.0.2.9 version 3 auth OBSERVER udp-port 162"
        _, detail = compare_config(before, before.replace("162", "1162"))
        self.assertTrue(any("version 3 auth OBSERVER udp-port 1162" in row for row in detail))


if __name__ == "__main__":
    unittest.main()
