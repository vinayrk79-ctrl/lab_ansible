"""Synthetic FortiOS configuration comparison regressions."""
import unittest

from config_diff import ACL, INTERFACE, LOGGING, MANAGEMENT, OBJECT, ROUTE, THREAT, VPN, compare_config


def table(name, commands, entry=None):
    body = f"edit {entry}\n{commands}\nnext" if entry is not None else commands
    return f"config {name}\n{body}\nend"


class FortiOSDiffChecks(unittest.TestCase):
    def test_one_edit_in_global_or_vdom_yields_only_that_setting(self):
        cases = [
            (ACL, "firewall policy", "10", "set logtraffic", "utm", "all"),
            (OBJECT, "firewall address", "WEB", "set fqdn", "www.example.invalid", "app.example.invalid"),
            (OBJECT, "firewall service custom", "WEB", "set tcp-portrange", "443", "8443"),
            (INTERFACE, "system interface", "port1", "set vrf", "3", "4"),
            (ROUTE, "router static", "10", "set gateway", "192.0.2.1", "192.0.2.2"),
            ("Source NAT and PAT", "firewall central-snat-map", "10", "set nat", "enable", "disable"),
            ("Destination NAT (VIPs)", "firewall vip", "WEB", "set mappedip", "192.0.2.3", "192.0.2.4"),
            (VPN, "vpn ipsec phase1-interface", "REMOTE", "set remote-gw", "192.0.2.5", "192.0.2.6"),
            (THREAT, "firewall profile-group", "WEB", "set av-profile", "WEB", "OFFICE"),
            (THREAT, "webfilter profile", "WEB", "set comment", "web", "staff"),
            (MANAGEMENT, "system snmp community", "10", "set status", "enable", "disable"),
            (MANAGEMENT, "user radius", "AUTH", "set server", "192.0.2.7", "192.0.2.8"),
            (LOGGING, "log syslogd setting", None, "set server", "192.0.2.9", "192.0.2.10"),
            ("High availability", "system ha", None, "set priority", "100", "120"),
            ("Network services", "system dhcp server", "10", "set lease-time", "600", "900"),
            ("Other configuration", "vendor-example future-table", "WEB", "set custom", "x", "y"),
        ]
        # VDOM-scoped objects share their IDs, names and settings with their peers.
        blocks = [table(name, f"{field} {old}", entry) for _, name, entry, field, old, _ in cases]
        global_tables = {"system interface", "system snmp community", "system ha"}
        global_config = table("global", "\n".join(block for block, case in zip(blocks, cases) if case[1] in global_tables))
        vdom_commands = "\n".join(block for block, case in zip(blocks, cases) if case[1] not in global_tables)
        red = f"edit red\n{vdom_commands}\nnext"
        blue = f"edit blue\n{vdom_commands}\nnext"
        baseline = global_config + "\n" + table("vdom", blue + "\n" + red)
        for i, (section, name, entry, field, old, new) in enumerate(cases):
            with self.subTest(table=name):
                replacement = table(name, f"{field} {new}", entry)
                changed = global_config.replace(blocks[i], replacement) + "\n" + table(
                    "vdom", red + "\n" + blue.replace(blocks[i], replacement))
                brief, detail = compare_config(baseline, changed)
                self.assertEqual([line for line in brief if line.startswith("  ") and " | " in line],
                                 [f"  {section} | 1 resource updated"])
                scope = "config global" if name in global_tables else "config vdom / edit blue"
                path = f"{scope} / config {name}"
                if entry is not None:
                    path += f" / edit {entry}"
                self.assertEqual([row for row in detail if row.startswith(("+", "-", "Moved in "))],
                                 [f"-{path} / {field} {old}", f"+{path} / {field} {new}"])

    def test_nested_priority_is_local_to_each_profile(self):
        for parent in ("ips sensor", "webfilter urlfilter"):
            with self.subTest(table=parent):
                def profile(name, ids):
                    rules = "\n".join(f"edit {i}\nset action block\nnext" for i in ids)
                    return table(parent, table("entries", rules), name)

                first, second = profile("A", [1, 2]), profile("B", [1, 2])
                baseline = first + "\n" + second
                _, detail = compare_config(baseline, second + "\n" + profile("A", [2, 1]))
                moves = [row for row in detail if row.startswith("Moved in ")]
                self.assertEqual(len(moves), 1)
                self.assertIn(f"config {parent} / edit A / config entries", moves[0])
                self.assertFalse(any(row.startswith(("+", "-")) for row in detail))
                _, detail = compare_config(baseline, second + "\n" + profile("A", [1, 7, 2]))
                self.assertIn(f"Position 2 in config {parent} / edit A / config entries", detail)
                self.assertFalse(any("edit B" in row or row.startswith("Moved in ") for row in detail))

    def test_vdom_declaration_can_be_reopened_for_its_settings(self):
        preamble = "config vdom\nedit root\nnext\nend\n"
        config = table("vdom", table("firewall policy", "set action accept", "1"), "root")
        self.assertIn("no differences", compare_config(preamble + config, config)[0][0])
        _, detail = compare_config(preamble + config, config.replace("action accept", "action deny"))
        self.assertEqual([row.rsplit(" / ", 1)[-1] for row in detail if row.startswith(("-", "+"))],
                         ["set action accept", "set action deny"])

    def test_shaping_policy_position_and_numeric_route_map_order(self):
        one, two = "edit 1\nset status enable\nnext", "edit 2\nset status enable\nnext"
        before = table("firewall shaping-policy", one + "\n" + two)
        after = table("firewall shaping-policy", two + "\n" + one)
        brief, _ = compare_config(before, after)
        self.assertIn(f"  {ACL} | 1 entry moved", brief)
        rule1, rule2 = one.replace("status enable", "action permit"), two.replace("status enable", "action deny")
        before = table("router route-map", table("rule", rule1 + "\n" + rule2), "R")
        after = table("router route-map", table("rule", rule2 + "\n" + rule1), "R")
        self.assertIn("no differences", compare_config(before, after)[0][0])

    def test_escaped_and_single_quoted_members_preserve_the_complete_name(self):
        for members in ("'Cloud East' 'Office West'", r"Cloud\ East Office\ West"):
            with self.subTest(members=members):
                before = table("firewall addrgrp", "set member " + members, "OFFICES")
                swapped = before.replace("East", "TEMP").replace("West", "East").replace("TEMP", "West")
                _, detail = compare_config(before, swapped)
                expected = ("'Cloud East'", "'Office West'") if "'" in members else (r"Cloud\ East", r"Office\ West")
                self.assertEqual([row.rsplit(" / ", 1)[-1] for row in detail if row.startswith("-")],
                                 ["set member " + item for item in expected])
        config = table("firewall addrgrp", "set member 'Cloud East'", "'Office West'")
        self.assertIn("no differences", compare_config(config, config.replace("config firewall addrgrp",
                      "config\tfirewall   addrgrp").replace("edit '", "edit\t'"))[0][0])
        # Retain the original field if an unsupported list spelling cannot be fully tokenized.
        _, detail = compare_config(config, config.replace("'Cloud East'", "unparsed\\"))
        self.assertTrue(any(row.startswith("+") and row.endswith("set member unparsed\\") for row in detail))

    def test_multiline_text_and_malformed_declarations(self):
        before = table("system global", """set alias 'start
Command fail. Return code -1
end
config firewall policy
finish'
set hostname edge""")
        brief, detail = compare_config(before, before.replace("hostname edge", "hostname branch"))
        self.assertIn("changes by section", brief[0])
        self.assertEqual([row for row in detail if row.startswith(("+", "-"))],
                         ["-config system global / set hostname edge", "+config system global / set hostname branch"])
        for broken in (before.replace("finish'", "finish"),
                       table("firewall policy", 'edit "unfinished\nnext'),
                       "config firewall policy\nedit 1\nedit 2\nnext\nnext\nend",
                       'config system global\nset alias "complete" "incomplete\nend',
                       "config user tacacs+\nedit SERVER\nCommand fail. Return code -1\nnext\nend"):
            with self.subTest(broken=broken):
                self.assertIn("unavailable", compare_config(before, broken)[0][0])

    def test_catalog_only_change_is_a_change(self):
        old = table("firewall internet-service-name", "set internet-service-id 100", "A")
        new = old + "\n" + table("firewall internet-service-name", "set internet-service-id 101", "B")
        brief, _ = compare_config(old, new)
        self.assertNotIn("no differences", brief[0])
        self.assertIn("generated definitions changed (1 added)", "\n".join(brief))


if __name__ == "__main__":
    unittest.main()
