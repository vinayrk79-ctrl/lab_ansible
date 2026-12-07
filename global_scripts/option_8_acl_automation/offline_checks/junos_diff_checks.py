"""Synthetic Junos configuration isolation, equivalence and coverage tests."""
import unittest

from config_diff import ACL, DYNAMIC, LOGGING, MANAGEMENT, ROUTE, THREAT, compare_config, snapshot


class JunosDiffChecks(unittest.TestCase):
    def assert_equivalent(self, before, after):
        brief, detail = compare_config(before, after)
        self.assertIn("no differences in compared settings", brief[0], (brief, detail))
        self.assertFalse(any(row.startswith(("+", "-", "Moved in ")) for row in detail))

    def test_braces_comments_quotes_modifiers_and_multiline_members_match_set(self):
        brace = '''system {
  /* note across two lines
     ignored; } " */ host-name edge;
  syslog { file audit { any warning; } } # operator annotation
  login { message "Visit https://lab.example.invalid { sign in } #notice"; }
}
security {
 policies { from-zone trust to-zone untrust {
   protect: policy ALLOW { match { source-address [ WEB
       DNS ]; } then { permit; } }
   inactive: policy HOLD { then { deny; } }
 } }
}
'''
        scope = "security policies from-zone trust to-zone untrust policy "
        flat = "\n".join(["set system host-name edge", "set system syslog file audit any warning",
                          'set system login message "Visit https://lab.example.invalid { sign in } #notice"',
                          f"set {scope}ALLOW match source-address DNS", f"set {scope}ALLOW match source-address WEB",
                          f"set {scope}ALLOW then permit", f"protect {scope}ALLOW", f"set {scope}HOLD then deny",
                          f"deactivate {scope}HOLD"])
        self.assert_equivalent(brace, flat)
        _, detail = compare_config(brace, brace.replace("WEB\n       DNS", "WEB\n       LAB DNS"))
        self.assertEqual([row for row in detail if row.startswith(("+", "-"))],
                         [f"+set {scope}ALLOW match source-address LAB"])

    def test_import_policy_order_scoped_to_group_vrf_and_logical_system(self):
        base = "set logical-systems L1 routing-instances BLUE protocols bgp group EDGE import "
        other = base.replace("BLUE", "RED")
        peer = base.replace("L1", "L2")
        original = "\n".join((base + "[ FIRST LAST ]", other + "[ FIRST LAST ]", peer + "[ FIRST LAST ]"))
        self.assert_equivalent(original, "\n".join((base + "FIRST", base + "LAST", peer + "[ FIRST LAST ]",
                                                  other + "[ FIRST LAST ]")))
        brief, detail = compare_config(original, original.replace("[ FIRST LAST ]", "[ LAST FIRST ]", 1))
        self.assertTrue(any(DYNAMIC in row and "1 entry moved" in row for row in brief))
        moves = [row for row in detail if row.startswith("Moved in ")]
        self.assertEqual(len(moves), 1)
        self.assertIn("logical-systems L1 routing-instances BLUE protocols bgp group EDGE import", moves[0])
        self.assertNotIn("RED", moves[0])

    def test_resource_changes_do_not_spread_between_modules(self):
        edits = [
            ("system syslog host 192.0.2.9 any warning", "warning", "info", LOGGING),
            ("system login user demo class operator", "operator", "read-only", MANAGEMENT),
            ("snmp trap-group OPS targets 192.0.2.10", "192.0.2.10", "192.0.2.11", MANAGEMENT),
            ("security screen ids-option OUT tcp syn-flood destination-threshold 200", "200", "300", THREAT),
            ("routing-instances BLUE routing-options static route 192.0.2.0/24 next-hop 198.51.100.1",
             "198.51.100.1", "198.51.100.2", ROUTE),
            ("logical-systems A firewall family inet filter EDGE term WEB then accept", "accept", "discard", ACL),
        ]
        config = "\n".join("set " + row[0] for row in edits)
        for line, old, new, section in edits:
            with self.subTest(line=line):
                updated = line.replace(old, new)
                brief, detail = compare_config(config, config.replace(line, updated))
                self.assertIn(f"  {section} | 1 resource updated", brief)
                self.assertEqual([row for row in detail if row.startswith(("+", "-"))],
                                 ["-set " + line, "+set " + updated])

    def test_annotated_secrets_and_empty_hierarchy_survive_brace_conversion(self):
        brace = 'system {\n boot-loader { authentication { encrypted-password "synthetic"; ## SECRET-DATA\n} }\n services { ssh {} }\n}'
        equivalent = ('set system boot-loader authentication encrypted-password "different" ## SECRET-DATA\n'
                      'set system services ssh')
        self.assert_equivalent(brace, equivalent)
        _, detail = compare_config(brace, "set system services ssh")
        self.assertTrue(any("boot-loader" in row and row.startswith("-") for row in detail))
        self.assertNotIn("synthetic", "\n".join(detail))

    def test_idp_rule_order_with_identical_names_in_different_policies(self):
        prefix = "set security idp idp-policy OUT rulebase-ips rule "
        allow, block = prefix + "ALLOW then action ignore", prefix + "BLOCK then action drop-packet"
        other = allow.replace("idp-policy OUT", "idp-policy IN")
        brief, detail = compare_config("\n".join([allow, block, other]), "\n".join([other, block, allow]))
        self.assertIn(f"  {THREAT} | 1 entry moved", brief)
        moves = [row for row in detail if row.startswith("Moved in ")]
        self.assertEqual(len(moves), 1)
        self.assertIn("idp-policy OUT", moves[0])

    def test_incomplete_and_restricted_captures_cannot_prove_removals(self):
        for broken in ("system {\n host-name edge;\n}\n}",
                       "system {\n host-name edge;\n login {\n",
                       "set system authentication-order [ radius",
                       "set system login ACCESS-DENIED",
                       "set system login user alice ## ACCESS-DENIED",
                       "system {\nerror: permission denied\n host-name edge;\n}",
                       'set system login message "unterminated',
                       "system {\n /* missing terminator\n host-name edge;\n}"):
            with self.subTest(broken=broken):
                self.assertTrue(snapshot(broken).incomplete)
                brief, detail = compare_config("set system host-name edge", broken)
                self.assertIn("unavailable", brief[0])
                self.assertFalse(any(row.startswith(("+", "-")) for row in detail))


if __name__ == "__main__":
    unittest.main()
