"""Offline regression tests. All forwarding and neighbor data are synthetic."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

from filter_plugins import mac_trace as trace


MAC = "0200.0000.1001"
COLON = "02:00:00:00:10:01"


def table(output):
    return trace.mac_table({"stdout": output}, MAC)


def edge(address, rows, *outputs):
    return {"address": address, "table": table(rows),
            "topology": trace.topology([{"item": command, "stdout": output} for command, output in outputs])}


class TraceTest(unittest.TestCase):
    def test_input_formats_and_rejection(self):
        for value in [MAC.upper(), COLON, COLON.replace(":", "-"), MAC.replace(".", "")]:
            self.assertEqual(trace.mac_formats(value), {"dotted": MAC, "colon": COLON})
        for value in ["", "aa:bb", MAC + "0", "xx" + MAC, MAC + " | show version", None]:
            with self.assertRaises(ValueError):
                trace.mac_formats(value)

    def test_platforms_from_inventory(self):
        for value, groups, expected in [
            ("ios", ["LAB_A_switches"], "nxos"), ("cisco.nxos.nxos", ["LAB_B_switches"], "nxos"),
            ("dellemc.os10.os10", ["LAB_B_switches"], "dell"), ("cisco.ios.ios", ["LAB_C_switches"], "ios"),
            ("ios", ["LAB_D_switches"], "ios"), ("", ["LAB_E_cisco_switches"], "ios"),
            ("", ["LAB_E_dell_switches"], "dell"), ("unknown", [], "unsupported"),
        ]:
            self.assertEqual(trace.platform(value, groups), expected)

    def test_rows_preserve_vlans_ports_and_peer_flags(self):
        result = table(f"* 11 {MAC.upper()} dynamic 0 F F Po61\n"
                       f"+ 11 {MAC} dynamic 0 F F Po60\n"
                       f"  12 {MAC} dynamic 0 F F vPC Peer-Link\n"
                       f"  13 {MAC} STATIC CPU\n"
                       f"  14 {COLON} Dynamic (N) Tf 1/12\n"
                       f"  15 {MAC} DYNAMIC Gi1/0/1,Gi1/0/2\n"
                       f"  15 {MAC}0 DYNAMIC Gi1/0/40")
        self.assertEqual([(r["vlan"], r["port"], r["peer"]) for r in result["rows"]],
                         [("11", "Po61", False), ("11", "Po60", True), ("12", "", True),
                          ("13", "", False), ("14", "Tf1/12", False),
                          ("15", "Gi1/0/1", False), ("15", "Gi1/0/2", False)])

    def test_failed_unreadable_and_missing_tables(self):
        for result, status in [
            ({"unreachable": True}, "unreachable"),
            ({"stdout": "% Invalid input detected at '^' marker."}, "unsupported syntax"),
            ({"stdout": "% Authorization failed"}, "command failed"),
            ({"failed": True, "msg": "timeout"}, "command failed"),
            ({"stdout": "unexpected banner"}, "unrecognized MAC table"),
            ({"stdout": "VlanId    Mac Address      Type   Interface"}, "ok"),
            ({"stdout": "VLAN/BD  MAC Address      Type   age"}, "ok"),
        ]:
            self.assertEqual(trace.mac_table(result, MAC), {"status": status, "rows": []})

    def test_bundle_parsing_excludes_inactive_and_other_groups(self):
        output = """61 Po61(SU) Eth LACP Eth1/1(P) Eth1/2(D)
                                  Eth1/3(P)
610 Po610(SU) Eth LACP Eth1/4(P)
92 port-channel92 (U) Eth DYNAMIC 1/1/2(P) 1/1/3(I)
                                  1/1/4:1(P)
71 Po71(SU) LACP Gi1/0/1(P) Gi1/0/2(s)"""
        self.assertEqual(trace.bundle_members(output), {"Po61": ["Eth1/1", "Eth1/3"],
                         "Po610": ["Eth1/4"], "Po92": ["Eth1/1/2", "Eth1/1/4:1"], "Po71": ["Gi1/0/1"]})

    def test_ios_nexus_dell_neighbor_records(self):
        outputs = [
            "Local Intf: Gi1/0/9\nChassis id: a\nPort id: Gi9\nSystem Name: one",
            "Chassis id: a\nPort id: Gi9\nLocal Port id: Ethernet1/9\nSystem Name: one",
            "Remote Chassis ID Subtype: MAC\nRemote Chassis ID: a\nRemote Port ID: Gi9\n"
            "Local Port ID: ethernet1/1/9\nRemote System Name: one\nRemote Management Address (IPv4): 192.0.2.1",
            "Device ID: one\nInterface: GigabitEthernet1/0/9, Port ID (outgoing port): Gi9",
        ]
        for output in outputs:
            rows = trace.neighbors(output + "\n--------\n" + output.replace("one", "two"))
            self.assertEqual([r["name"] for r in rows], ["one", "two"])
            self.assertEqual([r["remote"] for r in rows], ["Gi9", "Gi9"])

    def test_three_hops_across_vendors_and_different_channel_numbers(self):
        switches = {
            "core": edge("192.0.2.1", f"* 24 {MAC} dynamic 0 F F Po61",
                        ("show port-channel summary", "61 Po61(SU) Eth LACP Eth1/11(P) Eth1/12(D)"),
                        ("show cdp neighbors detail", "Device ID: distr.lab\nInterface: Ethernet1/11, Port ID (outgoing port): Ethernet1/1/8")),
            "distr": edge("192.0.2.2", f"24 {COLON} dynamic port-channel777",
                         ("show port-channel summary", "777 port-channel777 (U) Eth DYNAMIC 1/1/7(P)"),
                         ("show lldp neighbors detail", "Local Port ID: ethernet1/1/7\nRemote System Name: device-alias\n"
                          "Remote Management Address (IPv4): 192.0.2.3\nRemote Port ID: Gi1/0/9")),
            "edge": edge("192.0.2.3", f"24 {MAC} DYNAMIC Gi1/0/14",
                        ("show running-config interface Gi1/0/14", " switchport mode access\n password synthetic")),
        }
        report = "\n".join(trace.trace_findings(switches, MAC)["details"])
        for expected in ["Read 3/3", "Po61", "Po777", "-> distr Eth1/1/8", "-> edge Gi1/0/9",
                         "Gi1/0/14", "switchport mode access", "MAC seen in same VLAN"]:
            self.assertIn(expected, report)
        self.assertNotIn("password", report)

    def test_partial_search_and_vlan_boundary(self):
        switches = {
            "core": edge("192.0.2.1", f"10 {MAC} DYNAMIC Po1", ("show lldp neighbors detail",
                        "Local Port id: Po1\nSystem Name: peer")),
            "peer": edge("192.0.2.2", f"+ 20 {MAC} Dynamic 0 F F Po2"),
            "missing": {"address": "192.0.2.3", "table": {"status": "unreachable", "rows": []}, "topology": {}},
        }
        report = "\n".join(trace.trace_findings(switches, MAC)["details"])
        for expected in ["Read 2/3", "missing (unreachable)", "no same-VLAN hit", "learned via peer link"]:
            self.assertIn(expected, report)

    def test_ambiguous_neighbors_and_unknown_lag(self):
        switches = {
            "a": edge("192.0.2.1", f"10 {MAC} dynamic Po1000\n10 {MAC} dynamic Eth1/2",
                     ("show lldp neighbors detail", "Local Port ID: Ethernet1/2\nSystem Name: switch")),
            "switch.a": edge("192.0.2.2", "Vlan Mac Address"),
            "switch.b": edge("192.0.2.3", "Vlan Mac Address"),
        }
        report = "\n".join(trace.trace_findings(switches, MAC)["details"])
        self.assertIn("ambiguous inventory identity", report)
        self.assertIn("Po1000  [dynamic]  (active members unresolved)  (no neighbor identified)", report)

    def test_topology_collection_only_for_hits_and_ports(self):
        self.assertEqual(trace.detail_commands(table("Vlan Mac Address"), "ios"), [])
        self.assertEqual(trace.detail_commands(table(f"+ 24 {MAC} dynamic 0 F F Po777"), "nxos"), [])
        commands = trace.detail_commands(table(f"24 {COLON} dynamic port-channel777"), "dell")
        self.assertEqual(commands, ["show lldp neighbors detail", "show port-channel summary",
                                    "show running-configuration interface port-channel 777"])
        self.assertEqual(trace.arp_lines({"stdout": [f"inside 192.0.2.3 {MAC} 0",
                                                     "inside 192.0.2.4 0200.0000.0002 0"]},
                                        trace.mac_formats(MAC)), [f"inside 192.0.2.3 {MAC} 0"])

    def test_asa_role_uses_this_host_and_preserves_unknown_status(self):
        cases = [
            ({"stdout": ["Failover On\n This host: Secondary - Active\n Other host: Primary - Standby Ready"]}, "active"),
            ({"stdout": ["Failover On\n This host: Primary - Standby Ready\n Other host: Secondary - Active"]}, "standby"),
            ({"stdout": ["Failover Off"]}, "standalone"),
            ({"stdout": ["Failover Off (pseudo-Standby)"]}, "standby"),
            ({"stdout": ["Failover On\n Other host: Primary - Active"]}, "HA role unresolved"),
            ({"stdout": ["% Authorization failed"]}, "HA check command failed"),
            ({"unreachable": True}, "HA check unreachable"),
        ]
        for result, expected in cases:
            self.assertEqual(trace.asa_role(result), expected)

    def test_lab_e_arp_report_distinguishes_empty_and_failed_reads(self):
        observations = {"fw-a": ("active", {"stdout": [""]}),
                        "fw-b": ("standalone", {"failed": True, "msg": "timeout"}),
                        "fw-c": ("standby", {}), "fw-d": ("LAB_E firewall login missing", {})}
        lines = trace.lab_e_arp_report(observations, trace.mac_formats(MAC))
        self.assertEqual(lines[:2], ["Read 1 of 4 LAB_E ASA ARP tables.",
                                     "No matching MAC in the LAB_E ASA ARP tables read."])
        self.assertIn("fw-c", lines[2])
        self.assertIn("fw-b (ARP command failed)", lines[3])
        self.assertIn("fw-d (LAB_E firewall login missing)", lines[3])

    def test_reverse_neighbor_evidence_on_a_bundle_member(self):
        switches = {
            "core": edge("192.0.2.1", f"* 24 {MAC} dynamic 0 F F Po40", ("show port-channel summary",
                        "40 Po40(SU) LACP Eth1/9(P)"), ("show lldp neighbors detail", "% LLDP is not enabled")),
            "leaf": edge("192.0.2.2", f"24 {COLON} dynamic ethernet1/1/4", ("show lldp neighbors detail",
                        "Local Port ID: ethernet1/1/8\nRemote System Name: core\nRemote Port ID: Ethernet1/9")),
        }
        report = "\n".join(trace.trace_findings(switches, MAC)["details"])
        self.assertIn("via Eth1/9 -> leaf Eth1/1/8  (MAC seen in same VLAN, link reported by neighbor)", report)
        self.assertIn("discovery disabled", report)
        self.assertIn("Eth1/1/4", report)

    def test_old_mac_first_table_and_external_neighbor(self):
        switches = {"leaf": edge("192.0.2.1", f"{MAC} Dynamic 123 FastEthernet0/14",
                                ("show cdp neighbors detail", "Device ID: phone.example\n"
                                 "Interface: FastEthernet0/14, Port ID (outgoing port): Port 1"))}
        report = "\n".join(trace.trace_findings(switches, MAC)["details"])
        self.assertIn("VLAN 123  Fa0/14", report)
        self.assertIn("phone.example Port 1  (outside inventory or unidentified)", report)

    def test_management_port_at_end_of_four_switch_path(self):
        def learned(address, port, remote, remote_port):
            return edge(address, f"106 {MAC} DYNAMIC {port}",
                       ("show lldp neighbors detail",
                        f"Local Port ID: {port}\nSystem Name: {remote}\nPort ID: {remote_port}"),
                       ("show cdp neighbors detail",
                        f"Device ID: {remote}\nInterface: {port}, Port ID (outgoing port): {trace.canonical_port(remote_port)}"))
        switches = {
            "access-a": learned("192.0.2.1", "Te1/1/3", "core-a", "TenGigabitEthernet1/1/3"),
            "access-b": learned("192.0.2.2", "Te1/1/3", "core-b", "TenGigabitEthernet1/1/3"),
            "core-a": learned("192.0.2.3", "Po1", "core-b", "Port-channel1"),
            "core-b": learned("192.0.2.4", "Gi1/0/7", "dmz-b", "GigabitEthernet0/0"),
            "dmz-b": edge("192.0.2.5", "Vlan Mac Address Type Ports"),
        }
        findings = trace.trace_findings(switches, MAC)
        self.assertEqual(findings["owner_hosts"], ["dmz-b"])
        summary = trace.trace_summary(findings, {"dmz-b": []})
        self.assertEqual(summary, ["Owner unconfirmed. No device identity matched this MAC.",
                                   "Learned on core-b Gi1/0/7  |  VLAN 106  |  Neighbor dmz-b Gi0/0",
                                   "MAC seen on 4 switch(es). Read 5/5 switch MAC tables."])
        self.assertEqual(sum("-> dmz-b" in line for line in findings["details"]), 1)
        self.assertEqual(trace.trace_summary(findings, {"dmz-b": ["Gi0/0"]})[0],
                         "Owner  dmz-b Gi0/0 (interface MAC matched)")
        self.assertEqual(trace.trace_summary(findings, {"dmz-b": ["Gi1/0/7"]}), summary)
        # A locally terminated MAC row on the neighbor is not an onward learned port.
        switches["dmz-b"]["table"] = table(f"106 {MAC} STATIC sup-eth1(R)")
        self.assertEqual(trace.trace_findings(switches, MAC)["owner_hosts"], ["dmz-b"])

    def test_current_interface_mac_excludes_bia_and_other_interfaces(self):
        output = f"""GigabitEthernet0/0 is up, line protocol is up
  Hardware is Ethernet, address is 0200.0000.0002 (bia {MAC})
GigabitEthernet1/0/18 is up, line protocol is up
  Hardware is Ethernet, address is {MAC} (bia 0200.0000.0002)
mgmt0 is up
  Hardware: Ethernet, address: {MAC}
Ethernet 1/1/4 is up, line protocol is up
  Hardware is Eth, address is {COLON}"""
        self.assertEqual(trace.matching_interfaces({"stdout": output}, MAC), ["Eth1/1/4", "Gi1/0/18", "mgmt0"])
        self.assertIsNone(trace.matching_interfaces({"unreachable": True}, MAC))

    def test_external_neighbor_identifies_its_own_chassis_mac(self):
        switches = {"edge": edge("192.0.2.1", f"10 {MAC} dynamic Gi1/0/3", ("show lldp neighbors detail",
                         f"Local Intf: Gi1/0/3\nChassis id: {COLON}\nPort id: eth0\nSystem Name: phone"))}
        findings = trace.trace_findings(switches, MAC)
        self.assertEqual(findings["owner_hosts"], [])
        self.assertIn("Owner  phone (advertised chassis MAC matched)", trace.trace_summary(findings, {}))

    def test_two_vlans_one_port_one_owner_verdict(self):
        rows = f"700 {MAC} DYNAMIC Gi1/0/3\n152 {MAC} DYNAMIC Gi1/0/3"
        inventory = {"dmz": edge("192.0.2.1", rows, ("show running-config interface Gi1/0/3",
                         " description rack 14 uplink")), "other": edge("192.0.2.2", "Vlan Mac Address"),
                     "unreadable": edge("192.0.2.3", "% Invalid input")}
        findings = trace.trace_findings(inventory, MAC)
        self.assertEqual(findings["owner_hosts"], ["dmz", "other"])
        unknown = trace.trace_summary(findings, {"dmz": [], "other": []})
        self.assertEqual(unknown[:2], ["Owner unconfirmed. No device identity matched this MAC.",
                         "Learned on dmz Gi1/0/3  |  VLANs 152, 700  |  Port description rack 14 uplink"])
        self.assertEqual(sum("Owner" in line for line in unknown), 1)
        self.assertEqual(trace.trace_summary(findings, {"dmz": [], "other": ["mgmt0"]})[0],
                         "Owner  other mgmt0 (local interface MAC matched)")
        conflicting = trace.trace_summary(findings, {"dmz": ["Vlan152"], "other": ["Gi0/0"]})
        self.assertTrue(conflicting[0].startswith("Owner ambiguous."))
        for owner in ["dmz Vlan152", "other Gi0/0"]:
            self.assertIn(owner, conflicting[0])
        self.assertIn("Interface MAC check unavailable on 1 of 2 selected switches.",
                      trace.trace_summary(findings, {"dmz": None, "other": []}))

    def test_nic_firmware_advertisements_on_bundle_do_not_identify_guest(self):
        guest = "0050.56ff.0003"
        ads = []
        for i in range(24):
            adapter = f"0200.0001.{i:04x}"
            ads.append(f"Local Intf: Te1/1/1\nChassis id: {adapter}\nPort id: {adapter}\n"
                       f"System Name: Broadcom Adv. Dual 25Gb Ethernet fw_version:AFW_{i}")
        # Even an exact identity match on an unrelated interface must not claim the guest.
        ads.append(f"Local Intf: Gi1/0/8\nChassis id: {guest}\nPort id: eth0\nSystem Name: wrong-port")
        switches = {
            "core": edge("192.0.2.1", "", ("show lldp neighbors detail", "\n".join(ads)),
                        ("show etherchannel summary", "4 Po4(SU) LACP Te1/1/1(P)")),
            "tor-a": edge("192.0.2.2", ""), "tor-b": edge("192.0.2.3", "")}
        for host, port in (("core", "Po4"), ("tor-a", "Po53"), ("tor-b", "Tf1/29")):
            switches[host]["table"] = trace.mac_table({"stdout": f"16 {guest} dynamic {port}"}, guest)
        findings = trace.trace_findings(switches, guest)
        self.assertEqual(findings["owner_hosts"], sorted(switches))
        summary = "\n".join(trace.trace_summary(findings, {h: [] for h in switches}))
        self.assertIn("Owner unconfirmed", summary)
        self.assertIn("00:50:56:ff:00:03 in vCenter", summary)
        self.assertIn("Learned on core Po4  |  VLAN 16\n", summary)
        self.assertIn("Learned on tor-b Tf1/29", summary)
        for unwanted in ("Broadcom", "AFW_", "0200.0001", "wrong-port"):
            self.assertNotIn(unwanted, summary)
        self.assertIn("fw_version:AFW_23", "\n".join(findings["details"]))
        verified = trace.trace_summary(findings, {"core": [], "tor-a": ["mgmt0"], "tor-b": []})
        self.assertIn("Owner  tor-a mgmt0 (local interface MAC matched)", verified)
        self.assertNotIn("vCenter", "\n".join(verified))

    def test_exact_mac_on_unnamed_nic_is_evidence_without_device_name(self):
        switches = {"leaf": edge("192.0.2.1", f"16 {MAC} dynamic Eth1/2", ("show lldp neighbors detail",
                    f"Local Intf: Eth1/2\nChassis id: {COLON}\nPort id: 0200.0000.0004\n"
                    "System Name: NIC Model fw_version:123"))}
        findings = trace.trace_findings(switches, MAC)
        self.assertEqual(findings["owner_hosts"], ["leaf"])
        summary = "\n".join(trace.trace_summary(findings, {"leaf": []}))
        self.assertIn("Owner unconfirmed", summary)
        self.assertIn("advertised chassis MAC matched", summary)
        self.assertNotIn("fw_version", summary)

    def test_many_unverified_hostnames_are_bounded_on_one_port(self):
        ads = "\n".join(f"Local Intf: Po7\nChassis id: 0200.0000.{i:04x}\nPort id: Eth1/1\nSystem Name: host-{i}"
                        for i in range(12))
        switches = {"sw": edge("192.0.2.1", f"16 {MAC} dynamic Po7", ("show lldp neighbors detail", ads))}
        findings = trace.trace_findings(switches, MAC)
        self.assertEqual(findings["owner_hosts"], ["sw"])
        summary = "\n".join(trace.trace_summary(findings, {"sw": []}))
        self.assertIn("12 neighbor advertisements", summary)
        self.assertNotIn("host-11", summary)
        self.assertIn("host-11", "\n".join(trace.trace_summary(findings, {"sw": []}, verbose=True)))

    def test_five_observed_ports_preserve_each_vlan_mapping(self):
        mappings = {"core": {"Gi1/0/22": [137, 133, 131, 132]},
                    "tor-a": {"Po53": [131, 132, 133], "Po45": [137, 139]},
                    "tor-b": {"Po45": [131, 132, 133], "Po53": [137, 139]}}
        switches = {host: edge(f"192.0.2.{i}", "\n".join(f"{vlan} {MAC} DYNAMIC {port}"
                         for port, vlans in ports.items() for vlan in vlans))
                    for i, (host, ports) in enumerate(mappings.items(), 1)}
        findings = trace.trace_findings(switches, MAC)
        summary = trace.trace_summary(findings, {host: [] for host in mappings})
        self.assertIn("Multiple learned locations (5 ports). A unique attachment is unconfirmed.", summary)
        self.assertEqual([line for line in summary if line.startswith("Learned on")], [
            "Learned on core Gi1/0/22  |  VLANs 131-133, 137",
            "Learned on tor-a Po45  |  VLANs 137, 139", "Learned on tor-a Po53  |  VLANs 131-133",
            "Learned on tor-b Po45  |  VLANs 131-133", "Learned on tor-b Po53  |  VLANs 137, 139"])
        self.assertEqual(sum("Owner unconfirmed" in line for line in summary), 1)
        switches["tor-c"] = edge("192.0.2.9", f"137 {MAC} DYNAMIC Po90")
        bigger = trace.trace_findings(switches, MAC)
        checks = {host: [] for host in switches}
        self.assertIn("Showing 5 of 6 location groups. Use -v for all groups.", trace.trace_summary(bigger, checks))
        self.assertIn("Learned on tor-c Po90  |  VLAN 137", trace.trace_summary(bigger, checks, verbose=True))

    def test_owner_match_on_only_one_vlan_keeps_scope(self):
        neighbor = {"device": "target", "port": "Gi0/0", "managed": True, "identity": ""}
        learned = {"switch": "sw", "port": "Gi1/0/3", "type": "dynamic", "description": ""}
        findings = {"coverage": "Read 2/2", "hits": 1, "missing": [], "site_identity_check": False,
                    "owner_hosts": ["target"], "attachments": [
                        dict(learned, vlan="10", neighbors=[neighbor]), dict(learned, vlan="20", neighbors=[])]}
        summary = trace.trace_summary(findings, {"target": ["Gi0/0"]})
        self.assertTrue(summary[0].startswith("Owner match on some paths only"))
        self.assertIn("Learned on sw Gi1/0/3  |  VLAN 10  |  MAC match target", summary)
        self.assertIn("Learned on sw Gi1/0/3  |  VLAN 20  |  No local owner evidence", summary)


class HubTest(unittest.TestCase):
    def test_mac_launcher_uses_explicit_inventory(self):
        hub = Path(__file__).resolve().parents[2] / "lab_auto_hub.sh"
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "inventory.yml"
            inventory.write_text("all: {}\n")
            command = Path(directory) / "ansible-playbook"
            command.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            command.chmod(0o700)
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"}
            result = subprocess.run([str(hub), "trace-mac", str(inventory), "LAB_A"], env=env,
                                    capture_output=True, text=True, check=True, timeout=5)
            self.assertEqual(result.stdout.splitlines(), [
                "-i", str(inventory), "global_scripts/option_1_mac_finder/dynamic_mac_trace.yml",
                "-e", "trace_site=LAB_A",
            ])


@unittest.skipUnless(shutil.which("ansible-playbook"), "Ansible is not installed")
class PlaybookTest(unittest.TestCase):
    def test_operator_entry_point_with_simulated_devices(self):
        """Exercise actual play ordering, inventory, wrappers, filters and task conditions locally."""
        source = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            play = root / "finder"
            play.mkdir()
            shutil.copy(source / "dynamic_mac_trace.yml", play)
            asset_sources = {
                "global_ip.yml": source.parents[1] / "playbooks" / "GLOBAL" / "find_asset.yaml",
            }
            for name, path in asset_sources.items():
                shutil.copy(path, play / name)
            shutil.copytree(source / "filter_plugins", play / "filter_plugins")
            shared = root / "shared_utils"
            shared.mkdir()
            for item in ("ha_logic.yml", "ha_logic_cisco.yml", "ha_logic_fortinet.yml"):
                shutil.copy(source.parent / "shared_utils" / item, shared)
            (root / "ansible.cfg").write_text("[defaults]\nretry_files_enabled=False\n"
                                              "local_tmp=" + str(root / "tmp") + "\n")
            inventory = {"all": {"children": {"LAB_B_switches": {"hosts": {
                "core": {"ansible_network_os": "nxos"}, "leaf": {"ansible_network_os": "dellemc.os10.os10"}}},
                "LAB_B_firewalls": {"children": {"global_cisco_asa": {"hosts": {"fw": {"ansible_network_os": "asa"}}}}},
                "LAB_D_switches": {"hosts": {"outside": {}}}}}}
            (root / "hosts.yml").write_text(yaml.safe_dump(inventory))
            env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG") if key in os.environ}
            env["ANSIBLE_CONFIG"] = str(root / "ansible.cfg")
            collections = source.parents[1] / ".ansible" / "collections"
            if collections.is_dir():
                env["ANSIBLE_COLLECTIONS_PATH"] = str(collections)
            def run(extra=(), entrypoint="dynamic_mac_trace.yml"):
                args = ["ansible-playbook", f"finder/{entrypoint}", "-i", "hosts.yml",
                        "-e", "ansible_connection=local"]
                return subprocess.run([*args, *extra], cwd=root, env=env, text=True, timeout=90,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

            syntax = run(["-e", "trace_site=LAB_B", "--syntax-check"])
            self.assertEqual(syntax.returncode, 0, syntax.stdout)
            # Replace only device I/O with a controller action. No device transports,
            # production inventory, callbacks, group_vars or vault configuration.
            for path in [*play.glob("*.yml"), *shared.glob("*.yml")]:
                content = path.read_text()
                for module in ("ansible.builtin.raw", "ansible.netcommon.cli_command", "cisco.asa.asa_command"):
                    content = content.replace(module + ":", "fixture_read:")
                path.write_text(content)
            plugins = play / "action_plugins"
            plugins.mkdir()
            (plugins / "fixture_read.py").write_text(
                "from ansible.plugins.action import ActionBase\n"
                "class ActionModule(ActionBase):\n"
                "    def run(self, tmp=None, task_vars=None):\n"
                "        args = self._task.args\n"
                "        command = args.get('command') or args.get('commands') or args.get('_raw_params')\n"
                "        if isinstance(command, list):\n"
                "            command, = command\n"
                "        value = task_vars['fixture_outputs'].get(task_vars['inventory_hostname'], {}).get(command)\n"
                "        if value is None:\n"
                "            return {'failed': True, 'msg': 'Unexpected fixture read'}\n"
                "        lines = [v.splitlines() for v in value] if isinstance(value, list) else value.splitlines()\n"
                "        return {'stdout': value, 'stdout_lines': lines}\n")
            # The custom action takes named arguments. Map the raw action's free form.
            for path in [*play.glob("*.yml"), shared / "ha_logic_fortinet.yml"]:
                path.write_text(re.sub(r'(?m)^(\s*)fixture_read: ([^\n]+)$', r'\1fixture_read:\n\1  command: \2', path.read_text()))
            outputs = {
                "core": {"show mac address-table": f"* 22 {MAC} dynamic 0 F F Po678",
                         "show port-channel summary": "678 Po678(SU) Eth LACP Eth1/2(P)",
                         "show cdp neighbors detail": "Device ID: leaf\nInterface: Ethernet1/2, Port ID (outgoing port): ethernet1/1/19",
                         "show lldp neighbors detail": "", "show running-config interface Po678": ""},
                "leaf": {"show mac address-table": f"22 {COLON} dynamic ethernet1/1/44",
                         "show lldp neighbors detail": "", "show running-configuration interface ethernet 1/1/44": " switchport mode access"},
                "fw": {"show failover | include This host": "This host: Primary - Active",
                       f"show arp | include {MAC}": [f"inside 192.0.2.1 {MAC} 22"]},
                "lab_e-fw-act": {"show failover": ["This host: Primary - Standby Ready\nOther host: Secondary - Active"],
                                "show arp": [f"inside 192.0.2.10 {MAC} 7"]},
                "lab_e-fw-act-sec": {"show failover": ["This host: Secondary - Active"],
                                    "show arp": [f"inside 192.0.2.11 {MAC} 7"]},
                "lab_e-standalone": {"show failover": ["Failover Off"],
                                    "show arp": ["inside 192.0.2.12 0200.0000.0005 7"]}}
            (root / "fixture.json").write_text(json.dumps({"fixture_outputs": outputs}))
            mac_vars = ["-e", f"input_mac={MAC}"]
            result = run(["-e", "@fixture.json", "-e", "trace_site=LAB_B", *mac_vars])
            self.assertEqual(result.returncode, 0, result.stdout)
            for expected in ("Read 2/2", "Learned on leaf Eth1/1/44", "Owner unconfirmed", "fw  inside 192.0.2.1"):
                self.assertIn(expected, result.stdout)
            self.assertNotIn("outside :", result.stdout)

            for site, groups in [
                ("LAB_A", {"LAB_A_management_switches": ("ios", "core")}),
                ("LAB_C", {"LAB_C_core_switches": ("nxos", "core"), "LAB_C_dell_switches": ("dellos10", "leaf")}),
                ("LAB_D", {"ios_switches": ("ios", "core")}),
                ("LAB_E", {"LAB_E_cisco_switches": ("", "core"), "LAB_E_dell_switches": ("", "leaf")}),
            ]:
                with self.subTest(site=site):
                    children = {group: {"hosts": {host: {"ansible_network_os": os_name}}}
                                for group, (os_name, host) in groups.items()}
                    inventory = {"all": {"children": {site + "_switches": {"children": children}}}}
                    outputs["core"]["show etherchannel summary"] = outputs["core"]["show port-channel summary"]
                    fake_logins = {h: {"user": "fixture", "pass": "fixture"} for _, h in groups.values()}
                    if site == "LAB_D":
                        outputs["core"]["show mac-address-table"] = outputs["core"]["show mac address-table"]
                        outputs["core"]["show mac address-table"] = "% Invalid input detected at '^' marker."
                    elif site == "LAB_E":
                        outputs["core"]["show mac address-table"] = outputs["core"].pop("show mac-address-table")
                        inventory["all"]["children"]["LAB_E_firewalls"] = {"children": {
                            "LAB_E_cisco_firewalls": {"hosts": dict.fromkeys(
                                ("lab_e-fw-act", "lab_e-fw-act-sec", "lab_e-standalone", "lab_e-no-login"), {})}}}
                        inventory["all"]["children"]["LAB_B_firewalls"] = {"hosts": {"fw": {}}}
                        fake_logins.update({h: {"user": "fixture", "pass": "fixture"}
                                           for h in ("lab_e-fw-act", "lab_e-standalone")})
                    (root / "hosts.yml").write_text(yaml.safe_dump(inventory))
                    (root / "fixture.json").write_text(json.dumps({"fixture_outputs": outputs, "lab_e_creds": fake_logins}))
                    result = run(["-e", "@fixture.json", "-e", "trace_site=" + site, *mac_vars])
                    self.assertEqual(result.returncode, 0, result.stdout)
                    self.assertIn(f"Read {len(groups)}/{len(groups)}", result.stdout)
                    self.assertIn("Learned on", result.stdout)
                    self.assertNotIn("command failed", result.stdout)
                    if site == "LAB_E":
                        self.assertIn("Read 2 of 4 LAB_E ASA ARP tables.", result.stdout)
                        self.assertIn("lab_e-fw-act-sec  inside 192.0.2.11", result.stdout)
                        self.assertIn("Standby, ARP skipped  lab_e-fw-act", result.stdout)
                        self.assertIn("lab_e-no-login (LAB_E firewall login missing)", result.stdout)
                        self.assertNotIn("192.0.2.10", result.stdout)
                        self.assertNotIn("[fw]", result.stdout)
            (root / "fixture.json").write_text(json.dumps({"fixture_outputs": outputs, "lab_e_creds": {}}))
            result = run(["-e", "@fixture.json", "-e", "trace_site=LAB_E", *mac_vars])
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("Read 0/2", result.stdout)
            self.assertIn("leaf (LAB_E login missing)", result.stdout)
            self.assertIn("Read 0 of 4 LAB_E ASA ARP tables.", result.stdout)
            # Switch "core" learns the MAC toward an inventoried neighbor's management interface.
            # The neighbor has no FDB hit but its current interface MAC confirms ownership.
            outputs["core"]["show mac address-table"] = f"106 {MAC} DYNAMIC Gi1/0/7"
            outputs["core"]["show running-config interface Gi1/0/7"] = "switchport mode access"
            outputs["core"]["show cdp neighbors detail"] = "Device ID: leaf\nInterface: Gi1/0/7, Port ID (outgoing port): Ethernet1/1/2"
            outputs["leaf"]["show mac address-table"] = "VlanId Mac Address Type Interface"
            outputs["leaf"]["show interface"] = f"Ethernet 1/1/2 is up, line protocol is up\n  Hardware is Eth, address is {COLON}"
            (root / "fixture.json").write_text(json.dumps({"fixture_outputs": outputs, "lab_e_creds": fake_logins}))
            result = run(["-e", "@fixture.json", "-e", "trace_site=LAB_E", *mac_vars])
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("Learned on core Gi1/0/7", result.stdout)
            self.assertIn("Owner  leaf Eth1/1/2 (interface MAC matched)", result.stdout)
            self.assertNotIn("no same-VLAN hit", result.stdout)
            # Unrelated NIC metadata cannot block a local identity check on a switch with no FDB hit.
            outputs["core"]["show cdp neighbors detail"] = ""
            outputs["core"]["show lldp neighbors detail"] = ("Local Intf: Gi1/0/7\nChassis id: 0200.0000.0006\n"
                    "Port id: 0200.0000.0007\nSystem Name: Synthetic Ethernet NIC fw_version:example")
            outputs["core"]["show interfaces"] = "Gi1/0/7 is up\n  Hardware is Ethernet, address is 0200.0000.0008"
            outputs["core"]["show mac address-table"] += f"\n152 {MAC} DYNAMIC Gi1/0/7"
            (root / "fixture.json").write_text(json.dumps({"fixture_outputs": outputs, "lab_e_creds": fake_logins}))
            result = run(["-e", "@fixture.json", "-e", "trace_site=LAB_E", *mac_vars])
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("Owner  leaf Eth1/1/2 (local interface MAC matched)", result.stdout)
            self.assertIn("Learned on core Gi1/0/7  |  VLANs 106, 152", result.stdout)
            self.assertNotIn("fw_version:example", result.stdout)
            result = run(["-e", "trace_site=LAB_E", "-e", "input_mac=xyz"])
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("TASK [Read the", result.stdout)

            (root / "fixture.json").write_text(json.dumps({"fixture_outputs": {"router": {
                "show run | include 192.0.2.1": "ip address 192.0.2.1 255.255.255.0",
                "show arp | include 192.0.2.1": f"192.0.2.1 {MAC}",
            }}}))
            for os_name in ("cisco.ios.ios", "ios"):
                (root / "hosts.yml").write_text(yaml.safe_dump({"all": {"hosts": {
                    "router": {"ansible_network_os": os_name},
                }}}))
                ip_args = ["-e", "@fixture.json", "-e", "search_value=192.0.2.1",
                           "-e", "login_user=fixture", "-e", "login_password=fixture"]
                result = run(ip_args, "global_ip.yml")
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"192.0.2.1 {MAC}", result.stdout)
                result = run([*ip_args, "-e", "search_type=mac"], "global_ip.yml")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Use Trace MAC Address in the hub", result.stdout)
                self.assertNotIn("TASK [IP SEARCH", result.stdout)


if __name__ == "__main__":
    unittest.main()
