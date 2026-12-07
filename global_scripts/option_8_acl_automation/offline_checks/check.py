"""Option 8 operator entry point. All inputs come from existing local captures."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "shared_utils"))
from archive import Archive, device_identity, read
from changes import compare_device
from config_diff import report_heading
from objects import build_catalog
from lab_warehouse_paths import history_dir


def select_device(devices, allow_all=False):
    names = sorted(devices, key=str.casefold)
    for i, name in enumerate(names, 1):
        print(f"{i:4}  {name}")
    if not names:
        raise ValueError("No saved devices found in the configured warehouse.")
    prompt = "Device number or exact alias" + (" (Enter for all)" if allow_all else "")
    choice = input(prompt + ": ").strip()
    if not choice and allow_all:
        return names
    if choice in devices:
        return [choice]
    if choice.isdecimal() and 1 <= int(choice) <= len(names):
        return [names[int(choice) - 1]]
    raise ValueError("Unknown device selection.")


def find_objects(current, host, query, reader, show_coverage=False):
    cfg = current.config(host, reader)
    identity_config = cfg
    captures = ["Running config: " + cfg.description()]
    source = cfg.text
    if not source:
        if cfg.status == "ambiguous config alias":
            raise ValueError("Multiple config backups have this inventory alias.")
        cached = current.file(host, "running_config.txt", reader) if cfg.path and cfg.path.suffix == ".cfg" else None
        if cached and cached.text:
            captures.append("Cached running config: " + cached.description())
            source = cached.text
            identity_config = cached
        else:
            files = [current.file(host, name, reader) for name in ("objects.txt", "policy.txt", "acl_state.txt")]
            for item in files:
                if item.text:
                    captures.append("Partial command capture: " + item.description())
            source = "\n".join(item.text for item in files)
        if not source.strip():
            raise ValueError("No readable configuration or object capture for this device.")
    health_capture = current.health(host, reader)
    name, name_source = device_identity(host, identity_config, health_capture)
    print("Device:", name)
    print("Inventory alias:", host)
    print("Hostname source:", name_source)
    print("\n".join(captures))
    _, health = health_capture
    catalog = build_catalog(source, health.get("vendor", ""))
    rows = catalog.find(query)
    print("Configured definitions matching", query)
    for line in rows or ["No matches among the parsed definitions."]:
        if line.startswith("Policy and ACL references"):
            print("\n" + line)
        else:
            print(" ", line)
    if catalog.notes:
        print(f"Coverage: {len(catalog.notes)} unresolved definitions or parsing notes.")
        if show_coverage or not rows:
            for note in sorted(catalog.notes):
                print(" ", note)
        else:
            print("  Use --show-coverage to list the details.")


def harvest_issues(cache, reader):
    source = read(cache.parent / "_last_harvest_report.json", reader)
    try:
        data = json.loads(source.text)
        issues = {}
        def add(host, description):
            issues.setdefault(host, []).append(description)
        for row in data["failed_hosts"]:
            add(row["host"], "device cache did not refresh")
        for host in data.get("preflight_unreachable_hosts", []):
            add(host, "preflight TCP probe failed")
        for host, files in data.get("fresh_hosts_with_old_files", {}).items():
            add(host, f"{len(files)} cache files retained from earlier runs")
        for host, rows in data.get("hosts_with_command_gaps", {}).items():
            add(host, f"{len(rows)} collection gaps")
        return source.description() + " | run " + str(data.get("report_generated", "unknown")), issues
    except (ValueError, TypeError, KeyError, AttributeError):
        return "Harvest reconciliation unavailable | " + source.description(), {}


def write_report(hosts, previous, current, generation, reports, reader, writer, reconciliation, report_scope="full"):
    stamp = datetime.now(timezone.utc)
    compact = report_scope != "full"
    kind = "Firewall configuration and routing changes" if compact else "Firewall offline changes"
    title = f"{kind} | {stamp.isoformat(timespec='seconds')} | {generation} → current"
    summary = [title]
    if compact:
        summary.append("Running configuration and captured routing each use their own archive window.")
        summary.append("Section totals count resources. Entry totals count individual rules or members.")
        summary.append("Recognized credential and certificate payloads are compared by presence.")
    else:
        summary.extend(["Latest harvest evidence: " + reconciliation[0],
                        "Each source has its own capture window. Missing or retained evidence cannot establish a device event."])
    reports = Path(reports) / "firewall_offline_checks"
    reports.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = reports / (stamp.strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:12])
    # Build privately and publish the entire run only after all encrypted details succeed.
    with tempfile.TemporaryDirectory(prefix=".building-", dir=reports) as temp:
        stage = Path(temp)
        for index, host in enumerate(hosts, 1):
            config = current.config(host, reader, cached_fallback=True)
            health = current.health(host, reader)
            display_name, name_source = device_identity(host, config, health)
            brief, detail = compare_device(host, previous, current, reader, (config, health), report_scope=report_scope)
            if not compact:
                brief += ["Last harvest: " + msg for msg in reconciliation[1].get(host, [])]
            name = f"device-{index:04d}.txt.vault"
            device = f"[{index}] {display_name} | inventory alias {host} | {name}"
            identity = f"Hostname source: {name_source}"
            overview = ["  " + line if line else "" for line in brief]
            summary.extend(["", device, *overview] if compact else ["", device, identity, *overview])
            report = [title, "", device, identity, "", report_heading("SUMMARY", "="), "", *overview, "", *detail]
            if not writer(str(stage / name), "\n".join(report) + "\n"):
                raise OSError("Could not encrypt the report details.")
        with open(stage / "summary.txt", "x", encoding="utf-8", opener=private_open) as output:
            output.write("\n".join(summary) + "\n")
        stage.rename(destination)
    return destination / "summary.txt"


def private_open(path, flags):
    return os.open(path, flags, 0o600)


def show_device_detail(directory, number, reader):
    value = reader(str(directory / f"device-{number:04d}.txt.vault"))
    if not value:
        raise OSError("Could not open the saved device details.")
    print(value, end="" if value.endswith("\n") else "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    finder = sub.add_parser("objects")
    finder.add_argument("--device")
    finder.add_argument("--query")
    finder.add_argument("--show-coverage", action="store_true")
    changes = sub.add_parser("changes")
    scope = changes.add_mutually_exclusive_group()
    scope.add_argument("--device")
    scope.add_argument("--all", action="store_true")
    changes.add_argument("--baseline", choices=("v1", "v2", "v3"), default="v1")
    changes.set_defaults(report_scope="full")
    changes.add_argument("--config-and-routing", action="store_const", dest="report_scope", const="config-and-routing",
                         help="Compare saved configuration and routing")
    # A hub shell opened before the menu update can still send this flag.
    changes.add_argument("--config-only", action="store_const", dest="report_scope", const="config-and-routing",
                         help=argparse.SUPPRESS)
    args = parser.parse_args()
    from lab_config import get_path
    from lab_vault_helper import read_archive_file, write_vault_text
    current = Archive(get_path("running_configs"), get_path("device_cache"))
    if args.action == "objects":
        host = args.device or select_device(current.devices)[0]
        if host not in current.devices:
            raise ValueError("Device has no current archive.")
        query = args.query or input("IP, subnet, FQDN, or service (tcp/443, udp/domain, service/NAME): ")
        find_objects(current, host, query.strip(), read_archive_file, args.show_coverage)
    else:
        previous = Archive(history_dir("running_configs/encrypted") / args.baseline,
                           history_dir("device_cache/encrypted") / args.baseline)
        compact = args.report_scope != "full"
        reconciliation = ("", {}) if compact else harvest_issues(current.cache, read_archive_file)
        devices = current.devices | previous.devices | set(reconciliation[1])
        if args.device and args.device not in devices:
            raise ValueError("Device has no current or historical evidence.")
        hosts = [args.device] if args.device else sorted(devices) if args.all else select_device(devices, True)
        if not hosts:
            raise ValueError("No saved devices found.")
        path = write_report(hosts, previous, current, args.baseline, get_path("reports_dir"),
                            read_archive_file, write_vault_text, reconciliation, report_scope=args.report_scope)
        view_details = sys.stdin.isatty() and sys.stdout.isatty() and (compact or not args.all)
        single_detail = view_details and len(hosts) == 1
        if (compact or len(hosts) == 1 or view_details) and not single_detail:
            print(path.read_text(encoding="utf-8"))
        print("Saved summary:", path)
        print("Encrypted per-device differences are alongside the summary.")
        if single_detail:
            show_device_detail(path.parent, 1, read_archive_file)
        elif view_details:
            while choice := input(f"View device details [1–{len(hosts)}, Enter to finish]: ").strip():
                if choice.isdecimal() and 1 <= int(choice) <= len(hosts):
                    show_device_detail(path.parent, int(choice), read_archive_file)
                else:
                    print("Device number outside this report.")


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit(1)
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
