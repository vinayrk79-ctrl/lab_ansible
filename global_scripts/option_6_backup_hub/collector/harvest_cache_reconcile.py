#!/usr/bin/env python3
"""Reconcile the device cache with what the last full harvest actually refreshed.

- Reports hosts that were attempted but not refreshed (unreachable / failed).
- With --prune, removes cache folders that were NOT touched by this run and are
  not owned by another hub option (so removed, renamed, duplicate and failed
  devices no longer leave old data behind). The previous state is already in
  data_warehouse/history/device_cache/encrypted/v1 (rotated at start of run).

Only stats files and deletes folders; never opens cache contents (no vault use).
Always exits 0 so the harvest playbook is not failed by the report.
"""
import argparse
import json
import os
import shutil
import time

EDGE_PREFIXES = ("EDGE_LAB_A", "EDGE_LAB_B", "EDGE_LAB_C", "EDGE_LAB_D")
ALWAYS_KEEP = ("console_devices",)
# Written by other playbooks (lab_e_cache_backup, console backups), not by the harvester.
OTHER_OWNER_FILES = ("inventory.txt",)
RECENT_DAYS = 3


def mtime(path):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def list_dirs(root):
    if not os.path.isdir(root):
        return []
    return sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))


def newest_file_mtime(dirpath):
    newest = None
    for base, _dirs, files in os.walk(dirpath):
        for f in files:
            m = mtime(os.path.join(base, f))
            if m is not None and (newest is None or m > newest):
                newest = m
    return newest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache-dir", required=True)
    ap.add_argument("--json-dir", required=True)
    ap.add_argument("--attempts-dir", required=True)
    ap.add_argument("--started", type=int, required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--protect", default="", help="comma list of inventory hosts owned by other hub options")
    ap.add_argument("--prune", action="store_true")
    ap.add_argument("--events", default=os.environ.get('LAB_ANSIBLE_HARVEST_EVENTS', ''))
    ap.add_argument("--max-prune-ratio", type=float, default=0.5)
    a = ap.parse_args()

    protect = [p for p in a.protect.split(",") if p]

    def protected(name):
        if name.startswith(".") or name in ALWAYS_KEEP or name.startswith(EDGE_PREFIXES):
            return True
        return any(name == p or name.startswith(p + "-") for p in protect)

    attempted = {}
    if os.path.isdir(a.attempts_dir):
        for name in sorted(os.listdir(a.attempts_dir)):
            try:
                with open(os.path.join(a.attempts_dir, name)) as fh:
                    attempted[name] = fh.read().strip()
            except OSError:
                attempted[name] = "?"

    now = time.time()
    failed, partial, legacy, fresh = [], {}, {}, []
    for host, group in attempted.items():
        host_dir = os.path.join(a.cache_dir, host)
        meta = mtime(os.path.join(host_dir, "_meta.json"))
        if meta is None or meta < a.started:
            newest = newest_file_mtime(host_dir) if os.path.isdir(host_dir) else None
            failed.append({
                "host": host,
                "group": group,
                "cache_age_hours": round((now - newest) / 3600, 1) if newest else None,
            })
            continue
        fresh.append(host)
        for f in sorted(os.listdir(host_dir)):
            m = mtime(os.path.join(host_dir, f)) or 0
            if f.startswith(".") or f in OTHER_OWNER_FILES or "_cfg." in f or "_console." in f or m >= a.started:
                continue
            if m < a.started - RECENT_DAYS * 86400:
                legacy.setdefault(host, []).append(f)
            else:
                partial.setdefault(host, []).append(f)

    names = sorted(set(list_dirs(a.cache_dir)) | set(list_dirs(a.json_dir)))
    stale = []
    for name in names:
        if protected(name):
            continue
        newest = [m for m in (newest_file_mtime(os.path.join(r, name))
                              for r in (a.cache_dir, a.json_dir) if os.path.isdir(os.path.join(r, name)))
                  if m is not None]
        if not newest or max(newest) < a.started:
            stale.append(name)
    candidates = [n for n in names if not protected(n)]

    pruned, prune_note = [], "report only (no --prune)"
    if a.prune:
        if a.started <= 0 or not fresh:
            prune_note = "SKIPPED: no host was refreshed this run (network/credential outage?) - nothing deleted"
        elif candidates and len(stale) / len(candidates) > a.max_prune_ratio:
            prune_note = "SKIPPED: %d of %d folders look stale (> %d%%) - nothing deleted, check connectivity" % (
                len(stale), len(candidates), int(a.max_prune_ratio * 100))
        else:
            for name in stale:
                for root in (a.cache_dir, a.json_dir):
                    path = os.path.join(root, name)
                    if os.path.isdir(path):
                        shutil.rmtree(path, ignore_errors=True)
                pruned.append(name)
            prune_note = "pruned %d stale folder(s)" % len(pruned)

    command_results, command_gaps, optional_gaps, preflight_unreachable = {}, {}, {}, []
    if a.events and os.path.isfile(a.events):
        with open(a.events) as events:
            for line in events:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                host = event.get('host')
                if event.get('basis') == 'preflight TCP probe' and event.get('status') == 'unreachable':
                    preflight_unreachable.append(host)
                if not host or 'read_status' not in event:
                    continue
                row = {key: event[key] for key in ('source', 'read_id', 'read_status', 'read_reason', 'timestamp', 'optional_read') if key in event}
                command_results.setdefault(host, []).append(row)
                if event['read_status'] in ('failed', 'unsupported', 'empty', 'unavailable'):
                    target = optional_gaps if event.get('optional_read') else command_gaps
                    target.setdefault(host, []).append(row)

    report = {
        "harvest_started_epoch": a.started,
        "report_generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "attempted": len(attempted),
        "fresh": len(fresh),
        "fresh_meaning": "cache metadata refreshed; not proof that every command succeeded",
        "command_results": command_results,
        "hosts_with_command_gaps": command_gaps,
        "optional_health_gaps": optional_gaps,
        "preflight_unreachable_hosts": sorted(set(preflight_unreachable)),
        "failed_hosts": failed,
        "fresh_hosts_with_old_files": partial,
        "legacy_files_not_written_by_current_playbooks": legacy,
        "stale_folders": stale,
        "prune": prune_note,
        "pruned_folders": pruned,
    }
    os.makedirs(os.path.dirname(a.report), exist_ok=True)
    with open(a.report, "w") as fh:
        json.dump(report, fh, indent=2)
    os.chmod(a.report, 0o600)

    print("=" * 78)
    print("HARVEST RESULT: attempted=%d  refreshed=%d  FAILED=%d" % (len(attempted), len(fresh), len(failed)))
    print("=" * 78)
    if failed:
        print("FAILED - not refreshed this run:")
        for f in failed:
            age = "no cache" if f["cache_age_hours"] is None else "old data %.1f h" % f["cache_age_hours"]
            print("  - %-32s [%s] %s" % (f["host"], f["group"], age))
    if partial:
        print("PARTIAL - host refreshed, but these files were NOT rewritten (a command failed; previous copy kept):")
        for host, files in partial.items():
            print("  - %-32s %d file(s): %s%s" % (host, len(files), ", ".join(files[:4]),
                                                  " ..." if len(files) > 4 else ""))
    if legacy:
        print("INFO - %d host(s) hold %d legacy file(s) older than %d days that no current playbook writes "
              "(see legacy_files_not_written_by_current_playbooks in the report)." % (
                  len(legacy), sum(len(v) for v in legacy.values()), RECENT_DAYS))
    if command_gaps or optional_gaps or preflight_unreachable:
        print("COMMAND COVERAGE: %d host(s) with core read gaps, %d with optional health gaps, %d preflight exclusions; metadata freshness is not command completeness." % (
            len(command_gaps), len(optional_gaps), len(set(preflight_unreachable))))
    print("Stale cache folders (not in this run, not owned by another option): %d - %s" % (len(stale), prune_note))
    if stale:
        print("  " + ", ".join(stale))
    print("Full report: %s" % a.report)


if __name__ == "__main__":
    main()
