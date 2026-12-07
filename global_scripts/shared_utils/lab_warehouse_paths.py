#!/usr/bin/env python3
"""Single source of truth for data_warehouse locations (stdlib only, no vault access).

Roots resolve from the environment first, then from this file's location (never the CWD,
never a hardcoded home directory):

    LAB_ANSIBLE_WAREHOUSE          warehouse root                 (default <repo>/data_warehouse)
    LAB_ANSIBLE_DEVICE_CACHE       <root>/device_cache/encrypted
    LAB_ANSIBLE_RUNNING_CONFIGS    <root>/running_configs/encrypted
    LAB_ANSIBLE_JSON_WAREHOUSE     <root>/json_data_warehouse
    LAB_ANSIBLE_LOG_DIR            run logs                       (default ./harvest_logs)

On-disk layout is exactly what every existing consumer expects:
    running_configs/encrypted/<SITE>/<TYPE>/<host>.cfg
    device_cache/encrypted/<host>/<files>            (flat, no SITE/TYPE)
    json_data_warehouse/{device_cache,running_configs}/encrypted/...   (JSON twins)

CLI (used by the playbooks):
    lab_warehouse_paths.py root
    lab_warehouse_paths.py rotate --target running_configs/encrypted
    lab_warehouse_paths.py rotate-if-due --target running_configs/encrypted --max-age-h 24 [--force]
    lab_warehouse_paths.py cfg2json --src X.cfg --dst X.json [--nested] [--skip-header 4]
"""
import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

CONFIG_HEADER_LINES = 4


def _repo_root():
    # <repo>/global_scripts/shared_utils/lab_warehouse_paths.py
    return Path(__file__).resolve().parents[2]


def repo_root():
    return _repo_root()


def edge_registry_file():
    """Canonical shared EDGE inventory path only; no file is opened here."""
    return _repo_root() / "global_inventory" / "edge_routers.yaml"


def warehouse_root():
    env = os.environ.get("LAB_ANSIBLE_WAREHOUSE")
    return Path(env).expanduser() if env else _repo_root() / "data_warehouse"


def edge_configs_dir(router=None):
    base = warehouse_root() / "edge_warehouse" / "edge_configs"
    return base / router if router else base


def edge_json_configs_dir(router=None):
    base = json_warehouse_root() / "edge_warehouse" / "edge_configs"
    return base / router if router else base


def edge_live_state_dir(router, stamp):
    return warehouse_root() / "edge_warehouse" / "live_state" / router / stamp


def results_dir(*parts):
    env = os.environ.get("LAB_ANSIBLE_RESULTS_DIR")
    return Path(env).expanduser().joinpath(*parts) if env else _repo_root().joinpath("results", *parts)


def console_vault_file():
    """Path only. The file is never opened here."""
    return _repo_root() / "global_inventory" / "group_vars" / "console_vault.yml"


def vault_password_file():
    """Resolve the lab vault password path without opening it."""
    override = os.environ.get("LAB_ANSIBLE_VAULT_PASSWORD_FILE")
    return Path(override).expanduser() if override else _repo_root() / ".ansible_vault-pass"


def fallback_user():
    import getpass
    return os.environ.get("LAB_ANSIBLE_FALLBACK_USER") or getpass.getuser()


def device_cache_root():
    env = os.environ.get("LAB_ANSIBLE_DEVICE_CACHE")
    return Path(env).expanduser() if env else warehouse_root() / "device_cache" / "encrypted"


def running_configs_root():
    env = os.environ.get("LAB_ANSIBLE_RUNNING_CONFIGS")
    return Path(env).expanduser() if env else warehouse_root() / "running_configs" / "encrypted"


def json_warehouse_root():
    env = os.environ.get("LAB_ANSIBLE_JSON_WAREHOUSE")
    return Path(env).expanduser() if env else warehouse_root() / "json_data_warehouse"


def log_dir():
    env = os.environ.get("LAB_ANSIBLE_LOG_DIR")
    return Path(env).expanduser() if env else _repo_root() / "harvest_logs"


def device_cache_dir(host):
    return device_cache_root() / host


def running_config_path(site, dev_type, host):
    return running_configs_root() / site / dev_type / f"{host}.cfg"


def json_twin(path):
    """Map a file under running_configs/ or device_cache/ to its JSON-warehouse twin (.cfg/.txt -> .json)."""
    p = Path(path)
    wh = warehouse_root()
    # Explicit source roots keep the canonical JSON layout even when those
    # roots are custom subdirectories inside the warehouse.
    for root, sub in ((running_configs_root(), "running_configs/encrypted"),
                      (device_cache_root(), "device_cache/encrypted")):
        try:
            tail = p.relative_to(root)
        except ValueError:
            continue
        out = json_warehouse_root() / sub / tail
        return out.with_suffix(".json") if out.suffix in (".cfg", ".txt") else out
    try:
        rel = p.relative_to(wh)
    except ValueError:
        raise ValueError(f"{path} is outside the warehouse") from None
    out = json_warehouse_root() / rel
    return out.with_suffix(".json") if out.suffix in (".cfg", ".txt") else out


def history_dir(target):
    return warehouse_root() / "history" / target


def rotate(target):
    """Same semantics as lab_warehouse_rotator.rotate_warehouse (live -> v1 hardlinks, v1->v2->v3)."""
    live = warehouse_root() / target
    hist = history_dir(target)
    if not live.exists():
        return False
    hist.mkdir(parents=True, exist_ok=True)
    v1, v2, v3 = hist / "v1", hist / "v2", hist / "v3"
    if v2.exists():
        if v3.exists():
            shutil.rmtree(v3)
        shutil.move(str(v2), str(v3))
    if v1.exists():
        shutil.move(str(v1), str(v2))
    shutil.copytree(live, v1, copy_function=os.link)
    return True


def rotate_if_due(target, max_age_h, force=False, now=None):
    """Rotate at most once per max_age_h window (stamp file beside the target), so cache-only
    re-runs never push real history out of v1..v3. Returns True when a rotation happened."""
    live = warehouse_root() / target
    stamp = live.parent / f".last_rotation_{live.name}"
    now = time.time() if now is None else now
    due = force or not stamp.exists() or (now - stamp.stat().st_mtime) > max_age_h * 3600
    if not due:
        return False
    did = rotate(target)
    if did:
        stamp.touch()
        os.utime(stamp, (now, now))
    return did


def cfg_to_json_lines(text, skip_header=CONFIG_HEADER_LINES, nested=False, split_newline=False):
    """Body of a .cfg written by the collector -> the list the legacy playbook stored as .json."""
    lines = text.split("\n")
    body = "\n".join(lines[skip_header:])
    if body.endswith("\n"):
        body = body[:-1]
    out = body.split("\n") if split_newline else body.splitlines()
    return [out] if nested else out


def _write_json(dst, payload):
    # Same shape as ansible's to_nice_json (indent=4, sorted keys).
    Path(dst).parent.mkdir(parents=True, exist_ok=True)
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=4, sort_keys=True, ensure_ascii=False)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("root")
    r = sub.add_parser("rotate")
    r.add_argument("--target", required=True)
    rd = sub.add_parser("rotate-if-due")
    rd.add_argument("--target", required=True)
    rd.add_argument("--max-age-h", type=float, default=24)
    rd.add_argument("--force", action="store_true")
    c = sub.add_parser("cfg2json")
    c.add_argument("--src", required=True)
    c.add_argument("--dst", required=True)
    c.add_argument("--nested", action="store_true")
    c.add_argument("--split-newline", action="store_true")
    c.add_argument("--skip-header", type=int, default=CONFIG_HEADER_LINES)
    a = ap.parse_args(argv)

    if a.cmd == "root":
        print(warehouse_root())
    elif a.cmd == "rotate":
        print("rotated" if rotate(a.target) else "nothing to rotate")
    elif a.cmd == "rotate-if-due":
        print("rotated" if rotate_if_due(a.target, a.max_age_h, a.force) else "not due")
    elif a.cmd == "cfg2json":
        text = Path(a.src).read_text(encoding="utf-8", errors="replace")
        _write_json(a.dst, cfg_to_json_lines(text, a.skip_header, a.nested, a.split_newline))
    return 0


if __name__ == "__main__":
    sys.exit(main())
