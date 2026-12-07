"""Locate exact device aliases in collector snapshots. Readers are supplied by the caller."""
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from parse_inventory import parse_device_identity
from lab_capture_text import CaptureFormatError, unwrap_command_output


@dataclass
class Source:
    path: Path | None
    status: str
    text: str = ""
    modified: str = ""
    fallback_note: str = ""
    format_note: str = ""

    def description(self):
        return f"{self.status} | {self.path or 'no file'} | {self.modified or 'time unavailable'}"


def read(path, reader):
    if path is None or not path.is_file():
        return Source(path, "missing")
    try:
        before = path.stat()
        format_note = ""
        try:
            value = reader(str(path))
            failure = "unreadable or empty"
        except CaptureFormatError as exc:
            value = ""
            failure = str(exc)
            format_note = exc.detail
        after = path.stat()
        stamp = datetime.fromtimestamp(before.st_mtime, timezone.utc).isoformat(timespec="seconds")
        if (before.st_ino, before.st_mtime_ns, before.st_size) != (after.st_ino, after.st_mtime_ns, after.st_size):
            return Source(path, "changed during read", modified=stamp)
        if value and value.strip() and not value.startswith("$ANSIBLE_VAULT;"):
            return Source(path, "available", value, stamp)
        return Source(path, failure, modified=stamp, format_note=format_note)
    except (OSError, UnicodeError):
        return Source(path, "unreadable")


def device_identity(alias, config, health_capture):
    """Resolve a display name from already loaded evidence for this alias."""
    health_source, health = health_capture
    reported = health.get("fields", {}).get("hostname")
    if (not isinstance(reported, str) or not re.fullmatch(r"[\w.-]+", reported)
            or reported.casefold() in {"unknown", "none", "n/a", "-"}):
        reported = None
    configured = parse_device_identity(config.text, configuration=True)
    configured_name = configured["hostname"]

    def time_key(value):
        try:
            time = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return datetime.min.replace(tzinfo=timezone.utc)
        return time if time.tzinfo is not None else time.replace(tzinfo=timezone.utc)

    config_time = time_key(config.modified)
    observed_time = time_key(health.get("collected_at"))
    if configured_name and (not reported or config_time > observed_time):
        name = configured_name
        evidence = f"saved running config | {config.path} | file modified {config.modified}"
    elif reported:
        name = reported
        evidence = f"captured device identity | {health_source.path} | captured {health['collected_at']}"
    else:
        name = alias
        evidence = "inventory alias | device hostname unverified"
    if reported and configured_name and reported.casefold() != configured_name.casefold():
        evidence += f" | name conflict: device reported {reported}, saved config says {configured_name}"
    elif configured["ambiguous"]:
        evidence += " | saved config has multiple hostname declarations"
    return name, evidence


class Archive:
    def __init__(self, configs, cache):
        self.cache = Path(cache)
        self.configs = defaultdict(list)
        for path in Path(configs).glob("*/*/*.cfg"):
            self.configs[path.stem].append(path)
        self.devices = set(self.configs)
        if self.cache.is_dir():
            self.devices.update(p.name for p in self.cache.iterdir() if p.is_dir() and not p.name.startswith("."))

    def config(self, host, reader, cached_fallback=False):
        paths = self.configs.get(host, [])
        if len(paths) > 1:
            return Source(None, "ambiguous config alias")
        path = paths[0] if paths else self.cache / host / "running_config.txt"
        source = read(path, reader)
        if cached_fallback and paths and source.status not in {"available", "changed during read"}:
            cache = self.file(host, "running_config.txt", reader)
            if cache.status == "available":
                cache.fallback_note = f"Cached running config used. Primary capture {source.status} | {path}"
                return cache
        return source

    def linked_cache_generations(self, source):
        """Find other generations that retain the same file without opening it."""
        generations = ("v1", "v2", "v3")
        if (self.cache.name not in generations or source.path is None
                or source.status in {"missing", "changed during read"}):
            return ()
        relative = source.path.relative_to(self.cache)
        linked = []
        for name in generations:
            candidate = self.cache.with_name(name) / relative
            try:
                if source.path.samefile(candidate):
                    linked.append(name)
            except OSError:
                continue
        return tuple(linked) if len(linked) > 1 else ()

    def file(self, host, name, reader):
        source = read(self.cache / host / name, reader)
        if source.status != "available" or name not in {"routing_state.txt", "route_rib.txt", "acl_state.txt"}:
            return source
        # Older single-command collectors supplied stdout (a list) as copy
        # content. Ansible serializes that list as JSON, even for a .txt file.
        try:
            source.text = unwrap_command_output(source.text)
            if not source.text.strip():
                source.status = "empty command output"
        except (ValueError, RecursionError):
            source.status = "invalid command output list"
            source.text = ""
        if name == "acl_state.txt" and re.search(r"(?im)^\s*WARNING: OOB Access-list config change detected\b", source.text):
            source.status = "incomplete ACL capture during recompilation"
            source.text = ""
        if name in {"routing_state.txt", "route_rib.txt"} and re.search(
                r"(?im)^\s*(?:%\s*(?:Invalid input|Incomplete command|Authorization failed|Permission denied)"
                r"|Command fail\. Return code|command parse error|error: permission denied)\b", source.text):
            source.status = "route command failed in capture"
            source.text = ""
        return source

    def health(self, host, reader):
        source = self.file(host, "system_health.json", reader)
        try:
            data = json.loads(source.text)
            if (not isinstance(data, dict) or data.get("inventory_alias") != host
                    or not isinstance(data.get("commands"), list) or not isinstance(data.get("fields"), dict)
                    or not isinstance(data.get("collected_at"), str)):
                raise ValueError
            if not all(isinstance(c, dict) and isinstance(c.get("id"), str) for c in data["commands"]):
                raise ValueError
            routing = data.get("routing", {})
            if not isinstance(routing, dict) or not isinstance(routing.get("protocols", {}), dict):
                raise ValueError
            for protocol in routing.get("protocols", {}).values():
                if (not isinstance(protocol, dict) or not isinstance(protocol.get("neighbors", []), list)
                        or not all(isinstance(peer, dict) for peer in protocol.get("neighbors", []))):
                    raise ValueError
            return source, data
        except (ValueError, TypeError):
            if source.status == "available":
                source.status = "invalid health snapshot"
            return source, {}
