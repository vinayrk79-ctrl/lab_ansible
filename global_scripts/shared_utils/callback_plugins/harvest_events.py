"""Metadata-only Ansible audit callback for repository playbooks.

Records task status, duration and the existing device command names. Never
serializes result bodies, module arguments other than device read commands,
configuration text, credentials, facts, stdout or stderr.
"""
import datetime
import json
import os
import re
import time
import uuid
from pathlib import Path
import importlib.util

try:
    from lab_health import classify as classify_read
except ImportError:
    _health_spec = importlib.util.spec_from_file_location('_lab_audit_health', Path(__file__).resolve().parents[1] / 'lab_health.py')
    _health_module = importlib.util.module_from_spec(_health_spec)
    _health_spec.loader.exec_module(_health_module)
    classify_read = _health_module.classify

from ansible.plugins.callback import CallbackBase


# Exact literals only. Read-command arguments and rendered labels can contain
# account names even when they contain no obvious password/secret keyword.
SAFE_READ_COMMANDS = frozenset((
    'show version', 'show inventory', 'show interface', 'show interfaces',
    'show ip address', 'show ip interface brief', 'show interfaces terse',
    'show arp', 'show ip arp', 'show route', 'show ip route',
    'show vlan', 'show vlan brief', 'show mac address-table',
    'show port-channel summary', 'show etherchannel summary',
    'show spanning-tree summary', 'show spanning-tree active',
    'show vpc', 'show fex detail', 'show failover', 'show conn count',
    'show xlate count', 'show nat detail', 'show access-list',
    'get system status', 'get system arp', 'get system session status',
))

SAFE_READ_IDS = frozenset(('version', 'inventory', 'cpu', 'resources', 'memory', 'clock', 'ntp', 'ha',
    'environment', 'interface_errors', 'uptime', 'system_alarms', 'chassis_alarms', 'protocols',
    'ospf_status', 'ospf_neighbors', 'bgp_summary', 'rip_database', 'rip_neighbors', 'rip_status',
    'rip_interfaces', 'rip_statistics', 'isis_neighbors'))


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = 'aggregate'
    CALLBACK_NAME = 'harvest_events'
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super().__init__()
        self.started = {}
        self.run_id = uuid.uuid4().hex
        self.run_started = time.monotonic()
        self.path = None
        self.playbook = None
        self.play = None
        self.failures = 0
        self.audit_failed = False

    def _log_path(self):
        if self.path is None:
            override = os.environ.get('LAB_ANSIBLE_HARVEST_EVENTS')
            if override:
                self.path = Path(override).expanduser()
            else:
                root = Path(os.environ.get('LAB_ANSIBLE_LOG_DIR', str(Path(__file__).resolve().parents[3] / 'harvest_logs'))).expanduser()
                self.path = root / 'plays' / self.run_id / 'events.jsonl'
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return str(self.path)

    def _emit(self, event):
        event['timestamp'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        event.update(run_id=self.run_id, playbook=self.playbook, play=self.play)
        path = None
        try:
            path = self._log_path()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, 'a', encoding='utf-8') as fh:
                os.chmod(path, 0o600)
                fh.write(json.dumps(event, sort_keys=True) + '\n')
            if event.get('status') in ('failed', 'unreachable', 'command_error'):
                self.failures += 1
                with open(path + '.failed', 'a'):
                    os.chmod(path + '.failed', 0o600)
        except OSError:
            self.audit_failed = True
            self._display.warning('Audit log could not be written; this run has incomplete diagnostics.')
            try:
                if path:
                    with open(path + '.audit_failed', 'a'):
                        pass
            except OSError:
                pass

    def v2_playbook_on_start(self, playbook):
        self.playbook = Path(str(playbook._file_name)).name
        self._emit({'event': 'playbook_start'})
        if self.path:
            self._display.display(f'[AUDIT] {self.path}')

    def v2_playbook_on_play_start(self, play):
        self.play = str(play._uuid)
        self._emit({'event': 'play_start'})

    def v2_playbook_on_no_hosts_matched(self):
        self._emit({'event': 'no_hosts_matched', 'status': 'skipped'})

    def v2_playbook_on_no_hosts_remaining(self):
        self._emit({'event': 'no_hosts_remaining', 'status': 'failed'})

    def v2_runner_on_start(self, host, task):
        self.started[(host.get_name(), str(task._uuid))] = time.monotonic()
        self._emit({'event': 'task_start', 'host': host.get_name(), 'task_id': str(task._uuid),
                    'action': str(task.action)})

    def _result(self, result, status, ignored=False, item=False):
        task, host, data = result._task, result._host.get_name(), result._result
        action = str(task.action)
        protected = bool(getattr(task, 'no_log', False) or data.get('_ansible_no_log'))
        event = {'event': 'item' if item else 'task', 'host': host, 'task_id': str(task._uuid),
                 'task': '[no_log]' if protected else action, 'action': action,
                 'status': status, 'ignored': bool(ignored), 'changed': bool(data.get('changed', False)),
                 'no_log': protected}
        if callable(getattr(task, 'get_path', None)):
            event['source'] = Path(str(task.get_path())).name
        started = self.started.get((host, str(task._uuid))) if item else self.started.pop((host, str(task._uuid)), None)
        if started is not None:
            event['duration_seconds'] = round(time.monotonic() - started, 3)
        remote = action in ('raw', 'ansible.builtin.raw') or (not action.startswith('ansible.builtin.') and action.endswith('_command'))
        if remote:
            args = task.args or {}
            if action == 'harvest_existing_command' and data.get('read_id') in SAFE_READ_IDS:
                event['read_id'] = data['read_id']
            commands = args.get('commands', args.get('command', args.get('_raw_params', '')))
            if isinstance(commands, list):
                commands = [x.get('command', '[unavailable]') if isinstance(x, dict) else str(x) for x in commands]
            # Only literal read-command names may enter the audit. Raw tasks in
            # other plays can contain writes/secrets, and no_log is absolute.
            names = commands if isinstance(commands, list) else [commands]
            safe = [c for c in names if isinstance(c, str) and c in SAFE_READ_COMMANDS]
            if not protected and safe:
                event['commands'] = safe
            # Some existing tasks use failed_when:false; retain their command
            # failures in the audit result without stopping the other hosts.
            def output_text(value):
                return '\n'.join(output_text(v) for v in value) if isinstance(value, list) else str(value or '')
            text = output_text(data.get('stdout')) + '\n' + output_text(data.get('stderr'))
            cli_error = re.search(r'(?im)^\s*(?:%\s*(?:Invalid|Error|Unknown)|syntax error|command parse error|Command fail)', text)
            if status == 'ok' and (data.get('rc', 0) != 0 or cli_error):
                event['status'] = 'command_error'
            if status != 'skipped':
                classification = classify_read(data)
                event['read_status'] = classification['status']
                event['read_reason'] = classification['reason']
                optional = (getattr(task, 'vars', {}) or {}).get('harvest_optional_read') is True
                event['optional_read'] = optional
                if classification['status'] in ('unsupported', 'inactive', 'unavailable', 'empty') and optional:
                    event['status'] = classification['status']
                elif classification['status'] in ('failed', 'unsupported') and status == 'ok':
                    event['status'] = 'command_error'
        if action == 'harvest_mux_read':
            event['read_counts'] = {name: sum(classify_read(row.get('result'))['status'] == name
                for row in data.get('records', [])) for name in ('captured', 'unavailable', 'unsupported', 'inactive', 'failed', 'empty')}
            for row in data.get('records', []):
                read_id = row.get('spec', {}).get('id')
                if read_id in SAFE_READ_IDS:
                    classification = classify_read(row.get('result'))
                    self._emit({'event': 'health_read', 'host': host, 'read_id': read_id,
                        'read_status': classification['status'], 'read_reason': classification['reason'],
                        'status': 'command_error' if classification['status'] == 'failed' else classification['status'],
                        'optional_read': True})
        if status == 'skipped':
            event['reason'] = 'conditional_or_not_applicable'
        if status in ('failed', 'unreachable'):
            message = str(data.get('msg', ''))
            event['failure_category'] = ('authentication' if re.search(r'authentication|permission denied', message, re.I)
                else 'timeout' if re.search(r'timed? out|timeout', message, re.I)
                else 'connection' if status == 'unreachable' else 'task')
        if isinstance(data.get('rc'), int):
            event['rc'] = data['rc']
            if event['status'] == 'ok' and data['rc'] != 0:
                event['status'] = 'command_error'
        if remote and event.get('commands'):
            names = event['commands'] if isinstance(event['commands'], list) else [event['commands']]
            self._display.display(f"[READ] {host}: " + ' ; '.join(str(x) for x in names) + f" [{event['status']}]")
        if action == 'ansible.builtin.add_host' and 'Exclude unreachable' in task.get_name() and isinstance(data.get('item'), str):
            event.update(host=data['item'], status='unreachable', basis='preflight TCP probe')
        self._emit(event)

    def v2_runner_on_ok(self, result):
        self._result(result, 'ok')

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._result(result, 'failed', ignore_errors)

    def v2_runner_on_unreachable(self, result):
        self._result(result, 'unreachable')

    def v2_runner_on_skipped(self, result):
        self._result(result, 'skipped')

    def v2_runner_retry(self, result):
        self._emit({'event': 'retry', 'host': result._host.get_name(),
                    'task_id': str(result._task._uuid), 'attempt': result._result.get('attempts')})

    def v2_runner_on_async_ok(self, result):
        self._result(result, 'ok')

    def v2_runner_on_async_failed(self, result):
        self._result(result, 'failed')

    def v2_runner_item_on_ok(self, result):
        self._result(result, 'ok', item=True)

    def v2_runner_item_on_failed(self, result):
        self._result(result, 'failed', item=True)

    def v2_runner_item_on_skipped(self, result):
        self._result(result, 'skipped', item=True)

    def v2_playbook_on_stats(self, stats):
        self._emit({'event': 'recap', 'hosts': {h: stats.summarize(h) for h in sorted(stats.processed)},
                    'duration_seconds': round(time.monotonic() - self.run_started, 3),
                    'failure_events': self.failures, 'audit_complete': not self.audit_failed})
        if self.failures:
            self._display.warning(f'Audit recorded {self.failures} failure events (including ignored/item errors); inspect {self.path}.')
