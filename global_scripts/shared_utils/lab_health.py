"""Pure snapshot parsing/classification; no connections, credentials or vault use."""
import json
import ipaddress
import re
from pathlib import Path

TRANSPORT = re.compile(r'authentication|permission denied|timed? out|timeout|connection (?:closed|reset|refused)|unable to connect|socket.*(?:closed|not found)', re.I)
UNSUPPORTED = re.compile(r'(?im)^\s*(?:%\s*(?:Invalid|Unknown|Unrecognized|Incomplete|Ambiguous)|syntax error|command parse error|Command fail|Unknown action|Invalid (?:input|command)|(?:%\s*)?Error:.*(?:not supported|unsupported|unknown|invalid|syntax error)|.*(?:not supported on this|cluster is not enabled))')
CLI_ERROR = re.compile(r'(?im)^\s*(?:%\s*Error|error:|failed to execute|command failed)')
PROTOCOL_INACTIVE = re.compile(r'(?i)\b(?:ospf|bgp|rip|is-?is)(?:\s+(?:process|instance|protocol))?\s+(?:is\s+)?(?:not (?:running|enabled|active|configured)|disabled)\b')


def output_text(value):
    if isinstance(value, (list, tuple)):
        return '\n'.join(output_text(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return str(value or '')


def classify(result):
    """Return fixed statuses/reasons only; never copy exceptions into metadata."""
    result = result or {}
    if result.get('results') and not result.get('stdout'):
        children = [classify(row) for row in result['results']]
        for status in ('failed', 'unsupported', 'inactive', 'captured', 'empty', 'unavailable', 'skipped'):
            found = next((row for row in children if row['status'] == status), None)
            if found:
                return found
    text = output_text(result.get('stdout'))
    diagnostic = text + '\n' + output_text(result.get('stderr')) + '\n' + str(result.get('msg', ''))
    if result.get('health_unavailable'):
        return {'status': 'unavailable', 'reason': 'existing_connection_unavailable', 'transport_failed': True}
    if result.get('skipped'):
        return {'status': 'skipped', 'reason': 'not_attempted', 'transport_failed': False}
    if result.get('unreachable') or TRANSPORT.search(str(result.get('msg', '')) + '\n' + output_text(result.get('stderr'))):
        return {'status': 'failed', 'reason': 'connection_or_timeout', 'transport_failed': True}
    if PROTOCOL_INACTIVE.search(diagnostic):
        return {'status': 'inactive', 'reason': 'protocol_not_running', 'transport_failed': False}
    if UNSUPPORTED.search(diagnostic):
        return {'status': 'unsupported', 'reason': 'command_not_supported', 'transport_failed': False}
    if result.get('failed') or result.get('rc', 0) != 0 or CLI_ERROR.search(diagnostic):
        return {'status': 'failed', 'reason': 'command_failed', 'transport_failed': False}
    if not text.strip():
        return {'status': 'empty', 'reason': 'no_output', 'transport_failed': False}
    return {'status': 'captured', 'reason': 'output_received', 'transport_failed': False}


def session_result(result):
    """Only transport errors stop later reads for an optional health command."""
    failed = classify(result)['transport_failed']
    return {'failed': failed, 'msg': 'Connection failed during health collection' if failed else ''}


def asa_mate_ready(result):
    """Require a successful local Active/Standby read before collecting the peer."""
    if classify(result)['status'] != 'captured':
        return False
    text = output_text(result.get('stdout'))
    roles = (r'Failover On', r'This host:\s*(?:Primary|Secondary)\s*-\s*Active',
             r'Other host:\s*(?:Primary|Secondary)\s*-\s*Standby Ready')
    return all(re.search(r'^\s*' + role + r'\s*$', text, re.I | re.M) for role in roles)


def mux_session_result(results):
    failed = any(classify(row.get('result'))['transport_failed'] for row in (results or []))
    return {'failed': failed, 'msg': 'Connection failed during health collection' if failed else ''}


def record(result, spec, timestamp):
    data = classify(result)
    return {**data, 'id': spec['id'], 'command': spec['command'],
            **{key: spec[key] for key in ('category', 'protocol') if key in spec},
            'required': bool(spec.get('required', False)), 'captured_at': timestamp,
            'output': output_text((result or {}).get('stdout')) if data['status'] == 'captured' else ''}


def profiles():
    """The same source definitions serve Ansible, EDGE and console collectors."""
    import yaml
    path = Path(__file__).resolve().parents[1] / 'option_6_backup_hub/health_profiles.yml'
    return yaml.safe_load(path.read_text())['health_profiles']


def collect_on_session(run_command, specs, existing, timestamp, remaining=None):
    """Use the caller's open session. This function cannot connect or reconnect."""
    records, stopped = [], False
    for spec in specs:
        if spec['command'] in existing:
            result = {'stdout': existing[spec['command']]}
        elif stopped:
            result = {'skipped': True}
        else:
            budget = min(20, remaining() if remaining else 20)
            if budget <= 0:
                result = {'failed': True, 'msg': 'Health command timeout'}
            else:
                try:
                    result = {'stdout': run_command(spec['command'], timeout=budget)}
                except Exception:
                    # Session exceptions may contain account names and buffers.
                    result = {'failed': True, 'msg': 'Connection closed during health collection'}
        item = record(result, spec, timestamp)
        records.append(item)
        stopped = stopped or item['transport_failed']
    return records


def duration_seconds(text):
    """Parse reported durations only; missing/unknown is null, never zero uptime."""
    text = str(text or '').replace('(s)', 's')
    units = {'year': 365 * 86400, 'week': 7 * 86400, 'day': 86400, 'hour': 3600, 'minute': 60, 'second': 1}
    pairs = re.findall(r'(\d+)\s*(years?|weeks?|days?|hours?|minutes?|seconds?)\b', text, re.I)
    total = sum(int(value) * units[unit.lower().rstrip('s')] for value, unit in pairs)
    if pairs and any(unit.lower().startswith(('hour', 'minute', 'second')) for _, unit in pairs):
        return total
    short = re.findall(r'(\d+)([wdhms])(?![a-z])', text)
    total += sum(int(value) * {'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}[unit] for value, unit in short)
    match = re.search(r'(?<![\d:])(\d+):(\d{2}):(\d{2})', text)
    if match:
        hours, minutes, seconds = match.groups()
        return total + int(hours) * 3600 + int(minutes) * 60 + int(seconds)
    match = re.search(r'(?<!\d)(\d+):(\d{2})(?!:)', text)
    if match:
        return total + int(match.group(1)) * 3600 + int(match.group(2)) * 60
    return total if pairs or short else None


def routing_summary(records, vendor):
    """Report observed peer states only. Missing/unparsed data is not healthy."""
    protocols = {}
    for protocol in ('ospf', 'bgp', 'rip', 'isis'):
        rows = [row for row in records if row.get('protocol') == protocol]
        peers, seen = [], set()
        output = '\n'.join(row['output'] for row in rows if row['status'] == 'captured')
        for row in rows:
            if row['status'] != 'captured' or not row['id'].endswith(('_neighbors', '_summary')):
                continue
            for line in row['output'].splitlines():
                tokens = line.split()
                if len(tokens) < 4:
                    continue
                item = None
                if protocol in ('bgp', 'ospf'):
                    try:
                        ipaddress.ip_address(tokens[0].lstrip('*'))
                    except ValueError:
                        continue
                if protocol == 'bgp':
                    # IOS/ASA/NXOS/FortiOS: numeric State/PfxRcd means
                    # established, including zero prefixes. Junos reports
                    # established peers as Active/Received/Accepted counts.
                    if len(tokens) < (8 if vendor == 'junos' else 10):
                        continue
                    state = tokens[-1]
                    established = (state.isdigit() or state.lower() in ('established', 'establ')
                                   or bool(re.fullmatch(r'\d+/\d+(?:/\d+)*', state)))
                    if not established and not re.fullmatch(r'Idle(?:\(.*\))?|Active|Connect|OpenSent|OpenConfirm|Established|Establ', state, re.I):
                        continue
                    item = {'peer': tokens[0].lstrip('*'), 'state': 'Established' if established else state,
                            'remote_as': tokens[1 if vendor == 'junos' else 2], 'uptime_reported': tokens[-2],
                            'received_prefixes': int(state) if state.isdigit() else None}
                elif protocol == 'ospf':
                    state_index = next((i for i, value in enumerate(tokens) if re.fullmatch(
                        r'(?:Full|2-?Way|Init|Down|Attempt|ExStart|Exchange|Loading)(?:/\S+)?', value, re.I)), None)
                    if state_index is None:
                        continue
                    item = {'neighbor_id': tokens[3] if vendor == 'junos' else tokens[0],
                            'address': tokens[0] if vendor == 'junos' else tokens[-2],
                            'interface': tokens[1] if vendor == 'junos' else tokens[-1],
                            'state': tokens[state_index]}
                elif protocol == 'isis':
                    state_index = next((i for i, value in enumerate(tokens) if value.lower() in ('up', 'down', 'init')), None)
                    if state_index is None or state_index < 2:
                        continue
                    item = {'neighbor_id': tokens[1] if vendor == 'junos' else tokens[0],
                            'state': tokens[state_index]}
                if item is not None:
                    item['read_id'] = row['id']
                    key = json.dumps(item, sort_keys=True)
                    if key not in seen:
                        seen.add(key)
                        peers.append(item)
        not_running = any(row['status'] == 'inactive' for row in rows) or bool(PROTOCOL_INACTIVE.search(output))
        commands = [{key: value for key, value in row.items() if key != 'output'} for row in rows]
        protocols[protocol] = {
            'collection_status': ('captured' if any(row['status'] == 'captured' for row in rows)
                                  else 'inactive' if rows and all(row['status'] == 'inactive' for row in rows)
                                  else 'incomplete' if rows else 'not_collected'),
            'process_status': 'not_running' if not_running else 'reported' if peers else None,
            'commands': commands, 'neighbors': peers,
            'note': ('RIP reports interfaces, updates and learned routes; no established adjacency state is inferred.'
                     if protocol == 'rip' else 'Only recognized peer rows are normalized; inspect raw output for complete details.'),
        }
        if not rows:
            protocols[protocol]['reason'] = 'no_verified_command_in_platform_profile'
    return {'scope': 'Current command routing context; not a complete VRF, VDOM or IPv6 sweep.',
            'protocols': protocols}


def snapshot(records, vendor, alias, timestamp, facts=None):
    facts = facts if isinstance(facts, dict) else {}
    valid = {row['id']: row['output'] for row in records if row['status'] == 'captured'}
    version = valid.get('version', '')
    def json_value(node, key):
        if isinstance(node, dict):
            if key in node:
                value = node[key]
                if isinstance(value, list):
                    value = value[0] if value else None
                return value.get('data') if isinstance(value, dict) else value
            for value in node.values():
                found = json_value(value, key)
                if found:
                    return found
        elif isinstance(node, list):
            for value in node:
                found = json_value(value, key)
                if found:
                    return found
        return None
    try:
        json_version = json.loads(version)
    except (ValueError, TypeError):
        json_version = {}
    uptime_text = None
    for text in [valid.get('uptime', ''), valid.get('resources', ''), version]:
        match = re.search(r'(?im)^.*?(?:\buptime\s*(?:is|:)\s*|\bup\s+)([^\n]+)', text)
        if match:
            uptime_text = match.group(1).strip()
            break
    if uptime_text is None:
        match = re.search(r'(?im)^System booted:.*?\(([^)]+)\)', valid.get('uptime', ''))
        if match:
            uptime_text = match.group(1).strip()
    def first(patterns, text=version):
        for pattern in patterns:
            match = re.search(pattern, text, re.I | re.M)
            if match:
                return match.group(1).strip()
        return None
    cpu = None
    resource = valid.get('cpu', '') + '\n' + valid.get('resources', '')
    match = re.search(r'(?:five seconds|5 seconds)\s*:\s*(\d+(?:\.\d+)?)%', resource, re.I)
    if match:
        cpu = float(match.group(1))
    if cpu is None:
        match = re.search(r'CPU states:\s*(\d+(?:\.\d+)?)% user\s+(\d+(?:\.\d+)?)% system', resource, re.I)
        if match:
            cpu = sum(float(x) for x in match.groups())
    memory_pct = first([r'Memory:\s*.*?\((\d+(?:\.\d+)?)%\s*\)'], valid.get('resources', ''))
    fields = {
        'hostname': facts.get('ansible_net_hostname') or json_value(json_version, 'host-name') or first([r'^Hostname:\s*(\S+)', r'^(\S+)\s+uptime is']),
        'model': facts.get('ansible_net_model') or json_value(json_version, 'product-model') or first([r'^Hardware:\s*([^,\n]+)', r'^Model:\s*(.+)']),
        'serial': facts.get('ansible_net_serialnum') or first([r'^Serial(?:-Number| Number| number)?:\s*(\S+)']),
        'os_version': facts.get('ansible_net_version') or json_value(json_version, 'junos-version') or first([r'Adaptive Security Appliance Software Version\s+(\S+)', r'(?:Cisco IOS.*?\bVersion|Software version|OS Version|Junos:)\s*[: ]\s*([^,\s]+)', r'^Version:\s*(.+)']),
        'uptime_reported': uptime_text, 'uptime_seconds': duration_seconds(uptime_text),
        'reload_reason': first([r'^Last reload reason:\s*(.+)', r'^System returned to ROM by\s+(.+)']),
        'cpu_percent': cpu,
        'cpu_utilization_facts': facts.get('ansible_net_cpu_utilization'),
        'memory_used_percent': float(memory_pct) if memory_pct is not None else None,
        'memory_free_mb': facts.get('ansible_net_memfree_mb'),
        'memory_total_mb': facts.get('ansible_net_memtotal_mb'),
        'device_clock_reported': valid.get('clock') or first([r'^Current time:\s*(.+)'], valid.get('uptime', '')),
        'ha_role': first([r'^\s*This host:\s*(.+)', r'^Current HA mode:\s*(.+)'], valid.get('ha', '') or version),
    }
    commands = [{k: v for k, v in row.items() if k != 'output'} for row in records]
    return {'schema_version': 1, 'inventory_alias': alias, 'vendor': vendor,
            **({'routing': routing_summary(records, vendor)} if any(row.get('category') == 'routing' for row in records) else {}),
            'collected_at': timestamp, 'fields': fields, 'commands': commands,
            'required_complete': all(r['status'] == 'captured' and r.get('saved', False) for r in commands if r['required']),
            'note': 'Snapshot only; null fields are unavailable. Older raw files are not evidence of a fresh command.'}


class FilterModule:
    def filters(self):
        return {'health_classify': classify, 'health_session_result': session_result,
                'health_mux_session_result': mux_session_result,
                'asa_mate_ready': asa_mate_ready,
                'health_record': record, 'health_snapshot': snapshot}
