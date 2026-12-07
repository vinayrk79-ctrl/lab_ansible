"""Read through an existing OpenSSH master; never authenticate or start one."""
import os
from pathlib import Path
import shlex
import subprocess

from ansible.plugins.action import ActionBase


def existing_master_args(connection):
    if connection.transport != 'ssh':
        return None
    executable = connection.get_option('ssh_executable') or 'ssh'
    if Path(executable).name not in {'ssh', 'ssh.exe'}:
        return None
    options = []
    for key in ('ssh_args', 'ssh_common_args', 'ssh_extra_args'):
        options.extend(shlex.split(connection.get_option(key) or ''))
    control = None
    for index, option in enumerate(options):
        if option == '-S' and index + 1 < len(options):
            control = options[index + 1]
            break
        value = options[index + 1] if option == '-o' and index + 1 < len(options) else option[2:] if option.startswith('-o') else ''
        if value.lower().startswith('controlpath='):
            control = value.split('=', 1)[1]
            break
    host = connection.get_option('host') or connection._play_context.remote_addr
    # Ansible hashes the configured values, including None for an unset port.
    port = connection.get_option('port')
    user = connection.get_option('remote_user')
    if not control:
        directory = os.path.expanduser(connection.get_option('control_path_dir'))
        control = connection.get_option('control_path') or connection._create_control_path(host, port, user)
        control = control % {'directory': directory}
    if not control or control.lower() == 'none':
        return None
    # OpenSSH uses the first value. A vanished socket cannot fall back to TCP
    # because the only possible ProxyCommand immediately exits unsuccessfully.
    args = [executable, '-o', 'ProxyCommand=/bin/false', '-o', 'ControlMaster=no',
            '-o', 'BatchMode=yes', '-o', 'ConnectionAttempts=1', '-o', 'ConnectTimeout=5',
            '-o', 'ControlPath=' + os.path.expanduser(control), *options]
    if port is not None:
        args.extend(['-p', str(port)])
    if user:
        args.extend(['-l', user])
    return args, host


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, records=[])
        specs = self._task.args.get('commands', [])
        prepared = existing_master_args(self._connection)
        master = False
        if prepared:
            args, host = prepared
            try:
                master = subprocess.run([*args, '-O', 'check', host], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                pass
        for spec in specs:
            if not master:
                value = {'health_unavailable': True}
            else:
                try:
                    completed = subprocess.run([*args, '-T', host, spec['command']], stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)
                    value = {'rc': completed.returncode, 'stdout': completed.stdout.decode('utf-8', 'replace'),
                             'stderr': completed.stderr.decode('utf-8', 'replace')}
                    if completed.returncode == 255:
                        value = {'health_unavailable': True}
                        master = False
                except subprocess.TimeoutExpired:
                    value = {'failed': True, 'msg': 'Health command timeout'}
                    master = False
                except OSError:
                    value = {'health_unavailable': True}
                    master = False
            result['records'].append({'spec': spec, 'result': value})
        return result
