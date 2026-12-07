"""Execute vendor read modules locally against a supplied existing daemon only."""
import os
import stat

from ansible.plugins.action import ActionBase
from ansible.module_utils.connection import Connection


MODULES = {'cisco.asa.asa_command', 'cisco.ios.ios_command',
           'cisco.nxos.nxos_command', 'junipernetworks.junos.junos_command'}


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result['read_id'] = self._task.args.get('read_id')
        module = self._task.args.get('module')
        path = self._task.args.get('socket_path')
        if module not in MODULES:
            return dict(result, failed=True, msg='Unsupported health read module')
        try:
            ready = bool(path and stat.S_ISSOCK(os.stat(path).st_mode))
        except OSError:
            ready = False
        if not ready:
            return dict(result, changed=False, health_unavailable=True)
        # TaskExecutor must never start a persistent daemon for these reads.
        # Running the unchanged vendor module on the controller supplies only
        # its existing RPC socket. A vanished daemon cannot fall back to SSH.
        if self._connection.transport != 'local':
            return dict(result, failed=True, msg='Health reads require controller execution')
        variables = dict(task_vars or {}, ansible_socket=path)
        client, previous = Connection(path), None
        try:
            previous = client.get_options()
            client.set_options(direct={**previous, 'persistent_command_timeout': 20})
            value = self._execute_module(module_name=module,
                module_args={'commands': self._task.args['commands']}, task_vars=variables)
            return {**result, **value}
        except Exception:
            return dict(result, failed=True, msg='Connection closed during health collection')
        finally:
            if previous is not None:
                try:
                    client.set_options(direct=previous)
                except Exception:
                    pass  # The daemon may have expired; never recreate it.
