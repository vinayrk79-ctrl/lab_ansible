"""Inspect an existing persistent socket without starting a connection daemon."""
import os
import stat

from ansible import constants as C
from ansible.plugins.action import ActionBase
from ansible.plugins.loader import connection_loader
from ansible.utils.path import unfrackpath


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        path = getattr(self._connection, '_socket_path', None)
        # TaskExecutor substitutes a local connection for connection-free
        # actions. Reconstruct the original daemon's path using its exact
        # connection name and playbook PID, without starting a daemon.
        connection_name = (task_vars or {}).get('ansible_connection', '')
        if not path and connection_name.split('.')[-1] == 'network_cli':
            ssh = connection_loader.get('ssh', class_only=True)
            control = ssh._create_control_path(
                self._play_context.remote_addr, self._play_context.port,
                self._play_context.remote_user, connection_name, str(os.getppid()))
            path = unfrackpath(control % {'directory': unfrackpath(C.PERSISTENT_CONTROL_PATH_DIR)})
        try:
            ready = bool(path and stat.S_ISSOCK(os.stat(path).st_mode))
        except OSError:
            ready = False
        result.update(changed=False, ready=ready, socket_path=path if ready else None)
        return result
