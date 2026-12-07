import yaml
import os
from pathlib import Path
import lab_warehouse_paths as warehouse

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = os.environ.get('LAB_ANSIBLE_CONFIG_FILE') or str(REPO_ROOT / 'global_scripts' / 'config.yaml')
if not os.environ.get('LAB_ANSIBLE_CONFIG_FILE') and not os.path.exists(CONFIG_PATH):
    CONFIG_PATH = str(Path(__file__).with_name('config.yaml'))  # legacy local override

def load_config():
    if not os.path.exists(CONFIG_PATH):
        return {}
    with open(CONFIG_PATH, 'r') as f:
        config = yaml.safe_load(f) or {}
        if not isinstance(config, dict):
            raise ValueError('LAB config must be a YAML mapping')
        return config

_config = load_config()

def get_path(key, default=None):
    dynamic = {'device_cache': ('LAB_ANSIBLE_DEVICE_CACHE', warehouse.device_cache_root),
               'running_configs': ('LAB_ANSIBLE_RUNNING_CONFIGS', warehouse.running_configs_root),
               'edge_cache': ('LAB_ANSIBLE_WAREHOUSE', warehouse.edge_configs_dir),
               'reports_dir': ('LAB_ANSIBLE_WAREHOUSE', lambda: warehouse.warehouse_root() / 'reports'),
               'inventory_tree': ('LAB_ANSIBLE_INVENTORY', lambda: REPO_ROOT / 'global_inventory' / 'dc_inventory_tree.yaml')}
    if key in dynamic:
        env_key, resolver = dynamic[key]
        if os.environ.get(env_key) or (key != 'inventory_tree' and os.environ.get('LAB_ANSIBLE_WAREHOUSE')):
            return os.path.expanduser(os.environ[env_key]) if key == 'inventory_tree' else str(resolver())
        default = str(resolver())
    val = _config.get('paths', {}).get(key, default)
    if isinstance(val, str):
        val = val.replace('{{ repo_root }}', str(REPO_ROOT))
        val = val.replace('{{ playbook_dir }}', os.path.dirname(os.path.abspath(__file__)))
        val = os.path.expanduser(val)
        if not os.path.isabs(val):
            val = str(REPO_ROOT / val)
        val = os.path.normpath(val)
    return val

def get_setting(key, default=None):
    return _config.get('settings', {}).get(key, default)
