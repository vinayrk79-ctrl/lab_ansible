"""Expose the pure parser to Ansible without importing project/vault engines."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location('_lab_health_filters', Path(__file__).resolve().parents[1] / 'lab_health.py')
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
FilterModule = _module.FilterModule
