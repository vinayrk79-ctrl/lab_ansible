#!/usr/bin/env python3
"""Print the SHAPE of a host's inventory_structured.json (key paths, types, lengths) - no values.
Usage: python3 global_scripts/option_5_device_audits/probe_structured.py lab-device-062"""
import os, sys, json
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
from lab_vault_helper import read_vault_file

BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
host = sys.argv[1]
path = os.path.join(BASE, "data_warehouse", "device_cache", "encrypted", host, "inventory_structured.json")
doc = json.loads(read_vault_file(path))
SHOW = {'product-model', 'junos-version', 'description', 'name', 'ansible_net_model', 'ansible_net_version'}


def walk(o, p, depth):
    if isinstance(o, dict):
        print(f"{p}: dict[{len(o)}]")
        if depth < 7:
            for k, v in list(o.items())[:25]:
                walk(v, f"{p}.{k}", depth + 1)
    elif isinstance(o, list):
        print(f"{p}: list[{len(o)}]")
        if o and depth < 7:
            walk(o[0], f"{p}[0]", depth + 1)
    elif isinstance(o, str):
        key = p.rsplit('.', 1)[-1]
        print(f"{p}: str(len={len(o)}) starts={o[:25]!r}" if key in SHOW or p.count('.') <= 1 else f"{p}: str(len={len(o)})")
    else:
        print(f"{p}: {type(o).__name__}")


walk(doc, host, 0)
