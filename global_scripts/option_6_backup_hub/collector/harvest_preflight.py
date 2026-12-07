#!/usr/bin/env python3
"""TCP reachability probe for the device-cache harvest (no login, no vault).

stdin : JSON {"<inventory_host>": ["<address>", <port>], ...}
stdout: JSON {"unreachable": [...], "reachable": N, "probed": N}
Connect + close only; --workers keeps concurrency at the harvest limit.
"""
import argparse
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


def probe(item, timeout):
    name, (addr, port) = item
    try:
        with socket.create_connection((addr, int(port)), timeout=timeout):
            return name, True
    except OSError:
        return name, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--timeout", type=float, default=3.0)
    a = ap.parse_args()
    targets = json.load(sys.stdin)
    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
        results = list(ex.map(lambda it: probe(it, a.timeout), sorted(targets.items())))
    down = sorted(n for n, ok in results if not ok)
    print(json.dumps({"unreachable": down, "reachable": len(results) - len(down), "probed": len(results)}))


if __name__ == "__main__":
    main()
