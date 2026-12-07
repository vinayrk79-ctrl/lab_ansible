"""
network_utils.py — Shared IP/subnet matching utilities for the ACL Automation Engine.

Centralises the ip_in_prefix, subnets_overlap, and normalize_to_ip logic
so every module uses the same correct implementation.
"""

import ipaddress


def normalize_to_ip(addr: str) -> str:
    """Strip a CIDR suffix and return the bare IP string."""
    if "/" in addr:
        try:
            net = ipaddress.ip_network(addr, strict=False)
            return str(net.network_address)
        except ValueError:
            return addr.split("/")[0]
    return addr


def ip_in_prefix(ip: str, prefix: str) -> bool:
    """
    Return True if *ip* (host or subnet) is contained within *prefix* (CIDR).

    Handles three cases:
      1. host  vs prefix:  "198.19.5.20"    in "198.19.5.0/24"   → True
      2. subnet vs prefix: "198.19.7.0/24" in "198.19.19.0/16"  → True
      3. subnet vs subnet: uses subnet_of() for correct containment
    """
    try:
        prefix_net = ipaddress.ip_network(prefix, strict=False)

        if "/" in str(ip):
            # ip is a subnet — check if it is a true subnet of prefix
            test_net = ipaddress.ip_network(ip, strict=False)
            return test_net.subnet_of(prefix_net)
        else:
            # ip is a single host address
            test_ip = ipaddress.ip_address(ip)
            return test_ip in prefix_net
    except (ValueError, TypeError):
        return False


def subnets_overlap(a: str, b: str) -> bool:
    """Return True if two CIDR prefixes overlap at all."""
    try:
        na = ipaddress.ip_network(a, strict=False)
        nb = ipaddress.ip_network(b, strict=False)
        return na.overlaps(nb)
    except (ValueError, TypeError):
        return False
