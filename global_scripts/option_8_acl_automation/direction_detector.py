"""
direction_detector.py — Traffic Direction Detector
===================================================
Determines whether traffic is OUTBOUND, INBOUND, or INTERNAL
before the ACL engine decides how to trace the path.

Algorithm:
  1. Try to find a managed device whose interface subnet contains src_ip
     → Found:  src is INTERNAL
  2. Try to find a managed device whose interface subnet contains dst_ip
     → Found:  dst is INTERNAL
  3. Classify:
       src_internal=True,  dst_internal=False → OUTBOUND
       src_internal=False, dst_internal=True  → INBOUND
       src_internal=True,  dst_internal=True  → INTERNAL (both endpoints managed)
       src_internal=False, dst_internal=False → UNKNOWN  (no managed device owns either)

No live device reads — operates 100% from the pre-built device_map.
"""

import ipaddress
import os
import sys
from dataclasses import dataclass, field
from typing import Optional
from network_utils import ip_in_prefix, subnets_overlap, normalize_to_ip

_SHARED = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils')
if _SHARED not in sys.path:
    sys.path.append(_SHARED)
try:
    import lab_ip_locator_core as locator_core   # ARP + transit-aware ownership
except Exception:
    locator_core = None


# =============================================================================
# RESULT STRUCTURE
# =============================================================================

@dataclass
class DirectionResult:
    direction:        str                  # "outbound" | "inbound" | "internal" | "unknown"
    src_ip:           str
    dst_ip:           str
    src_owner:        Optional[str] = None  # Device that owns src_ip subnet
    dst_owner:        Optional[str] = None  # Device that owns dst_ip subnet
    src_iface:        Optional[str] = None  # Interface on src_owner
    dst_iface:        Optional[str] = None  # Interface on dst_owner
    src_is_internal:  bool          = False
    dst_is_internal:  bool          = False
    notes:            list          = field(default_factory=list)


# =============================================================================
# PRIVATE HELPERS
# =============================================================================

def _ip_in_prefix(ip: str, prefix: str) -> bool:
    """Return True if ip (host or subnet) is contained in prefix (CIDR)."""
    return ip_in_prefix(ip, prefix)


def _find_owner(ip: str, device_map: dict) -> tuple:
    """
    Find the managed device and interface whose subnet best contains ip.
    Uses Longest Prefix Match across all devices and all interfaces
    (including secondary prefixes if present).

    Tiebreak rules when multiple devices share the same best prefix length:
      1. Prefer the device with the MOST interface matches at that prefix length
         (a device with 2+ interfaces on a subnet is more "central" to it).
      2. If still tied, prefer alphabetically later hostname (stable sort).

    Returns: (hostname, iface_name, prefix_len) or (None, None, -1)
    """
    from collections import defaultdict

    # Locator core first: it breaks shared-segment ties with ARP evidence and
    # knows which segments are inter-firewall transit. Falls through to the
    # interface-LPM below when it is not confident.
    if locator_core is not None:
        hit = locator_core.owner_in_device_map(ip, device_map, min_confidence=70, connected_only=True)
        if hit and hit['iface'] in (device_map[hit['host']].get('interfaces') or {}):
            return hit['host'], hit['iface'], hit['plen']

    # per_device: hostname -> list of (iface_name, plen) for matching prefixes
    per_device: dict = defaultdict(list)
    best_plen = -1

    for hostname, info in device_map.items():
        # Skip console / tripplite devices -- they are not in the data path
        hn_lower = hostname.lower()
        if any(x in hn_lower for x in ("console", "tripplite")):
            continue

        for iface_name, data in info.get("interfaces", {}).items():
            if not isinstance(data, dict):
                continue

            # Check primary prefix and secondary prefixes (IOS/ASA secondary IPs)
            prefixes_to_check = []
            primary = data.get("prefix")
            if primary:
                prefixes_to_check.append(primary)
            for sec in data.get("secondary_prefixes") or []:
                prefixes_to_check.append(sec)

            for pfx in prefixes_to_check:
                if not pfx:
                    continue
                if _ip_in_prefix(ip, pfx):
                    try:
                        plen = ipaddress.ip_network(pfx, strict=False).prefixlen
                    except ValueError:
                        plen = 0

                    # Ignore /0 prefixes (default routes mis-parsed as interfaces).
                    # A true internal interface will always have a subnet mask > 0.
                    if plen == 0:
                        continue

                    per_device[hostname].append((iface_name, plen))
                    if plen > best_plen:
                        best_plen = plen

    if best_plen < 0:
        return None, None, -1

    # Among all devices that matched at the globally-longest prefix, pick the
    # winner using two tiebreaks:
    #   1. Most interfaces at best_plen  (more matches = more "central" to subnet)
    #   2. Alphabetically later hostname (stable, deterministic)
    best_hostname = None
    best_iface    = None
    best_count    = -1

    for hostname, matches in per_device.items():
        top = [(iface, plen) for iface, plen in matches if plen == best_plen]
        if not top:
            continue
        count = len(top)
        first_iface = top[0][0]

        if count > best_count or (count == best_count and hostname > (best_hostname or "")):
            best_count    = count
            best_hostname = hostname
            best_iface    = first_iface

    return best_hostname, best_iface, best_plen


# =============================================================================
# MAIN DIRECTION DETECTOR
# =============================================================================

def detect_direction(src_ip: str, dst_ip: str, device_map: dict) -> DirectionResult:
    """
    Detect traffic direction for a given src/dst pair against the device_map.

    Parameters:
        src_ip     — Source IP (host or CIDR)
        dst_ip     — Destination IP (host or CIDR)
        device_map — Dict built by path_resolver.build_device_map()

    Returns:
        DirectionResult with direction and owner information.
    """
    result = DirectionResult(src_ip=src_ip, dst_ip=dst_ip, direction="unknown")

    src_owner, src_iface, src_plen = _find_owner(src_ip, device_map)
    dst_owner, dst_iface, dst_plen = _find_owner(dst_ip, device_map)

    result.src_owner       = src_owner
    result.dst_owner       = dst_owner
    result.src_iface       = src_iface
    result.dst_iface       = dst_iface
    result.src_is_internal = src_owner is not None
    result.dst_is_internal = dst_owner is not None

    if result.src_is_internal and result.dst_is_internal:
        result.direction = "internal"
        result.notes.append(
            f"Both endpoints are internal: "
            f"src owned by {src_owner} ({src_iface}), "
            f"dst owned by {dst_owner} ({dst_iface})"
        )

    elif result.src_is_internal and not result.dst_is_internal:
        result.direction = "outbound"
        result.notes.append(
            f"Source {src_ip} is internal (owned by {src_owner} / {src_iface}). "
            f"Destination {dst_ip} is external."
        )

    elif not result.src_is_internal and result.dst_is_internal:
        result.direction = "inbound"
        result.notes.append(
            f"Destination {dst_ip} is internal (owned by {dst_owner} / {dst_iface}). "
            f"Source {src_ip} is external."
        )

    else:
        result.direction = "unknown"
        result.notes.append(
            f"Neither {src_ip} nor {dst_ip} matches any managed device interface. "
            f"Possible causes: IPs are in transit/WAN ranges not cached, "
            f"or the warehouse cache is stale/missing."
        )

    return result


# =============================================================================
# UTILITY: Classify an IP as RFC1918 / public / loopback / link-local
# =============================================================================

def classify_ip(ip: str) -> str:
    """
    Return a human-readable classification for an IP address.
    Used for report context (e.g., labelling external src as 'Public Internet').

    Returns one of:
        "private_rfc1918"  — 10/8, 172.16/12, 192.168/16
        "loopback"         — 127/8
        "link_local"       — 169.254/16
        "multicast"        — 224/4
        "public"           — everything else (routable public space)
    """
    try:
        addr = ipaddress.ip_address(ip.split("/")[0])
    except ValueError:
        return "unknown"

    if addr.is_private:
        return "private_rfc1918"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    return "public"


# =============================================================================
# SELF-TEST
# =============================================================================

if __name__ == "__main__":
    # Quick smoke test with a dummy device_map
    _dm = {
        "lab-device-047": {
            "vendor": "fortigate",
            "interfaces": {
                "port1": {"ip": "203.0.113.1", "prefix": "203.0.113.0/30"},
                "port2": {"ip": "198.19.10.1",    "prefix": "10.0.0.0/24"},
            }
        },
        "internal-fw-a": {
            "vendor": "asa",
            "interfaces": {
                "inside": {"ip": "198.19.11.1", "prefix": "198.19.11.0/24"},
            }
        }
    }

    cases = [
        ("198.19.10.50",   "198.19.12.8"),         # outbound
        ("198.19.12.8",     "198.19.11.10"),      # inbound
        ("198.19.10.50",   "198.19.11.10"),      # internal
        ("198.19.13.4",     "198.19.14.8"),          # unknown
    ]

    for src, dst in cases:
        r = detect_direction(src, dst, _dm)
        print(f"  {src:18} → {dst:18}  [{r.direction.upper():10}]  {r.notes[0] if r.notes else ''}")
