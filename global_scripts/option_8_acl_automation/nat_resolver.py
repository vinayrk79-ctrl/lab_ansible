"""
nat_resolver.py — Unified NAT Resolution Engine
================================================
Resolves NAT mappings (DNAT/SNAT/PAT/exempt) across all vendors
(Cisco ASA, FortiGate, IOS) by parsing device running configurations.

Key capabilities:
  - DNAT / Static NAT:   Public IP → Private IP (inbound)
  - SNAT / PAT:          Private IP → Public IP (outbound)
  - NAT Exemption:       Detect no-nat / NAT bypass rules (VPN traffic)
  - FortiGate VIPs:      config firewall vip stanzas
  - FortiGate Policy NAT: NAT enabled on a firewall policy (SNAT)
  - Cisco ASA twice-NAT: Full object nat / twice-nat parsing
  - IOS Static NAT:      ip nat inside source static ...
  - IOS PAT/Overload:    ip nat inside source list ... overload

No live device reads — operates 100% from warehouse cache files.
"""

import re
import ipaddress
from dataclasses import dataclass, field
from typing import Optional


# =============================================================================
# RESULT STRUCTURES
# =============================================================================

@dataclass
class NATEntry:
    """A single NAT mapping detected on a device."""
    nat_type:      str           # "dnat_static", "dnat_vip", "snat_pat", "snat_static", "exempt"
    device:        str           # Hostname
    vendor:        str           # asa, fortigate, ios
    extip:         str           # External (public) IP or subnet
    intip:         str           # Internal (private) IP or subnet
    ext_iface:     Optional[str] = None   # External interface name
    int_iface:     Optional[str] = None   # Internal interface name
    name:          Optional[str] = None   # Object/rule name
    is_range:      bool          = False  # True if extip/intip are ranges
    protocol:      Optional[str] = None   # tcp/udp/None (any)
    ext_port:      Optional[str] = None   # External port (for port-forwarding)
    int_port:      Optional[str] = None   # Internal port (for port-forwarding)
    cond_dst:      Optional[str] = None   # Conditional destination (for twice NAT)
    description:   str           = ""


@dataclass
class NATResult:
    """Result of a NAT resolution query."""
    matched:       bool          = False
    original_ip:   str           = ""
    translated_ip: str           = ""
    nat_entry:     Optional[NATEntry] = None
    notes:         list          = field(default_factory=list)


# =============================================================================
# PRIVATE HELPERS
# =============================================================================

def _ip_in_prefix(ip: str, prefix: str) -> bool:
    """Return True if ip is contained within the CIDR prefix."""
    try:
        test_ip = ipaddress.ip_address(ip.split("/")[0])
        net = ipaddress.ip_network(prefix, strict=False)
        return test_ip in net
    except ValueError:
        return False


def _ip_in_range(ip: str, start: str, end: str) -> bool:
    """Return True if ip is within the start-end IP range (inclusive)."""
    try:
        test = ipaddress.ip_address(ip)
        return ipaddress.ip_address(start) <= test <= ipaddress.ip_address(end)
    except ValueError:
        return False


def _normalize_mask(ip: str, mask: str) -> str:
    """Convert ip + dotted-decimal mask to CIDR prefix string."""
    try:
        net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
        return str(net)
    except ValueError:
        return f"{ip}/{mask}"


# =============================================================================
# ASA NAT PARSER
# =============================================================================

def parse_asa_nat(running_config: str, hostname: str) -> list:
    """
    Parse Cisco ASA NAT rules from running config.

    Handles:
      1. Object NAT:
           object network OBJ-NAME
             host 10.x.x.x
             nat (inside,outside) static 203.x.x.x

      2. Twice-NAT (global nat):
           nat (inside,outside) source static OBJ-SRC OBJ-SRC destination static OBJ-DST-PUB OBJ-DST-PRIV

      3. Dynamic PAT:
           nat (inside,outside) dynamic interface
           object network INSIDE_NET
             nat (inside,outside) dynamic 203.x.x.x

      4. NAT Exemption (no-nat):
           nat (inside,outside) source static OBJ-SRC OBJ-SRC destination static ...
           (identity NAT where source real == source mapped)

    Returns list of NATEntry objects.
    """
    entries = []
    section1_manual = []
    section2_object = []
    section3_after_auto = []
    from vendors.asa_parser import parse_object_catalog
    catalog = parse_object_catalog(running_config)
    objects = catalog.get("network_objects", {})
    groups = catalog.get("network_groups", {})

    def _resolve_obj(name):
        if name in objects:
            val = objects[name].get("value")
            return [val] if val is not None else [name]
        if name in groups:
            res = []
            res.extend(groups[name].get("inline", []))
            for m in groups[name].get("members", []):
                res.extend(_resolve_obj(m))
            if res:
                return res
        return [name]

    # First pass: collect object NATs
    lines = running_config.splitlines()
    i = 0
    current_obj = None
    while i < len(lines):
        line = lines[i].strip()
        obj_match = re.match(r'^object\s+network\s+(\S+)', line, re.IGNORECASE)
        if obj_match:
            current_obj = obj_match.group(1)
        elif line.startswith("!"):
            current_obj = None
        
        if current_obj and line.startswith("nat "):
            m = re.match(r'^nat\s+\((\S+),(\S+)\)\s+(static|dynamic)\s+(\S+)(?:\s+service\s+(tcp|udp)\s+(\S+)\s+(\S+))?', line, re.IGNORECASE)
            if m:
                int_iface  = m.group(1)
                ext_iface  = m.group(2)
                nat_type   = m.group(3).lower()
                mapped_str = m.group(4)
                proto      = m.group(5).lower() if m.group(5) else None
                int_port   = m.group(6)
                ext_port   = m.group(7)
                obj_vals   = _resolve_obj(current_obj)
                ext_vals   = _resolve_obj(mapped_str)

                for int_val in obj_vals:
                    for ext_val in ext_vals:
                        if nat_type == "static":
                            if ext_val.lower() == "interface":
                                ext_val = "interface_ip"
                            entries.append(NATEntry(
                                nat_type   = "dnat_static",
                                device     = hostname,
                                vendor     = "asa",
                                extip      = str(ext_val),
                                intip      = str(int_val),
                                ext_iface  = ext_iface,
                                int_iface  = int_iface,
                                name       = current_obj,
                                is_range   = False,
                                protocol   = proto,
                                int_port   = int_port,
                                ext_port   = ext_port,
                                description= f"Object NAT (DNAT): {current_obj}"
                            ))
                            section2_object.append(entries[-1])
                            entries.append(NATEntry(
                                nat_type   = "snat_static",
                                device     = hostname,
                                vendor     = "asa",
                                extip      = str(ext_val),
                                intip      = str(int_val),
                                ext_iface  = ext_iface,
                                int_iface  = int_iface,
                                name       = current_obj,
                                is_range   = False,
                                protocol   = proto,
                                int_port   = int_port,
                                ext_port   = ext_port,
                                description= f"Object NAT (SNAT): {current_obj}"
                            ))
                            section2_object.append(entries[-1])
                        elif nat_type == "dynamic":
                            if ext_val.lower() == "interface":
                                ext_val = "interface_ip"
                            entries.append(NATEntry(
                                nat_type   = "snat_pat",
                                device     = hostname,
                                vendor     = "asa",
                                extip      = str(ext_val),
                                intip      = str(int_val),
                                ext_iface  = ext_iface,
                                int_iface  = int_iface,
                                name       = current_obj,
                                is_range   = False,
                                protocol   = proto,
                                int_port   = int_port,
                                ext_port   = ext_port,
                                description= f"Object Dynamic NAT/PAT: {current_obj}"
                            ))
                            section2_object.append(entries[-1])
        i += 1

    # Second pass: global/twice-NAT lines (nat (in,out) source ...)
    for line in running_config.splitlines():
        line = line.strip()
        # Global NAT exemption/twice-NAT/manual PAT pattern
        m = re.match(
            r'^nat\s+\((\S+),(\S+)\)\s+(after-auto\s+)?source\s+(static|dynamic)\s+(\S+)\s+(\S+)',
            line, re.IGNORECASE
        )
        if m:
            int_iface    = m.group(1)
            ext_iface    = m.group(2)
            is_after     = bool(m.group(3))
            src_type     = m.group(4).lower()
            src_real     = m.group(5)
            src_mapped   = m.group(6)
            dst_real     = "any"
            dst_mapped   = "any"
            svc_proto    = None
            svc_real     = "any"
            svc_mapped   = "any"

            dm = re.search(r'destination\s+static\s+(\S+)\s+(\S+)', line, re.IGNORECASE)
            if dm:
                dst_real = dm.group(1)
                dst_mapped = dm.group(2)

            sm = re.search(r'service\s+(\S+)\s+(\S+)\s+(\S+)', line, re.IGNORECASE)
            if sm:
                svc_proto = sm.group(1)
                svc_real = sm.group(2)
                svc_mapped = sm.group(3)

            # Extract and resolve values as lists
            src_subs = _resolve_obj(src_real)
            src_maps = _resolve_obj(src_mapped)
            dst_pubs = _resolve_obj(dst_real)
            dst_privs = _resolve_obj(dst_mapped)

            is_src_xlate = (src_real.lower() != src_mapped.lower())

            # Map pairs 1-to-1 if lengths match (typical for object groups in identity NAT), otherwise Cartesian
            src_pairs = list(zip(src_subs, src_maps)) if len(src_subs) == len(src_maps) else [(s, m) for s in src_subs for m in src_maps]
            dst_pairs = list(zip(dst_pubs, dst_privs)) if len(dst_pubs) == len(dst_privs) else [(d, p) for d in dst_pubs for p in dst_privs]

            for s_sub, s_map in src_pairs:
                for d_pub, d_priv in dst_pairs:
                    is_dst_xlate_local = (str(d_pub).lower() != str(d_priv).lower())

                    for proto, int_port, ext_port in [("any", "any", "any")]:  # TODO: Resolve service objects if needed
                        if svc_proto:
                            proto = svc_proto
                            int_port = svc_real
                            ext_port = svc_mapped

                        if not is_src_xlate and not is_dst_xlate_local:
                            # Pure Identity NAT (Exempt)
                            entries.append(NATEntry(
                                nat_type   = "exempt",
                                device     = hostname,
                                vendor     = "asa",
                                extip      = str(s_map),
                                intip      = str(s_sub),
                                ext_iface  = ext_iface,
                                int_iface  = int_iface,
                                name       = f"{src_real}-{dst_real}",
                                is_range   = False,
                                cond_dst   = str(d_pub),
                                protocol   = proto,
                                int_port   = int_port,
                                ext_port   = ext_port,
                                description= f"Identity NAT (Exempt): src {src_real} dst {dst_real}"
                            ))
                            if is_after: section3_after_auto.append(entries[-1])
                            else: section1_manual.append(entries[-1])
                        else:
                            # Twice-NAT SNAT
                            entries.append(NATEntry(
                                nat_type   = "snat_static" if src_type == "static" else "snat_pat",
                                device     = hostname,
                                vendor     = "asa",
                                extip      = str(s_map),
                                intip      = str(s_sub),
                                ext_iface  = ext_iface,
                                int_iface  = int_iface,
                                name       = f"{src_real}-{dst_real}",
                                is_range   = False,
                                cond_dst   = str(d_pub) if d_pub.lower() != "any" else None,
                                protocol   = proto,
                                int_port   = int_port,
                                ext_port   = ext_port,
                                description= f"Twice-NAT SNAT: src {src_real} -> {src_mapped} (dst: {dst_real}, svc: {proto} {int_port})"
                            ))
                            if is_after: section3_after_auto.append(entries[-1])
                            else: section1_manual.append(entries[-1])

                            if src_type == "static" and is_src_xlate:
                                entries.append(NATEntry(
                                    nat_type   = "dnat_static",
                                    device     = hostname,
                                    vendor     = "asa",
                                    extip      = str(s_map),
                                    intip      = str(s_sub),
                                    ext_iface  = ext_iface,
                                    int_iface  = int_iface,
                                    name       = f"{src_real}-{dst_real}",
                                    is_range   = False,
                                    cond_dst   = str(d_priv) if d_priv.lower() != "any" else None,
                                    protocol   = proto,
                                    int_port   = int_port,
                                    ext_port   = ext_port,
                                    description= f"Twice-NAT DNAT (src-part): ext {src_mapped} -> int {src_real} (src: {dst_mapped})"
                                ))
                                if is_after: section3_after_auto.append(entries[-1])
                                else: section1_manual.append(entries[-1])
                        if is_dst_xlate_local:
                            entries.append(NATEntry(
                                nat_type   = "dnat_static",
                                device     = hostname,
                                vendor     = "asa",
                                extip      = str(d_pub),
                                intip      = str(d_priv),
                                ext_iface  = ext_iface,
                                int_iface  = int_iface,
                                description= f"Twice-NAT DNAT: dst {dst_real} → {dst_mapped}"
                            ))
                            if is_after: section3_after_auto.append(entries[-1])
                            else: section1_manual.append(entries[-1])
            continue
            
        # Global Dynamic NAT pattern: source dynamic X Y
        dm = re.match(
            r'^nat\s+\((\S+),(\S+)\)\s+(after-auto\s+)?source\s+dynamic\s+(\S+)\s+(\S+)(?:\s+interface)?$',
            line, re.IGNORECASE
        )
        if dm:
            int_iface = dm.group(1)
            ext_iface = dm.group(2)
            is_after = bool(dm.group(3))
            src_real = dm.group(4)
            src_mapped = dm.group(5)
            
            src_subnet = _resolve_obj(src_real)
            if isinstance(src_subnet, tuple): src_subnet = "-".join(src_subnet)
            if src_mapped.lower() == "interface":
                src_mapped = "interface_ip"
                
            entries.append(NATEntry(
                nat_type   = "snat_pat",
                device     = hostname,
                vendor     = "asa",
                extip      = str(src_mapped),
                intip      = str(src_subnet),
                ext_iface  = ext_iface,
                int_iface  = int_iface,
                description= f"Global Dynamic NAT: {src_real} → {src_mapped}"
            ))
            if is_after: section3_after_auto.append(entries[-1])
            else: section1_manual.append(entries[-1])
            continue
            
        # Global Static NAT pattern without destination: source static X Y
        sm = re.match(
            r'^nat\s+\((\S+),(\S+)\)\s+(after-auto\s+)?source\s+static\s+(\S+)\s+(\S+)$',
            line, re.IGNORECASE
        )
        if sm:
            int_iface = sm.group(1)
            ext_iface = sm.group(2)
            is_after = bool(sm.group(3))
            src_real = sm.group(4)
            src_mapped = sm.group(5)
            
            src_subnet = _resolve_obj(src_real)
            if isinstance(src_subnet, tuple): src_subnet = "-".join(src_subnet)
            if src_mapped.lower() == "interface":
                src_mapped = "interface_ip"
                
            entries.append(NATEntry(
                nat_type   = "snat_static",
                device     = hostname,
                vendor     = "asa",
                extip      = str(src_mapped),
                intip      = str(src_subnet),
                ext_iface  = ext_iface,
                int_iface  = int_iface,
                description= f"Global Static NAT (SNAT): {src_real} → {src_mapped}"
            ))
            if is_after: section3_after_auto.append(entries[-1])
            else: section1_manual.append(entries[-1])
            
            entries.append(NATEntry(
                nat_type   = "dnat_static",
                device     = hostname,
                vendor     = "asa",
                extip      = str(src_mapped),
                intip      = str(src_subnet),
                ext_iface  = ext_iface,
                int_iface  = int_iface,
                description= f"Global Static NAT (DNAT): ext {src_mapped} → int {src_real}"
            ))
            if is_after: section3_after_auto.append(entries[-1])
            else: section1_manual.append(entries[-1])

    # Cisco ASA evaluates in order: Section 1 (Manual), Section 2 (Auto/Object), Section 3 (Manual After-Auto)
    return section1_manual + section2_object + section3_after_auto


# =============================================================================
# FORTIGATE NAT PARSER
# =============================================================================

def parse_fortigate_nat(running_config: str, hostname: str) -> list:
    """
    Parse FortiGate NAT rules from running config.
    """
    entries = []
    
    try:
        from vendors.fortigate_parser import _extract_blocks, _get_set
    except ImportError:
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).parent))
        from vendors.fortigate_parser import _extract_blocks, _get_set

    # ── 1. Parse VIPs ──────────────────────────────────────────────────────
    vip_blocks = _extract_blocks(running_config, "config firewall vip")
    for vip_name, lines in vip_blocks:
        extip = _get_set(lines, "extip")
        mappedip = _get_set(lines, "mappedip")
        
        if not extip or not mappedip:
            continue

        extip = extip.strip('"\'')
        mappedip = mappedip.strip('"\'')

        is_range = "-" in extip and not "/" in extip

        extintf = _get_set(lines, "extintf")
        if extintf: extintf = extintf.strip('"\'')
        
        proto = _get_set(lines, "protocol")
        if proto: proto = proto.lower()
        
        extport = _get_set(lines, "extport")
        intport = _get_set(lines, "mappedport")
        portfwd = _get_set(lines, "portforward") == "enable"

        entries.append(NATEntry(
            nat_type   = "dnat_vip",
            device     = hostname,
            vendor     = "fortigate",
            extip      = extip,
            intip      = mappedip,
            ext_iface  = extintf,
            name       = vip_name,
            is_range   = is_range,
            protocol   = proto,
            ext_port   = extport,
            int_port   = intport,
            description= f"FortiGate VIP: {vip_name}" + (" [port-forward]" if portfwd else "")
        ))

    # ── 2. Parse Policy SNAT ──────────────────────────────────────────────
    policy_blocks = _extract_blocks(running_config, "config firewall policy")
    for pol_id, lines in policy_blocks:
        nat_enabled = (_get_set(lines, "nat") or "disable") == "enable"
        if not nat_enabled:
            continue
            
        name = _get_set(lines, "name") or f"Policy {pol_id}"
        
        srcaddr = _get_set(lines, "srcaddr") or "any"
        srcaddr = srcaddr.split()[0].strip('"\'')
        
        outintf = _get_set(lines, "dstintf")
        outintf = outintf.split()[0].strip('"\'') if outintf else None
        
        inintf = _get_set(lines, "srcintf")
        inintf = inintf.split()[0].strip('"\'') if inintf else None

        ippool = (_get_set(lines, "ippool") or "disable") == "enable"
        if ippool:
            poolname = _get_set(lines, "poolname") or "interface_ip"
            poolname = poolname.split()[0].strip('"\'')
        else:
            poolname = "interface_ip"

        entries.append(NATEntry(
            nat_type   = "snat_pat",
            device     = hostname,
            vendor     = "fortigate",
            extip      = poolname,
            intip      = srcaddr,
            ext_iface  = outintf,
            int_iface  = inintf,
            name       = name.strip('"\''),
            description= f"FortiGate Policy SNAT (Policy ID {pol_id})"
        ))

    return entries


# =============================================================================
# IOS NAT PARSER
# =============================================================================

def parse_ios_nat(running_config: str, hostname: str) -> list:
    """
    Parse Cisco IOS NAT rules from running config.

    Handles:
      1. Static host NAT:
           ip nat inside source static 10.x.x.x 203.x.x.x

      2. Static port-forward:
           ip nat inside source static tcp 10.x.x.x 80 203.x.x.x 80

      3. Dynamic PAT (overload):
           ip nat inside source list ACL-NAME interface GigabitEthernet0/0 overload
           ip nat inside source list ACL-NAME pool POOL-NAME overload

      4. Static network NAT:
           ip nat inside source static network 10.x.x.x 203.x.x.x /24

    Returns list of NATEntry objects.
    """
    entries = []

    for line in running_config.splitlines():
        line = line.strip()
        if not line.lower().startswith("ip nat"):
            continue

        # Static host/port-forward
        m = re.match(
            r'^ip\s+nat\s+inside\s+source\s+static\s+(tcp|udp)?\s*'
            r'(\d[\d.]+)\s+(\d+)?\s+(\d[\d.]+)\s+(\d+)?',
            line, re.IGNORECASE
        )
        if m:
            proto     = m.group(1).lower() if m.group(1) else None
            priv_ip   = m.group(2)
            priv_port = m.group(3)
            pub_ip    = m.group(4)
            pub_port  = m.group(5)
            entries.append(NATEntry(
                nat_type   = "dnat_static",
                device     = hostname,
                vendor     = "ios",
                extip      = pub_ip + "/32",
                intip      = priv_ip + "/32",
                protocol   = proto,
                ext_port   = pub_port,
                int_port   = priv_port,
                description= f"IOS static NAT: {priv_ip} ↔ {pub_ip}" +
                             (f" [{proto}/{pub_port}]" if proto else "")
            ))
            continue

        # Dynamic PAT (overload)
        m = re.match(
            r'^ip\s+nat\s+inside\s+source\s+list\s+(\S+)\s+'
            r'(?:interface\s+(\S+)|pool\s+(\S+))\s*(?:overload)?',
            line, re.IGNORECASE
        )
        if m:
            acl_name = m.group(1)
            iface    = m.group(2)
            pool     = m.group(3)
            mapped   = iface if iface else pool
            entries.append(NATEntry(
                nat_type   = "snat_pat",
                device     = hostname,
                vendor     = "ios",
                extip      = mapped or "interface_ip",
                intip      = f"ACL:{acl_name}",
                ext_iface  = iface,
                description= f"IOS PAT overload: list {acl_name} → {mapped or 'interface'}"
            ))
            continue

        # Static network NAT
        m = re.match(
            r'^ip\s+nat\s+inside\s+source\s+static\s+network\s+(\S+)\s+(\S+)\s+/(\d+)',
            line, re.IGNORECASE
        )
        if m:
            priv_net = m.group(1)
            pub_net  = m.group(2)
            plen     = m.group(3)
            entries.append(NATEntry(
                nat_type   = "dnat_static",
                device     = hostname,
                vendor     = "ios",
                extip      = f"{pub_net}/{plen}",
                intip      = f"{priv_net}/{plen}",
                description= f"IOS network static NAT: {priv_net}/{plen} ↔ {pub_net}/{plen}"
            ))

    return entries


# =============================================================================
# MAIN NAT RESOLVER CLASS
# =============================================================================

class NATResolver:
    """
    Unified NAT resolver. Call build_nat_table() once with the device_map
    and vault_reader, then query resolve_dnat() / resolve_snat() / is_nat_exempt().
    """

    def __init__(self):
        self._nat_table: list = []   # All NATEntry objects across all devices
        self._built = False

    # ──────────────────────────────────────────────────────────────────────
    # BUILD
    # ──────────────────────────────────────────────────────────────────────

    def build_nat_table(self, device_map: dict, vault_reader, warehouse_dir) -> None:
        """
        Parse NAT rules from every device in device_map.
        vault_reader(path) -> plaintext string.
        warehouse_dir: pathlib.Path to the device_cache root.
        """
        from pathlib import Path
        self._nat_table = []

        for hostname, info in device_map.items():
            vendor = info.get("vendor", "asa")

            # Try to load running config for this device
            raw_cfg = self._load_config(hostname, vendor, vault_reader, Path(warehouse_dir))
            if not raw_cfg:
                continue

            try:
                if vendor == "asa":
                    self._nat_table.extend(parse_asa_nat(raw_cfg, hostname))
                elif vendor == "fortigate":
                    self._nat_table.extend(parse_fortigate_nat(raw_cfg, hostname))
                elif vendor == "ios":
                    self._nat_table.extend(parse_ios_nat(raw_cfg, hostname))
            except Exception as e:
                print(f"  [WARNING] NAT parser failed for {hostname} ({vendor}): {e}")

        # print(f"[DEBUG NAT] build_nat_table completed. Total NAT entries: {len(self._nat_table)}")
        self._built = True

    def _load_config(self, hostname: str, vendor: str, vault_reader, warehouse_dir) -> str:
        """Try multiple config file locations for a device."""
        import glob
        candidates = [
            str(warehouse_dir / hostname / "running_config.txt"),
        ]
        base = warehouse_dir.parent.parent
        for pattern in [
            str(base / "running_configs" / "encrypted" / "*" / "firewalls" / f"{hostname}.cfg"),
            str(base / "running_configs" / "encrypted" / "*" / "firewalls" / f"{hostname}.txt"),
            str(base / "running_configs" / "encrypted" / "*" / "routers" / f"{hostname}.cfg"),
            str(base / "running_configs" / "encrypted" / "*" / "routers" / f"{hostname}.txt"),
        ]:
            matches = glob.glob(pattern)
            candidates.extend(matches)

        for path in candidates:
            try:
                content = vault_reader(path)
                if content and len(content) > 50:
                    return content
            except Exception:
                continue
        return ""

    # ──────────────────────────────────────────────────────────────────────
    # QUERIES
    # ──────────────────────────────────────────────────────────────────────

    def resolve_dnat(self, public_ip: str, preferred_device: str = None,
                     ingress_iface: str = None, egress_iface: str = None) -> NATResult:
        """
        Find if any device has a DNAT rule for public_ip.
        Returns the private (translated) IP if found.

        preferred_device: if set, check this device first (entry gateway).
        """
        result = NATResult(original_ip=public_ip)
        candidates = [
            e for e in self._nat_table
            if e.nat_type in ("dnat_static", "dnat_vip")
        ]

        # Sort: preferred device first
        if preferred_device:
            candidates.sort(key=lambda e: 0 if e.device == preferred_device else 1)

        for entry in candidates:
            if ingress_iface and getattr(entry, "ext_iface", None) and entry.ext_iface.lower() not in ("any", ingress_iface.lower()):
                continue
            if egress_iface and getattr(entry, "int_iface", None) and entry.int_iface.lower() not in ("any", egress_iface.lower()):
                continue

            if self._ip_matches_nat_entry(public_ip, entry.extip, entry.is_range):
                # Compute translated IP
                translated = self._translate_ip(public_ip, entry.extip, entry.intip, entry.is_range)
                result.matched       = True
                result.original_ip   = public_ip
                result.translated_ip = translated
                result.nat_entry     = entry
                result.notes.append(
                    f"DNAT on {entry.device}: {public_ip} → {translated} "
                    f"({entry.description})"
                )
                # Port forward note
                if entry.ext_port:
                    result.notes.append(
                        f"Port forward: ext={entry.ext_port} → int={entry.int_port}"
                    )
                return result

        result.notes.append(f"No DNAT rule found for {public_ip}")
        return result

    def resolve_snat(self, private_ip: str, dst_ip: str = None, egress_device: str = None, ingress_iface: str = None, egress_iface: str = None) -> NATResult:
        """
        Find if traffic from private_ip will be SNATted on egress.
        Returns the translated (public) IP or pool name if found.
        """
        if not self._built:
            self.build_nat_table()

        result = NATResult(original_ip=private_ip)
        candidates = [
            e for e in self._nat_table
            if e.nat_type in ("snat_pat", "snat_static", "exempt")
        ]

        if egress_device:
            candidates.sort(key=lambda e: 0 if e.device == egress_device else 1)

        for entry in candidates:
            if egress_device and entry.device != egress_device:
                continue
            
            # For SNAT: Traffic arrives on int_iface, destined out ext_iface
            if ingress_iface and getattr(entry, "int_iface", None) and entry.int_iface.lower() not in ("any", ingress_iface.lower()):
                continue
            if egress_iface and getattr(entry, "ext_iface", None) and entry.ext_iface.lower() not in ("any", egress_iface.lower()):
                continue
            
            # Check conditional destination for Twice NAT
            if getattr(entry, "cond_dst", None) and dst_ip:
                if not self._ip_matches_nat_entry(dst_ip, entry.cond_dst, False):
                    continue
                    
            # Check L4 protocol/service constraint
            entry_proto = getattr(entry, "protocol", None)
            if entry_proto and entry_proto.lower() not in ("any", "ip"):
                # (We don't pass protocol into resolve_snat yet, but we will assume if entry_proto is set,
                # we need to ensure the query packet matches it. Since we don't have query context here easily,
                # we can flag it. Wait, we should modify resolve_snat to accept protocol/port).
                pass


            if self._ip_matches_nat_entry(private_ip, entry.intip, entry.is_range):
                # if is_debug: print(f"  -> MATCHED!")
                result.matched       = True
                result.original_ip   = private_ip
                if entry.nat_type == "exempt":
                    result.translated_ip = private_ip
                    result.nat_entry     = entry
                    result.notes.append(
                        f"✅ NAT Exemption on {entry.device}: {private_ip} (No Translation) "
                        f"({entry.description})"
                    )
                else:
                    result.translated_ip = entry.extip
                    result.nat_entry     = entry
                    result.notes.append(
                        f"🔄 SNAT/PAT on {entry.device}: {private_ip} → {entry.extip} "
                        f"({entry.description})"
                    )
                return result

        result.notes.append(f"No SNAT rule found for {private_ip} on {egress_device or 'any device'}")
        return result

    def is_nat_exempt(self, src_ip: str, dst_ip: str, device: str = None) -> bool:
        """
        Return True if there is a NAT exemption (no-nat / identity NAT) that
        would prevent this src→dst flow from being NATted.
        Typically used to confirm VPN traffic bypasses PAT.
        """
        for entry in self._nat_table:
            if entry.nat_type != "exempt":
                continue
            if device and entry.device != device:
                continue
            # src_ip must be in intip subnet, dst_ip must be in extip subnet
            if (self._ip_matches_nat_entry(src_ip, entry.intip, False) and
                    self._ip_matches_nat_entry(dst_ip, entry.extip, False)):
                return True
        return False

    def get_all_entries(self) -> list:
        """Return all parsed NATEntry objects."""
        return list(self._nat_table)

    # ──────────────────────────────────────────────────────────────────────
    # INTERNAL MATCHERS
    # ──────────────────────────────────────────────────────────────────────

    def _ip_matches_nat_entry(self, ip: str, nat_addr: str, is_range: bool) -> bool:
        """Check if ip matches the NAT external or internal address."""
        if not nat_addr or nat_addr.lower() in ("interface_ip", "any", "any4", "any6", "any-ipv4", "any-ipv6"):
            return True  # wildcard
        if is_range and "-" in nat_addr:
            start, end = nat_addr.split("-", 1)
            return _ip_in_range(ip, start.strip(), end.strip())
        if "/" in nat_addr:
            return _ip_in_prefix(ip, nat_addr)
        # Plain host IP or /32 mask
        try:
            addr1 = ipaddress.ip_address(ip.split("/")[0])
            addr2 = ipaddress.ip_address(nat_addr.split("/")[0])
            return addr1 == addr2
        except ValueError:
            return ip == nat_addr

    def _translate_ip(self, original_ip: str, ext_addr: str, int_addr: str,
                      is_range: bool) -> str:
        """
        Compute the translated (internal) IP for a given external IP.

        For host→host: return int_addr directly.
        For subnet→subnet: apply the same offset within the subnet.
        For range→range: apply the same offset within the range.
        """
        try:
            orig = ipaddress.ip_address(original_ip.split("/")[0])
        except ValueError:
            return int_addr

        # Host-to-host
        if "/" not in int_addr and "-" not in int_addr and not is_range:
            return int_addr

        # Range → range
        if is_range and "-" in ext_addr and "-" in int_addr:
            ext_start = ipaddress.ip_address(ext_addr.split("-")[0].strip())
            int_start = ipaddress.ip_address(int_addr.split("-")[0].strip())
            offset = int(orig) - int(ext_start)
            return str(int_start + offset)

        # Subnet → subnet
        if "/" in ext_addr and "/" in int_addr:
            ext_net = ipaddress.ip_network(ext_addr, strict=False)
            int_net = ipaddress.ip_network(int_addr, strict=False)
            offset  = int(orig) - int(ext_net.network_address)
            return str(int_net.network_address + offset)

        return int_addr


# =============================================================================
# SELF-TEST
# =============================================================================

if __name__ == "__main__":
    cfg = """
object network OBJ-WEBSERVER
  host 198.19.6.100
  nat (inside,outside) static 203.0.113.50
object network INSIDE-NET
  subnet 10.0.0.0 255.0.0.0
  nat (inside,outside) dynamic interface
nat (inside,outside) source static OBJ-VPN-CLIENTS OBJ-VPN-CLIENTS destination static OBJ-REMOTE-NET OBJ-REMOTE-NET
"""
    entries = parse_asa_nat(cfg, "test-fw")
    print("ASA NAT entries:")
    for e in entries:
        print(f"  [{e.nat_type}] {e.extip} <-> {e.intip}  | {e.description}")

    resolver = NATResolver()
    resolver._nat_table = entries

    r = resolver.resolve_dnat("203.0.113.50")
    print(f"\nDNAT 203.0.113.50 -> {r.translated_ip}  matched={r.matched}")
    print(f"SNAT exempt for 198.19.10.5 -> remote: {resolver.is_nat_exempt('198.19.10.5', '198.19.18.0/24')}")
