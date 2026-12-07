import re
import json


def parse_device_identity(text, configuration=False):
    """Extract only explicit device identity, never backup headers or filenames.

    Multiple distinct names are ambiguous (for example a multi-context capture).
    Configured names describe the saved configuration, not current reachability.
    """
    names, domains = [], []
    if configuration:
        names.extend(re.findall(r'(?m)^\s*(?:hostname|switchname)\s+([^\s;]+)\s*$', text))
        domains.extend(re.findall(r'(?m)^\s*ip domain(?:-name| name)\s+([^\s;]+)\s*$', text))
        # A hostname inside an HA member or VDOM is not the global device name.
        for block in re.findall(r'(?ms)^\s*config system global\s*\n(.*?)^\s*end\s*$', text):
            names.extend(re.findall(r'(?m)^\s*set hostname\s+"?([^"\s]+)"?\s*$', block))
        from lab_cfg_parsers import _junos_lines
        for line in _junos_lines(text):
            m = re.fullmatch(r'set system (host-name|domain-name)\s+"?([^"\s;]+)"?', line)
            if m:
                (names if m[1] == 'host-name' else domains).append(m[2])
    else:
        names.extend(re.findall(r'(?mi)^\s*(?:Hostname|Host name|System Name)\s*:\s*(\S+)\s*$', text))
        names.extend(re.findall(r'(?m)^([\w.-]+) uptime is ', text))
    valid = lambda values: sorted({v.strip('"') for v in values if re.fullmatch(r'[\w.-]+', v.strip('"'))})
    names, domains = valid(names), valid(domains)
    name = names[0] if len(names) == 1 else ''
    fqdn = name if '.' in name else f'{name}.{domains[0]}' if name and len(domains) == 1 else ''
    return {'hostname': name, 'fqdn': fqdn, 'ambiguous': len(names) > 1}

def parse_inventory_output(raw_text, meta_json=None, override_hostname=None):
    """Parses raw CLI output into a dictionary of 7 key fields."""
    vendor_meta = ""
    hostname = override_hostname if override_hostname else "Unknown"
    
    if meta_json:
        try:
            meta = json.loads(meta_json)
            vendor_meta = meta.get('vendor', '').lower()
            hostname = meta.get('hostname', 'Unknown')
        except:
            pass

    # Default values
    result = {
        "Hostname": hostname,
        "Device Type": "Unknown",
        "Manufacturer": vendor_meta.capitalize() if vendor_meta else "Unknown",
        "Model": "Unknown",
        "Operating System": "Unknown",
        "Vendor": "LAB",
        "Owned by": "LAB",
        "Serial number": "Unknown"
    }
    
    # EDGE logic
    is_edge = False
    if re.match(r'^P[A-Z]{3,4}\d+$', hostname, re.IGNORECASE) or 'edge' in hostname.lower():
        is_edge = True
        
    if is_edge:
        result["Vendor"] = "EDGE"
        result["Owned by"] = "EDGE"

    if not raw_text or not raw_text.strip():
        return result

    raw_text = raw_text.strip()
    identity = parse_device_identity(raw_text)
    if identity['hostname']:
        result.update({'Hostname': identity['hostname'], 'Hostname source': 'captured device output',
                       'FQDN': identity['fqdn']})

    # Determine manufacturer / parsing block
    if vendor_meta in ['cisco', 'ios', 'nxos', 'asa'] or 'Cisco' in raw_text:
        result["Manufacturer"] = "Cisco"
        
        # OS Version
        os_match = re.search(r'(?:Cisco IOS Software|Cisco Adaptive Security Appliance Software).*?Version\s+([\w\.\-\(\)]+)', raw_text, re.IGNORECASE)
        if not os_match:
            os_match = re.search(r'NXOS:\s*version\s*([\w\.\-\(\)]+)', raw_text, re.IGNORECASE)
        if not os_match:
            os_match = re.search(r'System version:\s*([\w\.\-\(\)]+)', raw_text, re.IGNORECASE)
        if os_match: result["Operating System"] = os_match.group(1).strip()
        
        # Serial Number
        sn_match = re.search(r'(?:Processor board ID|Serial Number:?)\s*([\w]+)', raw_text, re.IGNORECASE)
        if sn_match: result["Serial number"] = sn_match.group(1).strip()

        # Model
        model_match = re.search(r'Hardware:\s*([\w\-]+)', raw_text, re.IGNORECASE)
        if not model_match:
            model_match = re.search(r'Hardware\s*\n\s*cisco\s+(.*?Chassis)', raw_text, re.IGNORECASE)
        if not model_match:
            model_match = re.search(r'cisco\s+([\w\-]+).+processor', raw_text, re.IGNORECASE)
        if not model_match:
            model_match = re.search(r'Cisco\s+([A-Za-z0-9\-\/]+)\s+\(revision', raw_text, re.IGNORECASE)
        if not model_match:
            model_match = re.search(r'Cisco\s+(CISCO[A-Za-z0-9\-\/]+|C[0-9]{4}[A-Za-z0-9\-\/]+|ASA[A-Za-z0-9\-\/]+)', raw_text, re.IGNORECASE)
        if model_match: result["Model"] = model_match.group(1).strip()
        
        # Infer Device Type
        if 'asa' in str(result["Operating System"]).lower() or 'Adaptive Security' in raw_text:
            result["Device Type"] = "Firewall"
        elif 'nxos' in str(result["Operating System"]).lower() or 'Nexus' in str(result["Model"]):
            result["Device Type"] = "Switch"
        elif 'C9' in str(result["Model"]) or 'Catalyst' in raw_text:
            result["Device Type"] = "Switch"
        else:
            result["Device Type"] = "Router"

    elif vendor_meta in ['fortinet', 'fortios'] or 'FortiOS' in raw_text or 'get system status' in raw_text.lower():
        result["Manufacturer"] = "Fortinet"
        result["Device Type"] = "Firewall"
        
        os_match = re.search(r'Version:\s*FortiGate-[^\s]+\s+(v[\d\.]+)', raw_text)
        if os_match: result["Operating System"] = os_match.group(1).strip()
        
        sn_match = re.search(r'Serial-Number:\s*(.+)', raw_text)
        if sn_match: result["Serial number"] = sn_match.group(1).strip()
        
        model_match = re.search(r'Version:\s*(FortiGate-[^\s\,]+)', raw_text)
        if model_match: result["Model"] = model_match.group(1).strip()

    elif vendor_meta in ['juniper', 'junos'] or 'Junos:' in raw_text:
        result["Manufacturer"] = "Juniper"
        result["Device Type"] = "Firewall"
        
        os_match = re.search(r'Junos:?\s+([\w\.\-]+)', raw_text)
        if os_match: result["Operating System"] = os_match.group(1).strip()

        model_match = re.search(r'Model:\s*(.+)', raw_text)
        if model_match: result["Model"] = model_match.group(1).strip()

        # Check for multiple nodes in a chassis cluster
        chassis_matches = re.findall(r'^Chassis\s+.*?([A-Za-z0-9]{10,16})\s+(SRX[A-Za-z0-9\-]+)', raw_text, re.MULTILINE)
        
        if len(chassis_matches) > 1:
            results_list = []
            for i, (sn, model) in enumerate(chassis_matches):
                node_result = result.copy()
                node_result["Serial number"] = sn.strip()
                node_result["Model"] = model.strip()
                results_list.append(node_result)
            return results_list
        else:
            sn_match = re.search(r'Serial (?:ID|Number):\s*([\w]+)', raw_text)
            if not sn_match:
                sn_match = re.search(r'Chassis\s+[\w\s\-]+\s+([a-zA-Z0-9]{8,16})', raw_text)
            if sn_match: result["Serial number"] = sn_match.group(1).strip()

    elif vendor_meta == 'dellos10' or 'Dell' in raw_text or 'OS10' in raw_text:
        result["Manufacturer"] = "Dell"
        result["Device Type"] = "Switch"
        
        # Parse show inventory
        # Product : S4128T-ON
        model_match = re.search(r'Product\s*:\s*([\w\-]+)', raw_text, re.IGNORECASE)
        if not model_match:
            model_match = re.search(r'System Type\s*:\s*([\w\-]+)', raw_text, re.IGNORECASE)
        if model_match:
            result["Model"] = model_match.group(1).strip()
        else:
            result["Model"] = "PowerSwitch OS10"
            
        # Parse show version OS
        os_match = re.search(r'OS Version\s*:\s*([\w\.\-\(\)]+)', raw_text, re.IGNORECASE)
        if not os_match:
            os_match = re.search(r'Application Software Version:\s*([\w\.\-\(\)]+)', raw_text, re.IGNORECASE)
        if not os_match:
            # Fallback to show inventory OS
            os_match = re.search(r'Software version\s*:\s*([\w\.\-\(\)]+)', raw_text, re.IGNORECASE)
        if os_match: result["Operating System"] = os_match.group(1).strip()

        # Parse Serial Number
        # 1) Try standard "Service Tag : "
        sn_match = re.search(r'Service Tag\s*:\s*([\w]+)', raw_text, re.IGNORECASE)
        if not sn_match:
            # 2) Try extracting from table
            # * 1  S4128T-ON                094J8H       A04  TW-094J8H-DNT00-98M-6882  8ZZ0PK2  195 893 945 30
            # Svc Tag is the 6th token or similar. Let's just find a 7-character alphanumeric token in that line
            if result["Model"] and result["Model"] != "PowerSwitch OS10":
                lines = raw_text.split('\n')
                for line in lines:
                    if line.strip().startswith('*') and result["Model"] in line:
                        tokens = line.split()
                        # Svc tag is usually the second to last token, e.g. 8ZZ0PK2
                        for t in reversed(tokens):
                            if len(t) == 7 and t.isalnum():
                                sn_match = t
                                break
                        if sn_match:
                            break
        if isinstance(sn_match, str):
            result["Serial number"] = sn_match
        elif sn_match: 
            result["Serial number"] = sn_match.group(1).strip()

    return result
