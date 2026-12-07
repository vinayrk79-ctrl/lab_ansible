import os
import re
import ipaddress
import glob
import sys
from collections import defaultdict
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared_utils'))
from lab_vault_helper import read_vault_file

# ANSI Colors
CY = '\033[0;36m'
GR = '\033[0;32m'
YL = '\033[1;33m'
MG = '\033[0;35m'
RD = '\033[0;31m'
WH = '\033[1;37m'
BD = '\033[1m'
NC = '\033[0m'
GY = '\033[90m'
DM = '\033[2m'

import lab_config
import os
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

CACHE_BASE = lab_config.get_path('legacy_cache', f"{REPO_ROOT}/backups/device_cache")
EDGE_BASE = lab_config.get_path('edge_cache', f"{REPO_ROOT}/backups/edge_backups")

class Node:
    def __init__(self, name, ntype):
        self.name = name
        self.ntype = ntype # 'FIREWALL', 'EDGE_ROUTER', 'VRF', 'SWITCH', 'ROUTER'
        self.interfaces = [] # list of ipaddress.IPv4Interface
        self.bgp_peers = []  # list of IPs
        self.hsrp_vips = []  # list of IPs
        self.vrfs = []       # list of VRF names

class TopologyGraph:
    def __init__(self):
        self.nodes = {}
        
    def add_node(self, node):
        self.nodes[node.name] = node

def parse_interfaces(text):
    ifaces = []
    # match IP and mask
    mask_pat = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3})\s+(255\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    cidr_pat = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})')
    for line in text.splitlines():
        for ip, mask in mask_pat.findall(line):
            try:
                ifaces.append(ipaddress.IPv4Interface(f"{ip}/{mask}"))
            except: pass
        for ip, cidr in cidr_pat.findall(line):
            try:
                ifaces.append(ipaddress.IPv4Interface(f"{ip}/{cidr}"))
            except: pass
            
    # Remove obvious invalid like 127.0.0.1
    valid_ifaces = []
    for iface in ifaces:
        if str(iface.ip) != "127.0.0.1" and not str(iface.ip).startswith("169.254"):
            valid_ifaces.append(iface)
            
    return valid_ifaces

def parse_bgp_cache(text):
    # Parses BGP info if saved in the device_cache (like from show ip bgp summary)
    peers = []
    for ln in text.splitlines():
        # Match standard Cisco/Fortinet neighbor IPs
        m = re.search(r'^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+\d', ln)
        if m:
            peers.append(m.group(1))
    return peers

def load_device_cache():
    nodes = {}
    if not os.path.exists(CACHE_BASE): return nodes
    
    for dev_dir in glob.glob(os.path.join(CACHE_BASE, "*")):
        if not os.path.isdir(dev_dir): continue
        hostname = os.path.basename(dev_dir)
        
        # HA filtering: ignore if it ends with -SEC or -B and active node exists
        skip = False
        lower_host = hostname.lower()
        if lower_host.endswith("-sec") or lower_host.endswith("-b"):
            for suffix in ["-sec", "-b", "-SEC", "-B"]:
                if hostname.endswith(suffix):
                    pri = hostname[:-len(suffix)]
                    # Check if primary exists and has -a or -A or just base
                    if os.path.exists(os.path.join(CACHE_BASE, pri)):
                        skip = True
                    elif os.path.exists(os.path.join(CACHE_BASE, pri + "-A")):
                        skip = True
                    elif os.path.exists(os.path.join(CACHE_BASE, pri + "-a")):
                        skip = True
        if skip: continue
        
        ntype = 'SWITCH'
        if 'FW' in hostname.upper() or 'FIREWALL' in hostname.upper(): ntype = 'FIREWALL'
        elif 'RTR' in hostname.upper() or 'ROUTER' in hostname.upper(): ntype = 'ROUTER'
        
        node = Node(hostname, ntype)
        iface_file = os.path.join(dev_dir, "interfaces.txt")
        if os.path.exists(iface_file):
            node.interfaces = parse_interfaces(read_vault_file(iface_file))
            
        bgp_file = os.path.join(dev_dir, "routing.txt") # BGP summary might be in routing or bgp
        if os.path.exists(bgp_file):
            txt = read_vault_file(bgp_file)
            # Fortinet/Cisco bgp neighbors are sometimes in routing output if dump included it
            # But usually we'll rely on subnet overlaps for firewalls if BGP isn't explicit
            
        nodes[node.name] = node
    return nodes

def load_edge_backups():
    nodes = {}
    if not os.path.exists(EDGE_BASE): return nodes
    
    for cfg_file in glob.glob(os.path.join(EDGE_BASE, "*", "*_running_config.txt")):
        hostname = os.path.basename(os.path.dirname(cfg_file))
        node = Node(hostname, 'EDGE_ROUTER')
        
        try:
            txt = read_vault_file(cfg_file)
            # Find interfaces
            node.interfaces = parse_interfaces(txt)
            
            # Find BGP
            for ln in txt.splitlines():
                ln = ln.strip()
                if ln.startswith("neighbor ") and "remote-as" in ln:
                    m = re.search(r'neighbor\s+(\d+\.\d+\.\d+\.\d+)', ln)
                    if m:
                        node.bgp_peers.append(m.group(1))
                        
            # Find HSRP/VRRP
            for ln in txt.splitlines():
                if ('standby ' in ln or 'vrrp ' in ln) and ' ip ' in ln:
                    m = re.search(r'ip\s+(\d+\.\d+\.\d+\.\d+)', ln)
                    if m:
                        node.hsrp_vips.append(m.group(1))
                        
            # VRFs
            vrfs = set()
            for ln in txt.splitlines():
                m = re.match(r'ip\s+vrf\s+(\S+)', ln.strip())
                if m: vrfs.add(m.group(1))
            node.vrfs = list(vrfs)
            
            nodes[node.name] = node
        except Exception:
            pass
    return nodes

def find_connections(nodes):
    edges = []
    
    net_to_nodes = defaultdict(list)
    ip_to_node = {}
    
    for name, node in list(nodes.items()):
        for iface in node.interfaces:
            # Ignore /32 and /0
            if iface.network.prefixlen > 0 and iface.network.prefixlen < 32:
                net_to_nodes[iface.network].append(node)
            ip_to_node[str(iface.ip)] = node
            
        for vip in node.hsrp_vips:
            ip_to_node[str(vip)] = node
            
    # Subnet edges (LAN Clustering)
    for net, attached in net_to_nodes.items():
        unique_attached = list(set(attached))
        if len(unique_attached) > 1:
            lan_name = f"LAN: {net}"
            lan_node = Node(lan_name, 'LAN')
            nodes[lan_name] = lan_node
            
            for dev in unique_attached:
                edges.append({
                    'source': dev.name,
                    'target': lan_name,
                    'type': 'SUBNET',
                    'desc': str(net)
                })
                        
    # BGP edges
    for name, node in list(nodes.items()):
        for peer in node.bgp_peers:
            if peer in ip_to_node:
                target = ip_to_node[peer]
                if target != node:
                    edges.append({
                        'source': name,
                        'target': target.name,
                        'type': 'BGP',
                        'desc': peer
                    })
                    
    # Deduplicate edges
    unique_edges = {}
    for e in edges:
        s, t = sorted([e['source'], e['target']])
        key = (s, t, e['type'])
        if key not in unique_edges:
            unique_edges[key] = e
            
    return list(unique_edges.values())

def render_node(node_name, nodes, edges):
    matched_nodes = []
    for k in nodes.keys():
        if node_name.upper() in k.upper():
            matched_nodes.append(k)
            
    if not matched_nodes:
        print(f"{RD}Device '{node_name}' not found in cache/backups.{NC}")
        return
        
    filtered_nodes = {}
    filtered_edges = []
    for m_node_name in matched_nodes:
        filtered_nodes[m_node_name] = nodes[m_node_name]
        for e in edges:
            if e['source'] == m_node_name or e['target'] == m_node_name:
                filtered_edges.append(e)
                filtered_nodes[e['source']] = nodes[e['source']]
                filtered_nodes[e['target']] = nodes[e['target']]
                
    from topology_mapper import TopologyMapper
    TopologyMapper({}, None).render_generic_topology(f"DEVICE TOPOLOGY: {node_name}", filtered_nodes, filtered_edges)

def render_site(site, nodes, edges):
    filtered_nodes = {}
    filtered_edges = []
    
    if site == "GLOBAL":
        filtered_nodes = nodes
        filtered_edges = edges
    else:
        # Include any edge where at least one side belongs to the site
        for e in edges:
            s_match = site in e['source'].upper()
            t_match = site in e['target'].upper()
            if s_match or t_match:
                filtered_edges.append(e)
                filtered_nodes[e['source']] = nodes[e['source']]
                filtered_nodes[e['target']] = nodes[e['target']]
                
    from topology_mapper import TopologyMapper
    TopologyMapper({}, None).render_generic_topology(f"SITE TOPOLOGY: {site}", filtered_nodes, filtered_edges)

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 lab_topology_engine.py <SITE_OR_DEVICE_OR_IP>")
        sys.exit(1)
        
    target = sys.argv[1].strip()
    
    is_ip = False
    try:
        ipaddress.IPv4Address(target)
        is_ip = True
    except:
        pass
        
    if is_ip:
        print(f"{GY}⟳  IP Address detected. Launching Interactive Path Tracer...{NC}")
        from topology_mapper import TopologyMapper
        from lab_intel_engine import load_device_cache as ldc
        try:
            from lab_intel_engine import LabRoutingEngine
        except:
            LabRoutingEngine = None
            
        devices = ldc(5) # 5 = GLOBAL
        lpm = LabRoutingEngine() if LabRoutingEngine else None
        mapper = TopologyMapper(devices, lpm)
        mapper.build_and_draw_topology(target)
        return

    print(f"{GY}⟳  Loading device cache & EDGE configs...{NC}")
    nodes = load_device_cache()
    edge_nodes = load_edge_backups()
    nodes.update(edge_nodes)
    
    print(f"{GY}⟳  Calculating network graph overlaps...{NC}")
    edges = find_connections(nodes)
    
    if target.upper() in ["LAB_A", "LAB_B", "LAB_C", "LAB_D", "GLOBAL"]:
        render_site(target.upper(), nodes, edges)
    else:
        render_node(target, nodes, edges)

if __name__ == "__main__":
    main()
