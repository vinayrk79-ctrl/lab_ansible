import ipaddress
from lab_lpm_engine import LabRoutingEngine
from lab_intel_engine import load_device_cache, search_interfaces, SCOPE_MAP, GY, R, BD, CY, GR, YL, WH, RD

def build_routing_context(devices):
    lpm = LabRoutingEngine()
    all_routes = {}
    ip_to_dev = {}
    
    for hostname, d in devices.items():
        # Build IP -> Device map
        for line in d.get('interfaces', '').splitlines():
            try:
                parts = line.split()
                for p in parts:
                    if '.' in p and not p.endswith('.'):
                        ip = ipaddress.ip_address(p)
                        ip_to_dev[str(ip)] = hostname
            except ValueError:
                pass
                
        # Parse Routes
        vendor = d.get('meta', {}).get('vendor', '').lower()
        fmt = 'ios'
        if 'asa' in vendor or 'asa' in hostname.lower() or 'fw' in hostname.lower(): fmt = 'asa'
        if 'forti' in vendor or 'pod' in hostname.lower(): fmt = 'fortios'
        
        all_routes[hostname] = lpm.parse_table(fmt, d.get('routing', ''))
        
    return lpm, all_routes, ip_to_dev

def do_deep_trace(ip_str, devices=None, scope='GLOBAL'):
    if not devices:
        print(f"\n{GY}  ⟳  Loading device cache for Deep Trace ({scope})...{R}", end="", flush=True)
        devices = load_device_cache(scope)
        if not devices:
            print("  No devices found.")
            return
    else:
        print(f"\n{GY}  ⟳  Initializing Deep Trace...{R}", end="", flush=True)
        
    print(f"\r{GY}  ⟳  Building Global Routing Context...{R}          ")
    lpm, all_routes, ip_to_dev = build_routing_context(devices)
    
    try:
        target = ipaddress.ip_address(ip_str)
    except ValueError:
        print("  Invalid IP")
        return
        
    # Check if a device directly owns this IP (Interface)
    start_dev = ip_to_dev.get(ip_str)
    start_route = None
    
    if start_dev:
        print(f"\n  {CY}★ IP {BD}{ip_str}{R} {CY}is directly owned by device {BD}{start_dev}{R}")
    else:
        # If no device owns it, find the device with the most specific route towards it
        best_len = -1
        for host, routes in all_routes.items():
            winner = lpm.find_winner(ip_str, routes)
            if winner and winner['prefix_len'] > best_len:
                best_len = winner['prefix_len']
                start_dev = host
                start_route = winner

        if not start_dev:
            print(f"  {YL}Could not find any device with a route to {ip_str}.{R}")
            return
            
        print(f"\n  {CY}★ IP {BD}{ip_str}{R} {CY}is external to our cache.{R}")
        print(f"  {CY}★ Starting Gateway Device: {BD}{start_dev}{R} {GY}(most specific route: {start_route.get('cidr')}){R}\n")
    
    # Trace towards the destination IP up to 7 hops
    curr_dev = start_dev
    visited = set()
    
    print(f"  {WH}{BD}PATH TRACE (Towards {ip_str}):{R}")
    
    for hop in range(1, 8):
        visited.add(curr_dev)
        # Find route towards target IP on curr_dev
        routes = all_routes.get(curr_dev, [])
        r_winner = lpm.find_winner(ip_str, routes)
        
        if not r_winner:
            print(f"  {GY}[Hop {hop}] {BD}{curr_dev}{R} {GY}has no route to {ip_str}. Trace ends (Blackhole).{R}")
            break
            
        nh = r_winner.get('next_hop')
        if not nh or nh == 'connected':
            print(f"  {GY}[Hop {hop}] {BD}{curr_dev}{R} {GR}is directly connected to the destination subnet!{R}")
            break
            
        nh_dev = ip_to_dev.get(nh)
        
        # Format the arrow with the route info
        r_type = r_winner.get('type', 'S')
        arrow = f"--[{r_type}: via {nh} ]-->"
        
        if nh_dev:
            print(f"  {BD}{curr_dev}{R} {CY}{arrow}{R} {BD}{nh_dev}{R}  {GY}(subnet: {r_winner.get('cidr')}){R}")
            if nh_dev in visited:
                print(f"  {YL}Routing loop detected at {nh_dev}! Trace ends.{R}")
                break
            curr_dev = nh_dev
        else:
            print(f"  {BD}{curr_dev}{R} {CY}{arrow}{R} {RD}EXTERNAL_ROUTER{R}  {GY}(subnet: {r_winner.get('cidr')}){R}")
            print(f"  {GY}Next-hop IP {nh} is not owned by any LAB device. Trace leaves LAB network.{R}")
            break
            
    print("")

if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        do_deep_trace(sys.argv[1], None, 'GLOBAL')
