import re
import ipaddress
import curses
from collections import defaultdict

BOLD    = '\033[1m'
GREEN   = '\033[0;32m'
YELLOW  = '\033[1;33m'
RED     = '\033[0;31m'
CYAN    = '\033[0;36m'
MAGENTA = '\033[0;35m'
DIM     = '\033[2m'
NC      = '\033[0m'

class TopologyMapper:
    def __init__(self, devices, lpm_engine):
        self.devices = devices
        self.lpm_engine = lpm_engine
        
        self.ip_to_device = {}
        self.device_routes_to_target = {}
        self.device_subnets = defaultdict(list)
        self.subnet_to_devices = defaultdict(list)
        
    def _extract_interfaces(self):
        mask_pattern = r'(\d{1,3}(?:\.\d{1,3}){3})\s+(255\.\d{1,3}\.\d{1,3}\.\d{1,3})'
        cidr_pattern = r'(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})'
        
        for host, data in self.devices.items():
            ifaces = data.get('interfaces', '')
            for line in ifaces.splitlines():
                ips = []
                for ip, mask in re.findall(mask_pattern, line):
                    ips.append((ip, mask))
                for ip, cidr in re.findall(cidr_pattern, line):
                    ips.append((ip, cidr))
                
                if not ips:
                    standalone_ips = re.findall(r'(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})(?!\d)', line)
                    ips = [(ip, '255.255.255.255') for ip in standalone_ips if not ip.startswith('255.') and ip != '0.0.0.0']
                    
                for item in ips:
                    ip_str, mask_or_cidr = item
                    self.ip_to_device[ip_str] = host
                    try:
                        if '.' in mask_or_cidr:
                            net = ipaddress.IPv4Network(f"{ip_str}/{mask_or_cidr}", strict=False)
                        else:
                            net = ipaddress.IPv4Network(f"{ip_str}/{mask_or_cidr}", strict=False)
                        self.device_subnets[host].append(net)
                        self.subnet_to_devices[net].append((host, ip_str))
                    except:
                        pass

    def _vendor_formats(self, vendor):
        mapping = {
            'asa':     ['cisco_asa', 'cisco_asa_cfg'],
            'fortios': ['fortios'],
            'ios':     ['cisco_ios'],
            'junos':   ['junos'],
        }
        return mapping.get(vendor, ['cisco_asa', 'cisco_ios', 'cisco_asa_cfg', 'fortios', 'junos'])

    def _resolve_routes(self, target_ip):
        for host, data in self.devices.items():
            routing_text = data.get('routing', '')
            if not routing_text: continue
            for fmt in self._vendor_formats(data.get('vendor')):
                routes = self.lpm_engine.parse_table(fmt, routing_text)
                if routes:
                    winner = self.lpm_engine.find_winner(target_ip, routes)
                    if winner:
                        self.device_routes_to_target[host] = winner
                    break

    def check_ownership(self, target_ip):
        for host, data in self.devices.items():
            ifaces = data.get('interfaces', '')
            if re.search(r'(?<!\d)' + re.escape(target_ip) + r'(?!\d)', ifaces):
                return host
        return None

    def build_and_draw_topology(self, target_ip):
        self._extract_interfaces()
        self._resolve_routes(target_ip)
        owner_host = self.check_ownership(target_ip)
        
        # Build logical graph
        # Node can be a Device or a LAN Segment
        nodes = set()
        edges = [] # (source_node, target_node, label)
        
        target_node = f"TARGET: {target_ip}"
        nodes.add(target_node)
        
        if owner_host:
            edges.append((owner_host, target_node, "Directly Connected"))
            nodes.add(owner_host)
            
        for host, route in self.device_routes_to_target.items():
            nodes.add(host)
            next_hop = route.get('next_hop')
            proto = route.get('type', 'S')
            
            if not next_hop or next_hop.lower() == 'connected':
                # It's directly connected, find which subnet covers the target
                try:
                    tip = ipaddress.IPv4Address(target_ip)
                    matched_net = None
                    for net in self.device_subnets[host]:
                        if tip in net:
                            matched_net = net
                            break
                    if matched_net:
                        lan_node = f"LAN: {matched_net}"
                        nodes.add(lan_node)
                        edges.append((host, lan_node, "Connected"))
                        edges.append((lan_node, target_node, "Target Subnet"))
                    else:
                        edges.append((host, target_node, "Connected"))
                except:
                    edges.append((host, target_node, "Connected"))
            else:
                # Routed via next_hop
                # Find the LAN segment that contains this next_hop!
                try:
                    nhip = ipaddress.IPv4Address(next_hop)
                    matched_net = None
                    for net in self.device_subnets[host]:
                        if nhip in net:
                            matched_net = net
                            break
                    if matched_net:
                        lan_node = f"LAN: {matched_net}"
                        nodes.add(lan_node)
                        edges.append((host, lan_node, f"via {next_hop} ({proto})"))
                        
                        # Find the actual device that owns next_hop
                        nh_device = self.ip_to_device.get(next_hop)
                        if nh_device:
                            nodes.add(nh_device)
                            edges.append((lan_node, nh_device, next_hop))
                            edges.append((nh_device, target_node, "Forwarding"))
                        else:
                            unknown_node = f"UNKNOWN: {next_hop}"
                            nodes.add(unknown_node)
                            edges.append((lan_node, unknown_node, next_hop))
                            edges.append((unknown_node, target_node, "Unknown Path"))
                    else:
                        # Fallback if we can't find the LAN
                        nh_device = self.ip_to_device.get(next_hop, f"UNKNOWN: {next_hop}")
                        nodes.add(nh_device)
                        edges.append((host, nh_device, f"via {next_hop} ({proto})"))
                        edges.append((nh_device, target_node, "Forwarding"))
                except:
                    nh_device = self.ip_to_device.get(next_hop, f"UNKNOWN: {next_hop}")
                    nodes.add(nh_device)
                    edges.append((host, nh_device, f"via {next_hop} ({proto})"))
                    edges.append((nh_device, target_node, "Forwarding"))

        self._render_interactive_canvas(nodes, edges, target_node)

    def _render_interactive_canvas(self, nodes, edges, target_node):
        # 1. Topological Sort & Layering
        # Target node is layer 0
        layer_map = {target_node: 0}
        
        # Build reverse edges
        rev_edges = defaultdict(list)
        for s, t, l in edges:
            rev_edges[t].append((s, l))
            
        queue = [target_node]
        visited = set([target_node])
        
        while queue:
            curr = queue.pop(0)
            curr_layer = layer_map[curr]
            
            for parent, label in rev_edges[curr]:
                if parent not in visited:
                    visited.add(parent)
                    layer_map[parent] = curr_layer + 1
                    queue.append(parent)
                else:
                    # Upgrade layer if it found a longer path to target
                    if layer_map[parent] < curr_layer + 1:
                        layer_map[parent] = curr_layer + 1

        # We also have disconnected nodes that weren't reached by reverse traversal from target.
        # Filter nodes that have a path to target
        valid_nodes = set([n for n in nodes if n in layer_map])
        
        layers = defaultdict(list)
        for n, l in layer_map.items():
            layers[l].append(n)
            
        if not layers:
            print(f"No connections found to {target_node}")
            return
            
        max_layer = max(layers.keys())
        
        # 2. Draw to memory canvas
        # 300x1000 canvas
        canvas_h = max_layer * 15 + 20
        canvas_w = 400
        canvas = [[" " for _ in range(canvas_w)] for _ in range(canvas_h)]
        
        node_coords = {} # node -> (y, x_center)
        
        # Bottom-up rendering
        y_cursor = canvas_h - 10
        for layer_idx in range(max_layer + 1):
            layer_nodes = layers[layer_idx]
            
            spacing = canvas_w // (len(layer_nodes) + 1)
            x_cursor = spacing
            
            for node in layer_nodes:
                node_coords[node] = (y_cursor, x_cursor)
                self._draw_box(canvas, node, y_cursor, x_cursor)
                x_cursor += spacing
                
            y_cursor -= 12 # Move up for the next layer
            
        # Draw edges
        for s, t, l in edges:
            if s in valid_nodes and t in valid_nodes:
                sy, sx = node_coords[s]
                ty, tx = node_coords[t]
                self._draw_line(canvas, sy, sx, ty, tx, l)
                
        self._start_curses_loop(canvas)

    def _draw_box(self, canvas, text, y, x):
        width = len(text) + 4
        half = width // 2
        start_x = max(0, x - half)
        
        # Top
        self._write_to_canvas(canvas, y-1, start_x, "+" + "-"*(width-2) + "+")
        # Middle
        self._write_to_canvas(canvas, y, start_x, f"| {text} |")
        # Bottom
        self._write_to_canvas(canvas, y+1, start_x, "+" + "-"*(width-2) + "+")

    def _draw_line(self, canvas, sy, sx, ty, tx, label):
        # Line goes from (sy+2, sx) down to (ty-2, tx)
        # We drop down halfway, go horizontal, then drop down
        
        start_y = sy + 2
        end_y = ty - 2
        
        if end_y <= start_y: return # Avoid drawing backwards
        
        mid_y = start_y + (end_y - start_y) // 2
        
        # Vertical down to mid
        for y in range(start_y, mid_y):
            self._write_to_canvas(canvas, y, sx, "|")
            
        # Horizontal
        step = 1 if tx > sx else -1
        if tx != sx:
            self._write_to_canvas(canvas, mid_y, sx, "+" if step == 1 else "+")
            for x in range(sx + step, tx, step):
                self._write_to_canvas(canvas, mid_y, x, "-")
            self._write_to_canvas(canvas, mid_y, tx, "+")
            
        # Vertical down to end
        for y in range(mid_y + 1, end_y):
            self._write_to_canvas(canvas, y, tx, "|")
            
        # Arrowhead
        self._write_to_canvas(canvas, end_y, tx, "v")
        
        # Label at mid_y, mid_x
        mid_x = sx + (tx - sx) // 2
        self._write_to_canvas(canvas, mid_y - 1, mid_x - len(label)//2, label)

    def _write_to_canvas(self, canvas, y, x, string):
        if 0 <= y < len(canvas):
            for i, c in enumerate(string):
                if 0 <= x + i < len(canvas[y]):
                    canvas[y][x + i] = c

    def _start_curses_loop(self, canvas):
        def run(stdscr):
            curses.curs_set(0)
            max_y, max_x = stdscr.getmaxyx()
            
            # Find bounds of drawing
            min_draw_y, max_draw_y = len(canvas), 0
            min_draw_x, max_draw_x = len(canvas[0]), 0
            
            for y, row in enumerate(canvas):
                if any(c != " " for c in row):
                    min_draw_y = min(min_draw_y, y)
                    max_draw_y = max(max_draw_y, y)
                    for x, c in enumerate(row):
                        if c != " ":
                            min_draw_x = min(min_draw_x, x)
                            max_draw_x = max(max_draw_x, x)
                            
            if min_draw_y > max_draw_y: return # Empty
            
            cam_y = max(0, max_draw_y - max_y + 5)
            cam_x = max(0, min_draw_x - 10)
            
            while True:
                stdscr.clear()
                
                for sy in range(max_y - 1):
                    cy = cam_y + sy
                    if 0 <= cy < len(canvas):
                        row_str = "".join(canvas[cy][cam_x:cam_x + max_x])
                        try:
                            stdscr.addstr(sy, 0, row_str)
                        except curses.error:
                            pass
                            
                status = f" LAB INTERACTIVE TOPOLOGY | WASD/Arrows to Pan | Q to Quit | Pos: {cam_x},{cam_y} "
                try:
                    stdscr.addstr(max_y - 1, 0, status[:max_x-1], curses.A_REVERSE)
                except curses.error:
                    pass
                    
                stdscr.refresh()
                
                ch = stdscr.getch()
                if ch in [ord('q'), ord('Q')]:
                    break
                elif ch in [curses.KEY_UP, ord('w')]:
                    cam_y = max(0, cam_y - 3)
                elif ch in [curses.KEY_DOWN, ord('s')]:
                    cam_y = min(len(canvas) - max_y, cam_y + 3)
                elif ch in [curses.KEY_LEFT, ord('a')]:
                    cam_x = max(0, cam_x - 10)
                elif ch in [curses.KEY_RIGHT, ord('d')]:
                    cam_x = min(len(canvas[0]) - max_x, cam_x + 10)
                    
        curses.wrapper(run)

    def render_generic_topology(self, title, engine_nodes, engine_edges):
        from collections import defaultdict
        
        edges = [(e['source'], e['target'], e['desc'] if e['type'] == 'BGP' else 'Connected') for e in engine_edges]
        
        # Custom layering
        layer_map = {}
        for name, node in engine_nodes.items():
            if node.ntype == 'FIREWALL':
                layer_map[name] = 3
            elif node.ntype == 'ROUTER' or node.ntype == 'EDGE_ROUTER':
                layer_map[name] = 2
            elif node.ntype == 'LAN':
                layer_map[name] = 1
            else:
                layer_map[name] = 0
                
        connected_nodes = set()
        for s, t, l in edges:
            connected_nodes.add(s)
            connected_nodes.add(t)
            
        if not connected_nodes:
            print(f"No connections found for {title}")
            return
            
        layers = defaultdict(list)
        for n in connected_nodes:
            layers[layer_map.get(n, 0)].append(n)
            
        max_layer = max(layers.keys()) if layers else 0
        
        canvas_h = max_layer * 15 + 20
        # Dynamically widen canvas if there are many nodes in a layer
        max_nodes_in_layer = max(len(l) for l in layers.values())
        canvas_w = max(400, max_nodes_in_layer * 40 + 50)
        canvas = [[" " for _ in range(canvas_w)] for _ in range(canvas_h)]
        
        node_coords = {}
        
        y_cursor = canvas_h - 10
        for layer_idx in range(max_layer + 1):
            if layer_idx not in layers:
                y_cursor -= 12
                continue
                
            layer_nodes = layers[layer_idx]
            spacing = canvas_w // (len(layer_nodes) + 1)
            x_cursor = spacing
            
            for node in layer_nodes:
                node_coords[node] = (y_cursor, x_cursor)
                self._draw_box(canvas, node, y_cursor, x_cursor)
                x_cursor += spacing
                
            y_cursor -= 12
            
        for s, t, l in edges:
            if s in node_coords and t in node_coords:
                sy, sx = node_coords[s]
                ty, tx = node_coords[t]
                if sy > ty:
                    sy, sx, ty, tx = ty, tx, sy, sx
                self._draw_line(canvas, sy, sx, ty, tx, l)
                
        self._start_curses_loop_custom(canvas, title)

    def _start_curses_loop_custom(self, canvas, title):
        def run(stdscr):
            curses.curs_set(0)
            max_y, max_x = stdscr.getmaxyx()
            
            min_draw_y, max_draw_y = len(canvas), 0
            min_draw_x, max_draw_x = len(canvas[0]), 0
            
            for y, row in enumerate(canvas):
                if any(c != " " for c in row):
                    min_draw_y = min(min_draw_y, y)
                    max_draw_y = max(max_draw_y, y)
                    for x, c in enumerate(row):
                        if c != " ":
                            min_draw_x = min(min_draw_x, x)
                            max_draw_x = max(max_draw_x, x)
                            
            if min_draw_y > max_draw_y: return
            
            cam_y = max(0, max_draw_y - max_y + 5)
            cam_x = max(0, min_draw_x - 10)
            
            while True:
                stdscr.clear()
                for sy in range(max_y - 1):
                    cy = cam_y + sy
                    if 0 <= cy < len(canvas):
                        row_str = "".join(canvas[cy][cam_x:cam_x + max_x])
                        try:
                            stdscr.addstr(sy, 0, row_str)
                        except curses.error:
                            pass
                            
                status = f" LAB INTERACTIVE TOPOLOGY | {title} | WASD/Arrows to Pan | Q to Quit | Pos: {cam_x},{cam_y} "
                try:
                    stdscr.addstr(max_y - 1, 0, status[:max_x-1], curses.A_REVERSE)
                except curses.error:
                    pass
                    
                stdscr.refresh()
                
                ch = stdscr.getch()
                if ch in [ord('q'), ord('Q')]:
                    break
                elif ch in [curses.KEY_UP, ord('w')]:
                    cam_y = max(0, cam_y - 3)
                elif ch in [curses.KEY_DOWN, ord('s')]:
                    cam_y = min(len(canvas) - max_y, cam_y + 3)
                elif ch in [curses.KEY_LEFT, ord('a')]:
                    cam_x = max(0, cam_x - 10)
                elif ch in [curses.KEY_RIGHT, ord('d')]:
                    cam_x = min(len(canvas[0]) - max_x, cam_x + 10)
                    
        curses.wrapper(run)
