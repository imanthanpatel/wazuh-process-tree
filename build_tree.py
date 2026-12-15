import json
import os
import sys

ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
ARCHIVES_FILE = "/var/ossec/logs/archives/archives.json"
AGENT_ID = "001"


def clean_str(val):
    if not val:
        return ""
    return val.replace("\\\\", "\\").replace('\\"', '"')


def load_network_events(filepath, agent_id):
    """Map processGuid -> list of unique Sysmon Event ID 3 network connections."""
    net_map = {}
    if not os.path.exists(filepath):
        return net_map
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if '"eventID":"3"' not in line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue

            if alert.get("agent", {}).get("id") != agent_id:
                continue

            ev = alert.get("data", {}).get("win", {}).get("eventdata", {})
            guid = ev.get("processGuid")
            dest_ip = ev.get("destinationIp")
            if not guid or not dest_ip:
                continue

            conn = {
                "utc_time": ev.get("utcTime", ""),
                "protocol": ev.get("protocol", ""),
                "initiated": ev.get("initiated", "true"),
                "dest_ip": dest_ip,
                "dest_port": ev.get("destinationPort", ""),
                "dest_host": ev.get("destinationHostname", ""),
            }
            bucket = net_map.setdefault(guid, [])
            sig = (conn["dest_ip"], conn["dest_port"], conn["protocol"])
            if not any((c["dest_ip"], c["dest_port"], c["protocol"]) == sig for c in bucket):
                bucket.append(conn)
    return net_map


def load_sysmon_events(filepath, agent_id):
    nodes = {}
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue

            if alert.get("agent", {}).get("id") != agent_id:
                continue

            win = alert.get("data", {}).get("win", {})
            if win.get("system", {}).get("eventID") != "1":
                continue

            ev = win.get("eventdata", {})
            guid = ev.get("processGuid")
            if not guid:
                continue

            nodes[guid] = {
                "guid": guid,
                "parent_guid": ev.get("parentProcessGuid", ""),
                "pid": ev.get("processId", "?"),
                "parent_pid": ev.get("parentProcessId", "?"),
                "image": clean_str(ev.get("image", "Unknown")),
                "parent_image": clean_str(ev.get("parentImage", "Unknown")),
                "command_line": clean_str(ev.get("commandLine", "")),
                "user": clean_str(ev.get("user", "")),
                "utc_time": ev.get("utcTime") or win.get("system", {}).get("systemTime", ""),
                "integrity_level": ev.get("integrityLevel", ""),
                "hashes": ev.get("hashes", ""),
                "terminal_session_id": ev.get("terminalSessionId", ""),
                "synthetic": False,
                "network_connections": [],
                "children": [],
            }

    net_map = load_network_events(ARCHIVES_FILE, agent_id)
    for guid, conns in net_map.items():
        if guid in nodes:
            nodes[guid]["network_connections"] = conns

    return nodes

def build_hierarchy(nodes):
    missing_parents = {}
    for node in nodes.values():
        p_guid = node["parent_guid"]
        if p_guid and p_guid not in nodes and p_guid not in missing_parents:
            missing_parents[p_guid] = {
                "guid": p_guid,
                "parent_guid": "",
                "pid": node["parent_pid"],
                "image": node["parent_image"] or "Unknown Parent",
                "command_line": "(Parent started before logging began)",
                "user": "",
                "utc_time": "",
                "synthetic": True,
                "network_connections": [],
                "children": [],
            }

    nodes.update(missing_parents)

    roots = []
    for node in nodes.values():
        p_guid = node["parent_guid"]
        if p_guid and p_guid in nodes and p_guid != node["guid"]:
            nodes[p_guid]["children"].append(node)
        else:
            roots.append(node)

    def sort_tree(n):
        n["children"].sort(key=lambda x: x["utc_time"])
        for child in n["children"]:
            sort_tree(child)

    roots.sort(key=lambda x: x["utc_time"])
    for r in roots:
        sort_tree(r)

    return roots


def tree_matches(node, keyword):
    if keyword in node["image"].lower() or keyword in node["command_line"].lower():
        return True
    return any(tree_matches(c, keyword) for c in node["children"])


def print_tree(node, indent=0):
    prefix = "  " * indent + ("└── " if indent > 0 else "")
    exe = os.path.basename(node["image"].replace("\\", "/"))
    tag = " [MISSING PARENT]" if node["synthetic"] else ""
    net_tag = f" [NET:{len(node['network_connections'])}]" if node.get("network_connections") else ""
    print(f"{prefix}{exe} (PID: {node['pid']}){tag}{net_tag}")
    if not node["synthetic"] and node["command_line"]:
        print(f"{'  ' * (indent + 1)}CMD: {node['command_line']}")
    for child in node["children"]:
        print_tree(child, indent + 1)


if __name__ == "__main__":
    keyword = sys.argv[1].lower() if len(sys.argv) > 1 else ""
    nodes = load_sysmon_events(ALERTS_FILE, AGENT_ID)
    roots = build_hierarchy(nodes)
    print(f"Loaded {len(nodes)} process nodes across {len(roots)} root trees.\n")
    for root in roots:
        if not root["children"]:
            continue
        if keyword and not tree_matches(root, keyword):
            continue
        print_tree(root)
        print("-" * 60)
