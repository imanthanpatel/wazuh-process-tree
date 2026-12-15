import os
import re
import build_tree as bt

OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
RECON_TOOLS = {"whoami.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe", "quser.exe"}

ENCODED_PS_RE = re.compile(r"(?:^|\s)-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)
EVASION_FLAGS_RE = re.compile(r"(?:-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass|-nop|-noprofile)", re.IGNORECASE)
DOWNLOAD_CRADLE_RE = re.compile(r'(?:downloadstring|invoke-webrequest|iwr\s|curl(?:\.exe)?"?\s|iex\s|invoke-expression|bitsadmin|certutil.*-urlcache)', re.IGNORECASE)

def exe_name(path):
    if not path:
        return ""
    return os.path.basename(path.replace("\\", "/")).lower()


def analyze_node(node, parent=None):
    findings = []
    exe = exe_name(node.get("image", ""))
    parent_exe = exe_name(parent.get("image", "")) if parent else exe_name(node.get("parent_image", ""))
    cmd = node.get("command_line", "")
    cmd_lower = cmd.lower()

    # Skip synthetic placeholder nodes
    if node.get("synthetic"):
        return findings

    # 1. Office application spawning a command/script interpreter (High)
    if parent_exe in OFFICE_APPS and exe in SHELLS:
        findings.append({
            "severity": "HIGH",
            "rule": "Office Spawning Shell",
            "reason": f"Office process '{parent_exe}' spawned command/script interpreter '{exe}'."
        })

    # 2. Encoded PowerShell command (High)
    if exe in {"powershell.exe", "pwsh.exe"} and ENCODED_PS_RE.search(cmd):
        findings.append({
            "severity": "HIGH",
            "rule": "Encoded PowerShell Execution",
            "reason": "PowerShell was launched with a Base64-encoded command (-enc / -EncodedCommand), often used to hide payload intent."
        })

    # 3. Download cradle / in-memory execution (High)
    if DOWNLOAD_CRADLE_RE.search(cmd):
        findings.append({
            "severity": "HIGH",
            "rule": "Suspicious Download / Execution Cradle",
            "reason": f"Command line contains remote fetch or in-memory execution keywords ({exe})."
        })

    # 4. PowerShell evasion flags (Medium) — exclude benign Wazuh SCA secedit checks
    if exe in {"powershell.exe", "pwsh.exe"} and EVASION_FLAGS_RE.search(cmd):
        if "secedit /export" not in cmd_lower:
            findings.append({
                "severity": "MEDIUM",
                "rule": "PowerShell Defense Evasion Flag",
                "reason": "PowerShell used evasion/bypass flags (e.g., -WindowStyle Hidden, -ExecutionPolicy Bypass, or -NoProfile)."
            })

    # 5. Shell spawning reconnaissance tool (Medium)
    if parent_exe in SHELLS and exe in RECON_TOOLS:
        findings.append({
            "severity": "MEDIUM",
            "rule": "Discovery Command via Shell",
            "reason": f"Shell '{parent_exe}' executed discovery utility '{exe}'."
        })

    # 6. Chained shells (e.g., cmd -> powershell or powershell -> cmd) (Low/Info)
    if parent_exe in SHELLS and exe in SHELLS and parent_exe != exe:
        findings.append({
            "severity": "LOW",
            "rule": "Chained Command Interpreters",
            "reason": f"Interpreter '{parent_exe}' spawned another interpreter '{exe}'."
        })

    return findings


def annotate_tree(node, parent=None):
    node["findings"] = analyze_node(node, parent)
    for child in node.get("children", []):
        annotate_tree(child, node)


def collect_findings(node, results):
    if node.get("findings"):
        results.append(node)
    for child in node.get("children", []):
        collect_findings(child, results)


if __name__ == "__main__":
    nodes = bt.load_sysmon_events(bt.ALERTS_FILE, bt.AGENT_ID)
    roots = bt.build_hierarchy(nodes)
    flagged = []
    for r in roots:
        annotate_tree(r)
        collect_findings(r, flagged)

    print(f"Scanned {len(nodes)} processes. Flagged {len(flagged)} suspicious nodes:\n")
    for n in flagged:
        print(f"[{n['findings'][0]['severity']}] {exe_name(n['image'])} (PID: {n['pid']}) | User: {n['user']}")
        print(f"  CMD: {n['command_line']}")
        for f in n["findings"]:
            print(f"  -> {f['rule']}: {f['reason']}")
        print("-" * 60)
