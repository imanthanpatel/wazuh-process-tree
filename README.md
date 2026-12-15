# Wazuh Falcon-Style Process Tree Explorer

An interactive, CrowdStrike Falcon–style **Process Tree Explorer** built on top of **Wazuh SIEM** and **Sysmon** — using zero external Python or JavaScript frameworks.

Turn flat Sysmon JSON alerts into a pan-and-zoom visual investigation graph with network correlation, transparent behavioral detection rules, and `systemd` auto-start integration with `wazuh-manager`.

---

## Why This Project?

Wazuh + Sysmon captures rich endpoint telemetry, but triaging multi-stage attacks through flat JSON tables slows down SOC L1 investigations. This tool reconstructs the attacker's exact execution footprint stage by stage so analysts can spot parent-child anomalies, encoded commands, and outbound connections in seconds.

---

## Architecture

```text
[ Windows 11 Endpoint ]
  ├── Sysmon (Event ID 1: Process Creation | Event ID 3: Network Connection)
  └── Wazuh Agent
          │
          ▼  Encrypted Log Forwarding
[ Ubuntu Wazuh Manager ]
  ├── /var/ossec/logs/alerts/alerts.json      (Sysmon Event ID 1)
  └── /var/ossec/logs/archives/archives.json  (Sysmon Event ID 3)
          │
          ▼  Read on Demand
[ Modular Python Engine ]
  ├── build_tree.py  ──► Correlates ProcessGuid, builds hierarchy & attaches network events
  ├── detect.py      ──► Evaluates behavioral rules & attaches severity + explanations
  └── app.py         ──► Serves /api/trees & offline SVG Web UI on port 8080
          │
          ▼  HTTP / JSON
[ Browser Dashboard (http://<WAZUH_IP>:8080) ]
  ├── Falcon Graph (Pan & Zoom SVG Canvas)
  ├── Tree List & Execution Timeline
  └── Forensic Inspector (Indicators, Network Connections, Hashes, Raw JSON)
```

---

## Key Features

* **GUID-Based Correlation (`build_tree.py`):** Links processes using `ProcessGuid` and `ParentProcessGuid` instead of PIDs to prevent broken or merged trees caused by Windows PID reuse.
* **Synthetic Missing-Parent Handling:** Automatically creates `[MISSING PARENT]` placeholders for long-running system processes that started before Sysmon logging began.
* **Network Enrichment (Event ID 3):** Correlates outbound TCP/UDP connections directly to the initiating process card with `NET: X` badges and destination `IP:Port` details.
* **Transparent Detection Engine (`detect.py`):** Evaluates parent-child context and command-line flags with plain-English explanations:
  * **HIGH:** Office applications spawning shells, Base64 `-EncodedCommand` PowerShell, and download cradles (`Invoke-WebRequest`, `DownloadString`, `IEX`, `bitsadmin`, `certutil`, `curl.exe`).
  * **MEDIUM:** Defense evasion flags (`-WindowStyle Hidden`, `-ExecutionPolicy Bypass`, `-NoProfile`) and shell-spawned discovery tools (`whoami.exe`, `ipconfig.exe`, `net.exe`, `nltest.exe`, `systeminfo.exe`).
  * **LOW:** Chained command interpreters (`cmd.exe` → `powershell.exe`).
* **100% Offline Frontend (`app.py`):** Pure SVG/JavaScript pan-and-zoom canvas, collapsible branches, **Suspicious Only** filter, live search, Tree List, Execution Timeline, and Forensic Inspector.
* **Native Wazuh Lifecycle Integration:** Runs as a `systemd` service bound to `wazuh-manager.service` so it starts, stops, and restarts automatically with Wazuh.

---

## Screenshots

> *(Add your zoomed-in screenshots inside a `screenshots/` folder and update the paths below)*

* **Falcon Graph (Full Attack Chain):** `![Falcon Graph](screenshots/falcon-graph.png)`
* **Forensic Inspector & Tree List:** `![Tree List](screenshots/tree-list.png)`

---

## Setup & Installation

### 1. Prerequisites
* **Wazuh Manager** running on Ubuntu with `alerts.json` and `archives.json` enabled.
* **Windows Endpoint** running **Sysmon** (logging Event ID 1 and Event ID 3) and the **Wazuh Agent**.
* **Python 3** (standard library only — no `pip install` required).

### 2. Clone the Repository
```bash
git clone [https://github.com/](https://github.com/)imanthanpatel/wazuh-process-tree.git
cd wazuh-process-tree
```

### 3. Configure `systemd` Auto-Start with Wazuh
Create `/etc/systemd/system/wazuh-process-tree.service`:

```ini
[Unit]
Description=Wazuh Falcon-Style Process Tree Explorer
PartOf=wazuh-manager.service

[Service]
Type=simple
User=root
WorkingDirectory=/home/ubuntu/wazuh-process-tree
ExecStart=/usr/bin/python3 -u /home/ubuntu/wazuh-process-tree/app.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=wazuh-manager.service multi-user.target
```

Reload `systemd`, enable, and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-process-tree.service
sudo systemctl status wazuh-process-tree.service
```

Open **`http://<WAZUH_MANAGER_IP>:8080`** in your browser.

---

## Safe 4-Stage Attack Simulation (Testing)

Run this harmless PowerShell chain on your Windows lab endpoint to test process correlation, Base64 detection, discovery alerts, and network enrichment (points only to your local Wazuh VM):

```powershell
$payload = 'whoami.exe; ipconfig.exe; curl.exe -s http://<WAZUH_MANAGER_IP>:8080 > $null'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
cmd.exe /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded"
```

Expected chain on the Falcon Graph:
`powershell.exe` → `cmd.exe [LOW]` → `powershell.exe [HIGH]` → `whoami.exe [MEDIUM]`, `ipconfig.exe [MEDIUM]`, `curl.exe [HIGH]`

---


---

## License

This project is open-source and available under the [MIT License](LICENSE).
