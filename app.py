import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import build_tree as bt
import detect

PORT = 8080

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Wazuh Falcon-Style Process Explorer</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
  header { background: #111827; padding: 10px 18px; border-bottom: 1px solid #1f2937; display: flex; justify-content: space-between; align-items: center; gap: 12px; }
  header h1 { margin: 0; font-size: 16px; color: #38bdf8; letter-spacing: 0.3px; }
  .stats { font-size: 12px; color: #94a3b8; margin-top: 2px; }
  .toolbar { background: #161f30; padding: 8px 18px; border-bottom: 1px solid #1f2937; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .toolbar input { flex: 1; min-width: 220px; background: #0b1120; border: 1px solid #334155; color: #f8fafc; padding: 6px 12px; border-radius: 6px; font-size: 13px; }
  button { background: #2563eb; color: #fff; border: none; padding: 6px 11px; border-radius: 6px; cursor: pointer; font-size: 12px; font-weight: 500; }
  button:hover { background: #1d4ed8; }
  button.secondary { background: #334155; }
  button.secondary:hover { background: #475569; }
  button.secondary.active { background: #dc2626; }
  button.tab.active { background: #0284c7; }
  .main { display: flex; flex: 1; overflow: hidden; }
  .left-pane { flex: 1.7; position: relative; overflow: hidden; background: radial-gradient(#1e293b 1px, transparent 1px); background-size: 20px 20px; border-right: 1px solid #1f2937; }
  .scroll-pane { width: 100%; height: 100%; overflow-y: auto; padding: 16px; background: #0b1120; }
  .detail-pane { flex: 1; max-width: 460px; padding: 16px; overflow-y: auto; background: #111827; }
  .graph-controls { position: absolute; bottom: 14px; left: 14px; display: flex; gap: 6px; z-index: 10; background: rgba(15,23,42,0.85); padding: 6px; border-radius: 8px; border: 1px solid #334155; }
  svg#graph-svg { width: 100%; height: 100%; cursor: grab; display: block; }
  svg#graph-svg:active { cursor: grabbing; }
  .node { margin-left: 20px; border-left: 1px dashed #475569; padding-left: 10px; }
  .root-node { margin-left: 0; border-left: none; padding-left: 0; margin-bottom: 10px; }
  .node-row { display: flex; align-items: center; padding: 5px 8px; border-radius: 6px; cursor: pointer; font-family: monospace; font-size: 13px; gap: 6px; }
  .node-row:hover { background: #1e293b; }
  .node-row.selected { background: #1d4ed8; color: #fff; }
  .toggle { width: 16px; display: inline-block; text-align: center; color: #94a3b8; user-select: none; }
  .exe { font-weight: 600; color: #f8fafc; }
  .pid { color: #94a3b8; font-size: 12px; }
  .badge.MISSING { background: #475569; color: #cbd5e1; }
  .badge.HIGH { background: #dc2626; color: #fff; }
  .badge.MEDIUM { background: #d97706; color: #fff; }
  .badge.LOW { background: #0284c7; color: #fff; }
  .badge.NET { background: #0891b2; color: #fff; }
  .children.collapsed { display: none; }
  .timeline-table { width: 100%; border-collapse: collapse; font-family: monospace; font-size: 12px; }
  .timeline-table th { text-align: left; padding: 8px; border-bottom: 1px solid #334155; color: #94a3b8; position: sticky; top: 0; background: #0b1120; }
  .timeline-table td { padding: 7px 8px; border-bottom: 1px solid #1e293b; cursor: pointer; }
  .timeline-table tr:hover { background: #1e293b; }
  .timeline-table tr.selected { background: #1d4ed8; }
  .alert-box { background: #451a03; border: 1px solid #d97706; border-radius: 6px; padding: 10px 12px; margin-bottom: 14px; }
  .alert-box.HIGH { background: #450a0a; border-color: #dc2626; }
  .alert-item { margin-bottom: 6px; font-size: 12px; line-height: 1.4; }
  .detail-row { margin-bottom: 10px; }
  .detail-label { font-size: 10px; text-transform: uppercase; color: #94a3b8; margin-bottom: 3px; letter-spacing: 0.5px; }
  .detail-val { font-family: monospace; font-size: 12px; background: #0b1120; padding: 8px; border-radius: 6px; word-break: break-all; border: 1px solid #1f2937; }
  details pre { background: #0b1120; padding: 10px; border-radius: 6px; font-size: 11px; overflow-x: auto; color: #93c5fd; border: 1px solid #1f2937; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>Wazuh Process Explorer — Agent 001 (Win11)</h1>
      <div class="stats" id="stats-bar">Loading telemetry...</div>
    </div>
    <div>
      <button onclick="loadData()">Refresh Telemetry</button>
    </div>
  </header>

  <div class="toolbar">
    <button id="tab-graph" class="tab active" onclick="setView('graph')">Falcon Graph</button>
    <button id="tab-tree" class="tab secondary" onclick="setView('tree')">Tree List</button>
    <button id="tab-timeline" class="tab secondary" onclick="setView('timeline')">Execution Timeline</button>
    <input id="search-input" type="text" placeholder="Search PID, ProcessGuid, executable, command line, IP, or user..." oninput="render()">
    <button id="btn-suspicious" class="secondary" onclick="toggleSuspiciousOnly()">Suspicious Only: OFF</button>
  </div>

  <div class="main">
    <div class="left-pane" id="left-container"></div>
    <div class="detail-pane" id="detail-container">
      <p style="color:#94a3b8;font-size:13px;">Click any process card in the graph (or row in the timeline) to inspect its detection indicators, Network Connections, CommandLine, ProcessGuid, Hashes, and raw Sysmon telemetry.</p>
    </div>
  </div>

<script>
  let appData = { roots: [], timeline: [], total_nodes: 0, flagged_count: 0 };
  let currentView = "graph";
  let suspiciousOnly = false;
  let selectedGuid = null;
  let collapsedGuids = new Set();
  let pan = { x: 30, y: 30, scale: 1 };

  const CARD_W = 220;
  const CARD_H = 62;
  const H_GAP = 70;
  const V_GAP = 18;

  function exeName(path) {
    if (!path) return "Unknown";
    const parts = path.replace(/\\/g, "/").split("/");
    return parts[parts.length - 1] || path;
  }

  function escHtml(s) {
    return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function trunc(s, n) {
    s = String(s || "");
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  }

  function topSeverity(node) {
    if (!node.findings || node.findings.length === 0) return "";
    const order = { HIGH: 3, MEDIUM: 2, LOW: 1 };
    return node.findings.reduce((best, f) => (order[f.severity] > (order[best] || 0) ? f.severity : best), "");
  }

  function matchesQuery(node, q) {
    if (!q) return true;
    const netText = (node.network_connections || []).map(c => `${c.dest_ip}:${c.dest_port} ${c.dest_host}`).join(" ");
    const hay = [node.pid, node.parent_pid, node.guid, node.parent_guid, node.image, node.command_line, node.user, netText]
      .join(" ").toLowerCase();
    return hay.includes(q);
  }

  function treeMatches(node, q, onlySusp) {
    const selfOk = matchesQuery(node, q) && (!onlySusp || (node.findings && node.findings.length > 0));
    if (selfOk) return true;
    return (node.children || []).some(c => treeMatches(c, q, onlySusp));
  }

  function setView(v) {
    currentView = v;
    ["graph", "tree", "timeline"].forEach(t => {
      document.getElementById("tab-" + t).className = (t === v) ? "tab active" : "tab secondary";
    });
    render();
  }

  function toggleSuspiciousOnly() {
    suspiciousOnly = !suspiciousOnly;
    const btn = document.getElementById("btn-suspicious");
    btn.textContent = `Suspicious Only: ${suspiciousOnly ? "ON" : "OFF"}`;
    btn.classList.toggle("active", suspiciousOnly);
    pan = { x: 30, y: 30, scale: 1 };
    render();
  }

  function renderGraph(container, roots, q, onlySusp) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.id = "graph-svg";
    const viewport = document.createElementNS(ns, "g");
    viewport.id = "viewport";
    svg.appendChild(viewport);

    function applyTransform() {
      viewport.setAttribute("transform", `translate(${pan.x},${pan.y}) scale(${pan.scale})`);
    }
    applyTransform();

    let dragging = false, startX = 0, startY = 0;
    svg.onmousedown = (e) => {
      if (e.target.closest && e.target.closest(".g-card")) return;
      dragging = true;
      startX = e.clientX - pan.x;
      startY = e.clientY - pan.y;
    };
    window.onmousemove = (e) => {
      if (!dragging) return;
      pan.x = e.clientX - startX;
      pan.y = e.clientY - startY;
      applyTransform();
    };
    window.onmouseup = () => { dragging = false; };
    svg.onwheel = (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      pan.scale = Math.min(2.2, Math.max(0.3, pan.scale * factor));
      applyTransform();
    };

    const positioned = [];
    const edges = [];

    function getVisibleChildren(node) {
      if (collapsedGuids.has(node.guid)) return [];
      return (node.children || []).filter(c => treeMatches(c, q, onlySusp));
    }

    function measureHeight(node) {
      const kids = getVisibleChildren(node);
      if (kids.length === 0) return CARD_H + V_GAP;
      return kids.reduce((sum, k) => sum + measureHeight(k), 0);
    }

    function placeNode(node, depth, topY) {
      const kids = getVisibleChildren(node);
      const totalH = measureHeight(node);
      const x = depth * (CARD_W + H_GAP);
      const y = topY + totalH / 2 - CARD_H / 2;
      positioned.push({ node, x, y, allKidsCount: (node.children || []).filter(c => treeMatches(c, q, onlySusp)).length });

      let curY = topY;
      kids.forEach(k => {
        const kh = measureHeight(k);
        const childPos = placeNode(k, depth + 1, curY);
        edges.push({ x1: x + CARD_W, y1: y + CARD_H / 2, x2: childPos.x, y2: childPos.y + CARD_H / 2, sev: topSeverity(k) });
        curY += kh;
      });
      return { x, y };
    }

    let cursorY = 0;
    roots.forEach(r => {
      const h = measureHeight(r);
      placeNode(r, 0, cursorY);
      cursorY += h + 26;
    });

    edges.forEach(e => {
      const path = document.createElementNS(ns, "path");
      const mx = (e.x1 + e.x2) / 2;
      path.setAttribute("d", `M ${e.x1} ${e.y1} C ${mx} ${e.y1}, ${mx} ${e.y2}, ${e.x2} ${e.y2}`);
      path.setAttribute("fill", "none");
      const stroke = e.sev === "HIGH" ? "#dc2626" : e.sev === "MEDIUM" ? "#d97706" : "#475569";
      path.setAttribute("stroke", stroke);
      path.setAttribute("stroke-width", e.sev ? "2.2" : "1.6");
      viewport.appendChild(path);
    });

    positioned.forEach(({ node, x, y, allKidsCount }) => {
      const g = document.createElementNS(ns, "g");
      g.setAttribute("class", "g-card");
      g.setAttribute("transform", `translate(${x},${y})`);
      g.style.cursor = "pointer";

      const sev = topSeverity(node);
      const isSelected = node.guid === selectedGuid;
      const borderColor = isSelected ? "#38bdf8" : sev === "HIGH" ? "#dc2626" : sev === "MEDIUM" ? "#d97706" : sev === "LOW" ? "#0284c7" : "#334155";
      const fillColor = isSelected ? "#172554" : node.synthetic ? "#1e293b" : "#0f172a";

      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("width", CARD_W);
      rect.setAttribute("height", CARD_H);
      rect.setAttribute("rx", "8");
      rect.setAttribute("fill", fillColor);
      rect.setAttribute("stroke", borderColor);
      rect.setAttribute("stroke-width", isSelected || sev ? "2" : "1.2");
      g.appendChild(rect);

      if (sev) {
        const bar = document.createElementNS(ns, "rect");
        bar.setAttribute("width", "5");
        bar.setAttribute("height", CARD_H);
        bar.setAttribute("rx", "2");
        bar.setAttribute("fill", borderColor);
        g.appendChild(bar);
      }

      const title = document.createElementNS(ns, "text");
      title.setAttribute("x", "14");
      title.setAttribute("y", "22");
      title.setAttribute("fill", "#f8fafc");
      title.setAttribute("font-size", "13");
      title.setAttribute("font-weight", "600");
      title.setAttribute("font-family", "monospace");
      title.textContent = trunc(exeName(node.image), 22);
      g.appendChild(title);

      const sub = document.createElementNS(ns, "text");
      sub.setAttribute("x", "14");
      sub.setAttribute("y", "40");
      sub.setAttribute("fill", "#94a3b8");
      sub.setAttribute("font-size", "11");
      sub.setAttribute("font-family", "monospace");
      sub.textContent = `PID ${node.pid}` + (node.user ? ` • ${trunc(node.user.split("\\").pop(), 14)}` : "");
      g.appendChild(sub);

      const tagText = sev || (node.synthetic ? "MISSING PARENT" : "");
      if (tagText) {
        const tag = document.createElementNS(ns, "text");
        tag.setAttribute("x", "14");
        tag.setAttribute("y", "55");
        tag.setAttribute("fill", sev === "HIGH" ? "#f87171" : sev === "MEDIUM" ? "#fbbf24" : sev === "LOW" ? "#38bdf8" : "#64748b");
        tag.setAttribute("font-size", "9.5");
        tag.setAttribute("font-weight", "700");
        tag.textContent = tagText;
        g.appendChild(tag);
      }

      const netCount = (node.network_connections || []).length;
      if (netCount > 0) {
        const netTag = document.createElementNS(ns, "text");
        netTag.setAttribute("x", CARD_W - 14);
        netTag.setAttribute("y", "55");
        netTag.setAttribute("text-anchor", "end");
        netTag.setAttribute("fill", "#22d3ee");
        netTag.setAttribute("font-size", "10");
        netTag.setAttribute("font-weight", "700");
        netTag.textContent = `NET: ${netCount}`;
        g.appendChild(netTag);
      }

      g.onclick = (e) => {
        e.stopPropagation();
        selectedGuid = node.guid;
        showDetails(node);
        render();
      };

      if (allKidsCount > 0) {
        const btnG = document.createElementNS(ns, "g");
        btnG.setAttribute("transform", `translate(${CARD_W}, ${CARD_H / 2})`);
        const circle = document.createElementNS(ns, "circle");
        circle.setAttribute("r", "10");
        circle.setAttribute("fill", "#1e293b");
        circle.setAttribute("stroke", "#475569");
        btnG.appendChild(circle);

        const txt = document.createElementNS(ns, "text");
        txt.setAttribute("text-anchor", "middle");
        txt.setAttribute("dy", "3.5");
        txt.setAttribute("fill", "#e2e8f0");
        txt.setAttribute("font-size", "11");
        txt.setAttribute("font-weight", "700");
        txt.textContent = collapsedGuids.has(node.guid) ? `+${allKidsCount}` : "−";
        btnG.appendChild(txt);

        btnG.onclick = (e) => {
          e.stopPropagation();
          if (collapsedGuids.has(node.guid)) collapsedGuids.delete(node.guid);
          else collapsedGuids.add(node.guid);
          render();
        };
        g.appendChild(btnG);
      }

      viewport.appendChild(g);
    });

    container.appendChild(svg);

    const ctrls = document.createElement("div");
    ctrls.className = "graph-controls";
    ctrls.innerHTML = `
      <button class="secondary" onclick="zoomBy(1.2)">+</button>
      <button class="secondary" onclick="zoomBy(0.8)">−</button>
      <button class="secondary" onclick="resetView()">Reset View</button>
    `;
    container.appendChild(ctrls);
  }

  function zoomBy(f) {
    pan.scale = Math.min(2.2, Math.max(0.3, pan.scale * f));
    const vp = document.getElementById("viewport");
    if (vp) vp.setAttribute("transform", `translate(${pan.x},${pan.y}) scale(${pan.scale})`);
  }

  function resetView() {
    pan = { x: 30, y: 30, scale: 1 };
    const vp = document.getElementById("viewport");
    if (vp) vp.setAttribute("transform", `translate(${pan.x},${pan.y}) scale(${pan.scale})`);
  }

  function renderTreeNode(node, isRoot, q, onlySusp) {
    const wrapper = document.createElement("div");
    wrapper.className = isRoot ? "root-node" : "node";
    const row = document.createElement("div");
    row.className = "node-row" + (node.guid === selectedGuid ? " selected" : "");
    const visibleChildren = (node.children || []).filter(c => treeMatches(c, q, onlySusp));
    const hasChildren = visibleChildren.length > 0;
    const toggle = document.createElement("span");
    toggle.className = "toggle";
    toggle.textContent = hasChildren ? "▼" : "•";
    const sev = topSeverity(node);
    const netCount = (node.network_connections || []).length;
    const label = document.createElement("span");
    label.innerHTML = `<span class="exe">${escHtml(exeName(node.image))}</span> <span class="pid">(PID: ${escHtml(node.pid)})</span> ` +
      (sev ? `<span class="badge ${sev}">${sev}</span> ` : "") +
      (netCount > 0 ? `<span class="badge NET">NET: ${netCount}</span> ` : "") +
      (node.synthetic ? `<span class="badge MISSING">MISSING PARENT</span>` : "");
    row.appendChild(toggle);
    row.appendChild(label);
    wrapper.appendChild(row);
    if (hasChildren) {
      const childBox = document.createElement("div");
      childBox.className = "children";
      visibleChildren.forEach(c => childBox.appendChild(renderTreeNode(c, false, q, onlySusp)));
      wrapper.appendChild(childBox);
      toggle.onclick = (e) => {
        e.stopPropagation();
        const collapsed = childBox.classList.toggle("collapsed");
        toggle.textContent = collapsed ? "▶" : "▼";
      };
    }
    row.onclick = () => {
      selectedGuid = node.guid;
      showDetails(node);
      render();
    };
    return wrapper;
  }

  function renderTimeline(container, q, onlySusp) {
    const scroll = document.createElement("div");
    scroll.className = "scroll-pane";
    const rows = appData.timeline.filter(n =>
      matchesQuery(n, q) && (!onlySusp || (n.findings && n.findings.length > 0))
    );
    if (rows.length === 0) {
      scroll.innerHTML = `<p style="color:#94a3b8;">No matching process events found.</p>`;
      container.appendChild(scroll);
      return;
    }
    const table = document.createElement("table");
    table.className = "timeline-table";
    table.innerHTML = `<thead><tr><th>UTC Time</th><th>Severity</th><th>Process</th><th>PID</th><th>Net</th><th>User</th></tr></thead>`;
    const tbody = document.createElement("tbody");
    rows.forEach(n => {
      const tr = document.createElement("tr");
      if (n.guid === selectedGuid) tr.className = "selected";
      const sev = topSeverity(n);
      const netCount = (n.network_connections || []).length;
      tr.innerHTML = `
        <td>${escHtml(n.utc_time || "-")}</td>
        <td>${sev ? `<span class="badge ${sev}">${sev}</span>` : "-"}</td>
        <td><b>${escHtml(exeName(n.image))}</b></td>
        <td>${escHtml(n.pid)}</td>
        <td>${netCount > 0 ? `<span class="badge NET">${netCount}</span>` : "-"}</td>
        <td>${escHtml(n.user || "-")}</td>
      `;
      tr.onclick = () => {
        selectedGuid = n.guid;
        showDetails(n);
        render();
      };
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    scroll.appendChild(table);
    container.appendChild(scroll);
  }

  function showDetails(n) {
    const sev = topSeverity(n);
    let alertHtml = "";
    if (n.findings && n.findings.length > 0) {
      alertHtml = `<div class="alert-box ${sev}">` +
        `<div class="detail-label" style="color:#fde68a;">Suspicious Indicators (${n.findings.length})</div>` +
        n.findings.map(f => `<div class="alert-item"><span class="badge ${f.severity}">${f.severity}</span> <b>${escHtml(f.rule)}:</b> ${escHtml(f.reason)}</div>`).join("") +
        `</div>`;
    }

    let netHtml = "";
    if (n.network_connections && n.network_connections.length > 0) {
      netHtml = `<div class="detail-row"><div class="detail-label" style="color:#22d3ee;">Network Connections (${n.network_connections.length})</div>` +
        `<div class="detail-val">` +
        n.network_connections.map(c =>
          `${escHtml((c.protocol || "tcp").toUpperCase())} ${c.initiated === "true" ? "→" : "←"} <b>${escHtml(c.dest_ip)}:${escHtml(c.dest_port)}</b>` +
          (c.dest_host ? ` (${escHtml(c.dest_host)})` : "")
        ).join("<br>") +
        `</div></div>`;
    }

    const fields = [
      ["Executable (Image)", n.image],
      ["Command Line", n.command_line || "(none)"],
      ["Parent Image", n.parent_image || "(unknown)"],
      ["PID / Parent PID", `${n.pid} / ${n.parent_pid || "N/A"}`],
      ["ProcessGuid", n.guid],
      ["ParentProcessGuid", n.parent_guid || "(root / unknown)"],
      ["User", n.user || "(not captured)"],
      ["UTC Timestamp", n.utc_time || "(not captured)"],
      ["Integrity Level", n.integrity_level || "(not captured)"],
      ["Hashes", n.hashes || "(not captured)"],
      ["Terminal Session ID", n.terminal_session_id || "(not captured)"]
    ];
    const rawCopy = Object.assign({}, n);
    delete rawCopy.children;
    document.getElementById("detail-container").innerHTML =
      `<h3 style="margin-top:0;color:#38bdf8;">${escHtml(exeName(n.image))} (PID: ${escHtml(n.pid)})</h3>` +
      alertHtml +
      netHtml +
      fields.map(([k, v]) => `<div class="detail-row"><div class="detail-label">${k}</div><div class="detail-val">${escHtml(v)}</div></div>`).join("") +
      `<details style="margin-top:14px;"><summary style="cursor:pointer;color:#38bdf8;font-size:13px;">Raw Sysmon Telemetry (JSON)</summary><pre>${escHtml(JSON.stringify(rawCopy, null, 2))}</pre></details>`;
  }

  function render() {
    const container = document.getElementById("left-container");
    const q = document.getElementById("search-input").value.trim().toLowerCase();
    container.innerHTML = "";

    if (currentView === "timeline") {
      renderTimeline(container, q, suspiciousOnly);
      return;
    }

    const filteredRoots = appData.roots.filter(r =>
      ((r.children && r.children.length > 0) || suspiciousOnly || q) && treeMatches(r, q, suspiciousOnly)
    );
    if (filteredRoots.length === 0) {
      container.innerHTML = `<div class="scroll-pane"><p style="color:#94a3b8;">No matching process trees found.</p></div>`;
      return;
    }

    if (currentView === "graph") {
      renderGraph(container, filteredRoots, q, suspiciousOnly);
    } else {
      const scroll = document.createElement("div");
      scroll.className = "scroll-pane";
      filteredRoots.forEach(r => scroll.appendChild(renderTreeNode(r, true, q, suspiciousOnly)));
      container.appendChild(scroll);
    }
  }

  async function loadData() {
    document.getElementById("left-container").innerHTML = `<div class="scroll-pane">Loading telemetry...</div>`;
    try {
      const res = await fetch("/api/trees");
      appData = await res.json();
      document.getElementById("stats-bar").textContent =
        `Total Processes: ${appData.total_nodes}  |  Flagged Suspicious: ${appData.flagged_count}`;
      render();
    } catch (err) {
      document.getElementById("left-container").innerHTML = `<div class="scroll-pane">Error loading telemetry: ${escHtml(err)}</div>`;
    }
  }

  loadData();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode("utf-8"))
        elif self.path == "/api/trees":
            nodes = bt.load_sysmon_events(bt.ALERTS_FILE, bt.AGENT_ID)
            roots = bt.build_hierarchy(nodes)
            for r in roots:
                detect.annotate_tree(r)

            timeline = []
            for n in nodes.values():
                if not n.get("synthetic"):
                    item = {k: v for k, v in n.items() if k != "children"}
                    timeline.append(item)
            timeline.sort(key=lambda x: x.get("utc_time", ""), reverse=True)
            flagged_count = sum(1 for n in timeline if n.get("findings"))

            payload = json.dumps({
                "total_nodes": len(timeline),
                "flagged_count": flagged_count,
                "roots": roots,
                "timeline": timeline
            })
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    print(f"Falcon-Style Process Explorer running at http://0.0.0.0:{PORT}")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
