/**
 * Project Doomsday — Live Interactive Topology Canvas, Telemetry Chart,
 * Pop-up Notifications, AI Inspector w/ Feature Contributions, File Transfer Log,
 * 3-Step Auto-Healing Playbook, and Exportable Security Containment Report.
 */

const state = {
  data: null,
  selectedNodeId: "device-4",
  hoveredNodeId: null,
  viewMode: "full",
  minRiskFilter: 0,
  scopeFilter: "all",
  seenNotifSeq: 0,
  camera: { x: 0, y: 0, scale: 1 },
  targetCamera: { x: 0, y: 0, scale: 1 },
  dragging: false,
  dragStart: { x: 0, y: 0 },
  animPhase: 0,
  remediating: false,
};

const canvas = document.getElementById("topology-canvas");
const ctx = canvas.getContext("2d");
const canvasWrap = document.getElementById("canvas-wrap");
const tooltip = document.getElementById("node-tooltip");
const chartCanvas = document.getElementById("telemetry-chart");
const chartCtx = chartCanvas.getContext("2d");

/* ---------------- API Helpers (Python backend with automatic Vercel static fallback) ---------------- */

let useClientSim = false;
let clientSim = null;

function ensureClientSim() {
  if (!clientSim && window.ClientNetworkSimulator) {
    clientSim = new window.ClientNetworkSimulator();
  }
  useClientSim = true;
  return clientSim;
}

async function apiGet(url) {
  if (useClientSim) {
    const sim = ensureClientSim();
    return url === "/api/state" ? sim.tick() : sim.getState();
  }
  try {
    const res = await fetch(url, { cache: "no-store" });
    const ctype = res.headers.get("content-type") || "";
    if (!res.ok || !ctype.includes("application/json")) {
      throw new Error("Static host mode");
    }
    return await res.json();
  } catch (err) {
    const sim = ensureClientSim();
    return sim.getState();
  }
}

async function apiPost(url, payload = {}) {
  let data;
  if (useClientSim) {
    data = ensureClientSim().handlePost(url, payload);
  } else {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const ctype = res.headers.get("content-type") || "";
      if (!res.ok || !ctype.includes("application/json")) {
        throw new Error("Static host mode");
      }
      data = await res.json();
    } catch (err) {
      data = ensureClientSim().handlePost(url, payload);
    }
  }
  applyState(data);
  return data;
}

async function pollState() {
  try {
    const data = await apiGet("/api/state");
    applyState(data);
  } catch (err) {
    // Ignore transient poll errors
  }
}

/* ---------------- State Application & UI ---------------- */

function applyState(data) {
  if (!data || !data.nodes) return;
  state.data = data;

  updateKPIs(data);
  updateScenarioBanner(data);
  updateHubClusterList(data);
  updateInspector(data);
  updateTransferLog(data);
  updateEventFeed(data);
  drawTelemetryChart(data.telemetry_history || []);
  processNotifications(data.notifications || []);

  if (!document.getElementById("report-modal").classList.contains("hidden")) {
    renderReportModal(data.report);
  }

  document.getElementById("toggle-auto-isolate").checked = !!data.auto_isolate;
}

function updateKPIs(data) {
  const s = data.stats;
  document.getElementById("kpi-total").textContent = s.total_nodes;
  document.getElementById("kpi-safe").textContent = s.safe_nodes;
  document.getElementById("kpi-suspicious").textContent = s.suspicious_nodes;
  document.getElementById("kpi-compromised").textContent = s.compromised_nodes;
  document.getElementById("kpi-isolated").textContent = s.isolated_nodes;
  const mm = s.model_metrics;
  document.getElementById("kpi-acc").textContent = mm
    ? `${mm.f1_score}% / ${mm.accuracy}%`
    : `${s.detection_accuracy}%`;
}

function updateScenarioBanner(data) {
  const pill = document.getElementById("stage-pill");
  const desc = document.getElementById("stage-desc");
  const hubTag = document.getElementById("hub-integrity-tag");
  const targetNode = (data.nodes || []).find((n) => n.id === data.active_target_id);
  const targetName = targetNode ? targetNode.label : "Device 4";

  pill.className = "stage-pill";
  if (data.scenario_stage === "attack_detected") {
    pill.classList.add("stage-attack");
    pill.textContent = `ALERT [${(data.active_attack_type || "attack").toUpperCase()}]: ${targetName.toUpperCase()}`;
    desc.textContent = `Active threat detected on ${targetName}. AI Defense evaluating containment...`;
    hubTag.textContent = "ELEVATED LOAD";
    hubTag.className = "mini-tag danger";
  } else if (data.scenario_stage === "isolated") {
    pill.classList.add("stage-isolated");
    pill.textContent = `CONTAINED: ${targetName.toUpperCase()} ISOLATED`;
    desc.textContent = `${targetName} severed from network. Project File Hub & peers protected. Ready to run Remediation Playbook.`;
    hubTag.textContent = "HUB PROTECTED";
    hubTag.className = "mini-tag safe";
  } else if (data.scenario_stage === "resolved") {
    pill.classList.add("stage-resolved");
    pill.textContent = `RESOLVED: ${targetName.toUpperCase()} CLEAN`;
    desc.textContent = `Hacker tunnel terminated, ${targetName} remediated, and safe Project File Hub link restored.`;
    hubTag.textContent = "HUB SECURE";
    hubTag.className = "mini-tag safe";
  } else {
    pill.textContent = "STATUS: HEALTHY NETWORK";
    desc.textContent = "Devices 1–4 sharing project files normally via Project File Hub.";
    hubTag.textContent = "HUB SECURE";
    hubTag.className = "mini-tag safe";
  }
}

function updateHubClusterList(data) {
  const container = document.getElementById("hub-devices-list");
  const ids = ["project-hub", "device-1", "device-2", "device-3", "device-4", "hacker-c2"];
  const nodeMap = new Map(data.nodes.map((n) => [n.id, n]));

  container.innerHTML = "";
  for (const id of ids) {
    const n = nodeMap.get(id);
    if (!n) continue;
    const row = document.createElement("div");
    row.className = `hub-dev-row ${state.selectedNodeId === id ? "selected" : ""}`;
    row.onclick = () => {
      state.selectedNodeId = id;
      updateInspector(data);
      updateHubClusterList(data);
    };

    const tel = n.telemetry;
    let subText = `${n.ip} · ${tel.file_req_per_min} req/m · ${tel.outbound_mbps} MB/s`;
    if (id === "hacker-c2") {
      subText =
        data.scenario_stage === "attack_detected"
          ? `${n.ip} · ACTIVE C2 TUNNEL`
          : n.status === "compromised"
          ? `${n.ip} · BLOCKED AT PERIMETER`
          : `${n.ip} · External (No Tunnel)`;
    }

    row.innerHTML = `
      <div class="dev-meta">
        <span class="dev-name">${n.label}</span>
        <span class="dev-sub">${subText}</span>
      </div>
      <span class="status-pill st-${n.status}">${n.status}</span>
    `;
    container.appendChild(row);
  }
}

function updateInspector(data) {
  const box = document.getElementById("node-inspector");
  const node = data.nodes.find((n) => n.id === state.selectedNodeId) || data.nodes[0];
  if (!node) return;

  const mm = data.stats && data.stats.model_metrics;
  if (mm) {
    document.getElementById("model-metrics-tag").textContent = `F1 ${mm.f1_score}% · ${mm.avg_inference_ms}ms`;
  }

  const tel = node.telemetry;
  const riskColor =
    node.risk_score >= 75 ? "#f87171" : node.risk_score >= 45 ? "#fbbf24" : "#2dd4bf";

  const benchHtml = mm
    ? `<div class="model-bench-strip" title="Validated against ${mm.samples_tested} labeled test vectors">
        <div><span>Accuracy</span><strong>${mm.accuracy}%</strong></div>
        <div><span>Precision</span><strong>${mm.precision}%</strong></div>
        <div><span>Recall</span><strong>${mm.recall}%</strong></div>
        <div><span>F1 Score</span><strong>${mm.f1_score}%</strong></div>
      </div>`
    : "";

  const contribs = (node.contributions || []).filter((c) => c.pct > 0);
  const contribHtml = contribs.length
    ? `<div style="font-size:11px;font-weight:700;color:#94a3b8;margin-top:4px;">FEATURE CONTRIBUTION BREAKDOWN</div>
       <div class="contrib-list">
         ${contribs
           .map(
             (c) => `
           <div class="contrib-row">
             <div class="contrib-head"><span>${c.label} (${c.value})</span><strong>+${c.pct}%</strong></div>
             <div class="contrib-bar-bg"><div class="contrib-bar-fill" style="width:${c.pct}%"></div></div>
           </div>`
           )
           .join("")}
       </div>`
    : "";

  const reasonsHtml =
    node.reasons && node.reasons.length
      ? `<ul class="reasons-list">${node.reasons.map((r) => `<li>${r}</li>`).join("")}</ul>`
      : `<div style="color:#94a3b8;font-size:11px;margin:6px 0 8px;">No behavioral anomalies detected by Isolation Forest.</div>`;

  const showIsolate = !node.isolated && node.id !== "project-hub" && node.id !== "hacker-c2";
  const showResolve = node.compromised || node.isolated;

  box.innerHTML = `
    ${benchHtml}
    <div class="insp-top">
      <div>
        <div style="font-weight:700;font-size:14px;">${node.label}</div>
        <div style="color:#94a3b8;font-size:11px;">${node.ip} · ${node.host_type.toUpperCase()}</div>
      </div>
      <div class="risk-badge" style="color:${riskColor};">Risk ${node.risk_score}/100</div>
    </div>
    <div class="insp-grid">
      <div class="insp-metric"><span>File Demand</span><strong>${tel.file_req_per_min} req/min</strong></div>
      <div class="insp-metric"><span>Outbound Traffic</span><strong>${tel.outbound_mbps} MB/s</strong></div>
      <div class="insp-metric"><span>Failed Logins</span><strong>${tel.failed_logins}</strong></div>
      <div class="insp-metric"><span>Status</span><strong style="text-transform:uppercase;">${node.status}</strong></div>
    </div>
    ${contribHtml}
    <div style="font-size:11px;font-weight:700;color:#94a3b8;">AI EXPLAINABILITY</div>
    ${reasonsHtml}
    <div class="insp-actions">
      ${showIsolate ? `<button class="btn btn-isolate" onclick="isolateNode('${node.id}')">🛡️ Isolate Node</button>` : ""}
      ${showResolve ? `<button class="btn btn-resolve" onclick="runRemediationPlaybook('${node.id}')">✅ Resolve Issue</button>` : ""}
      ${node.isolated && !node.compromised ? `<button class="btn btn-secondary" onclick="restoreNode('${node.id}')">🔗 Restore Link</button>` : ""}
    </div>
  `;
}

function updateTransferLog(data) {
  const el = document.getElementById("transfer-log");
  const list = data.file_transfers || [];
  el.innerHTML = list
    .slice(0, 12)
    .map((tx) => {
      const cls = tx.outcome.includes("DENIED")
        ? "tx-denied"
        : tx.outcome.includes("FLAGGED")
        ? "tx-flagged"
        : "";
      const outColor = tx.outcome.includes("DENIED")
        ? "#fca5a5"
        : tx.outcome.includes("FLAGGED")
        ? "#fcd34d"
        : "#5eead4";
      return `
        <div class="transfer-row ${cls}">
          <div>
            <strong>${tx.device}</strong> · ${tx.action} <code>${tx.file}</code> (${tx.size})
          </div>
          <span class="tx-outcome" style="color:${outColor};">${tx.outcome}</span>
        </div>`;
    })
    .join("");
}

function updateEventFeed(data) {
  const feed = document.getElementById("event-feed");
  const events = data.events || [];
  document.getElementById("event-count-tag").textContent = `${events.length} events`;

  feed.innerHTML = events
    .slice(0, 20)
    .map(
      (ev) => `
      <div class="event-item sev-${ev.severity}">
        <span class="event-time">${ev.time}</span>
        <span>${ev.message}</span>
      </div>`
    )
    .join("");
}

/* ---------------- 3-Step Auto-Healing Remediation Playbook ---------------- */

async function runRemediationPlaybook(nodeId) {
  if (state.remediating) return;
  const targetId = nodeId || (state.data && state.data.active_target_id) || "device-4";
  state.selectedNodeId = targetId;
  state.remediating = true;

  const box = document.getElementById("playbook-container");
  const steps = [
    "1. Killing Hacker C2 Socket (185.220.101.42) & dropping sessions",
    "2. Purging malicious payload & rotating Project Hub access tokens",
    "3. Re-verifying ML baseline (<20 Risk) & restoring safe Hub link",
  ];

  box.classList.remove("hidden");
  const renderPlaybook = (activeIdx) => {
    box.innerHTML = `
      <div class="playbook-title">AUTO-HEALING REMEDIATION PLAYBOOK (${targetId.toUpperCase()})</div>
      ${steps
        .map((label, i) => {
          const cls = i < activeIdx ? "done" : i === activeIdx ? "active" : "";
          const icon = i < activeIdx ? "✔" : i === activeIdx ? "⏳" : "○";
          return `<div class="play-step ${cls}">${icon} ${label}</div>`;
        })
        .join("")}
    `;
  };

  renderPlaybook(0);
  await new Promise((r) => setTimeout(r, 450));
  renderPlaybook(1);
  await new Promise((r) => setTimeout(r, 450));
  renderPlaybook(2);
  await new Promise((r) => setTimeout(r, 450));

  await apiPost("/api/resolve", { node_id: targetId });
  renderPlaybook(3);
  state.remediating = false;
  setTimeout(() => box.classList.add("hidden"), 3500);
}

/* ---------------- Pop-up Notifications ---------------- */

function processNotifications(notifications) {
  for (const n of notifications) {
    if (n.seq > state.seenNotifSeq) {
      state.seenNotifSeq = n.seq;
      showToast(n);
    }
  }
}

function showToast(notif) {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  const cls =
    notif.severity === "warning"
      ? "toast-warning"
      : notif.severity === "success"
      ? "toast-success"
      : "";
  toast.className = `toast ${cls}`;

  let actionBtns = "";
  if (notif.action === "manual_isolate" || notif.action === "auto_isolating") {
    actionBtns += `<button class="btn btn-isolate" onclick="isolateNode('${notif.node_id}')">🛡️ Isolate Now</button>`;
  }
  if (notif.action === "view_report") {
    actionBtns += `<button class="btn btn-report" onclick="openReportModal()">📋 Check Security Report</button>`;
    actionBtns += `<button class="btn btn-resolve" onclick="runRemediationPlaybook('${notif.node_id}')">✅ Resolve Issue</button>`;
  }
  actionBtns += `<button class="btn btn-secondary" onclick="this.closest('.toast').remove()">Dismiss</button>`;

  toast.innerHTML = `
    <div class="toast-header">
      <span class="toast-title">${notif.title}</span>
      <button class="toast-close" onclick="this.closest('.toast').remove()">✕</button>
    </div>
    <div class="toast-msg">${notif.message}</div>
    <div class="toast-actions">${actionBtns}</div>
  `;

  container.prepend(toast);
  while (container.children.length > 3) {
    container.lastElementChild.remove();
  }
  if (notif.severity === "success") {
    setTimeout(() => toast.remove(), 12000);
  }
}

/* ---------------- Security Report Modal & Export ---------------- */

function openReportModal() {
  if (state.data && state.data.report) {
    renderReportModal(state.data.report);
  }
  document.getElementById("report-modal").classList.remove("hidden");
}

function closeReportModal() {
  document.getElementById("report-modal").classList.add("hidden");
}

function exportReportJson() {
  if (!state.data || !state.data.report) return;
  const payload = {
    report: state.data.report,
    model_metrics: state.data.stats.model_metrics,
    recent_file_transfers: state.data.file_transfers,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `project-doomsday-report-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function renderReportModal(report) {
  if (!report) return;
  document.getElementById("report-timestamp").textContent = `Generated: ${report.generated_at}`;
  const isDanger = report.scenario_stage === "attack_detected";

  const peerRows = (report.peer_devices || [])
    .map(
      (p) => `
      <tr>
        <td>${p.label}</td>
        <td>${p.ip}</td>
        <td><span class="status-pill st-${p.status}">${p.status}</span></td>
        <td>${p.risk_score}/100</td>
      </tr>`
    )
    .join("");

  const comp = report.comparison;
  const d4 = report.compromised_device;

  document.getElementById("report-body").innerHTML = `
    <div class="report-banner ${isDanger ? "danger" : ""}">
      <strong>Containment Status:</strong> ${report.containment_status}<br/>
      <strong>Attack Vector:</strong> ${(report.attack_type || "exfiltration").toUpperCase()}<br/>
      <strong>Hacker Access Verification:</strong> ${report.hacker_access_status}<br/>
      <strong>Project File Hub (${report.hub_ip}):</strong> ${report.hub_status}
    </div>

    <div class="report-grid">
      <div class="report-box">
        <h4>Target Node (${d4.label})</h4>
        <div>IP: <strong>${d4.ip}</strong></div>
        <div>Isolated: <strong>${d4.isolated ? "YES (Quarantined)" : "NO"}</strong></div>
        <div>ML Risk Score: <strong>${d4.risk_score}/100</strong></div>
      </div>
      <div class="report-box">
        <h4>Peer Devices Protection</h4>
        <div>Devices 1–3 Status: <strong>${report.peer_devices_safe ? "100% SAFE & OPERATIONAL" : "CHECK"}</strong></div>
        <div>Unauthorized Hub Access: <strong>BLOCKED</strong></div>
        <div>Lateral Spread: <strong>0 Nodes Affected</strong></div>
      </div>
    </div>

    <div>
      <h4 style="font-size:12px;color:#94a3b8;margin-bottom:6px;text-transform:uppercase;">Connected Project Devices Verification</h4>
      <table class="report-table">
        <thead><tr><th>Device</th><th>IP Address</th><th>Status</th><th>Risk Score</th></tr></thead>
        <tbody>${peerRows}</tbody>
      </table>
    </div>

    <div>
      <h4 style="font-size:12px;color:#94a3b8;margin-bottom:6px;text-transform:uppercase;">Parallel Defense Comparison (With vs. Without AI)</h4>
      <table class="report-table">
        <thead><tr><th>Metric</th><th>With Project Doomsday AI</th><th>Without Defense</th></tr></thead>
        <tbody>
          <tr><td>Project File Hub Breached</td><td><strong style="color:#34d399;">No (Protected)</strong></td><td style="color:#f87171;">Yes (Full Compromise)</td></tr>
          <tr><td>Devices Infected</td><td><strong>0 Peer Devices</strong></td><td style="color:#f87171;">${comp.without_defense.peers_infected} Devices</td></tr>
          <tr><td>Project Files Exfiltrated</td><td><strong>${comp.with_doomsday.files_exfiltrated}</strong></td><td style="color:#f87171;">${comp.without_defense.files_exfiltrated}</td></tr>
          <tr><td>AI Detection Latency</td><td><strong>${comp.with_doomsday.detection_time_ms} ms</strong></td><td style="color:#f87171;">${comp.without_defense.detection_time_ms}</td></tr>
        </tbody>
      </table>
    </div>
  `;
}

/* ---------------- Telemetry Chart ---------------- */

function drawTelemetryChart(history) {
  const w = chartCanvas.clientWidth || 330;
  const h = 120;
  if (chartCanvas.width !== w) chartCanvas.width = w;
  chartCanvas.height = h;

  chartCtx.clearRect(0, 0, w, h);
  if (!history.length) return;

  const pad = { l: 34, r: 10, t: 14, b: 18 };
  const pw = w - pad.l - pad.r;
  const ph = h - pad.t - pad.b;

  const maxVal = Math.max(60, ...history.map((d) => Math.max(d.device4_req, d.total_mbps)));

  chartCtx.strokeStyle = "#1e293b";
  chartCtx.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const y = pad.t + (ph * i) / 3;
    chartCtx.beginPath();
    chartCtx.moveTo(pad.l, y);
    chartCtx.lineTo(w - pad.r, y);
    chartCtx.stroke();
  }

  const drawSeries = (getter, color) => {
    chartCtx.strokeStyle = color;
    chartCtx.lineWidth = 2;
    chartCtx.beginPath();
    history.forEach((pt, idx) => {
      const x = pad.l + (pw * idx) / Math.max(history.length - 1, 1);
      const y = pad.t + ph - (Math.min(getter(pt), maxVal) / maxVal) * ph;
      if (idx === 0) chartCtx.moveTo(x, y);
      else chartCtx.lineTo(x, y);
    });
    chartCtx.stroke();
  };

  drawSeries((d) => d.total_mbps, "#2dd4bf");
  drawSeries((d) => d.device4_req, "#f59e0b");

  chartCtx.fillStyle = "#94a3b8";
  chartCtx.font = "10px Segoe UI";
  chartCtx.fillText(Math.round(maxVal), 4, pad.t + 8);
  chartCtx.fillText("0", 14, pad.t + ph);

  chartCtx.fillStyle = "#2dd4bf";
  chartCtx.fillText("● Net MB/s", pad.l + 4, 11);
  chartCtx.fillStyle = "#f59e0b";
  chartCtx.fillText("● Target Req/m", pad.l + 76, 11);
}

/* ---------------- Topology Canvas Renderer ---------------- */

function fitCameraToMode(mode) {
  const cw = canvas.width;
  const ch = canvas.height;
  if (!cw || !ch) return;

  if (mode === "hub") {
    // Generous right & bottom padding so Hacker C2 (x=1265) and Device 3 (y=550) never clip or overlap legend
    const minX = 765;
    const maxX = 1345;
    const minY = 300;
    const maxY = 610;
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    const scale = Math.min((cw - 60) / (maxX - minX), (ch - 135) / (maxY - minY));
    state.targetCamera = {
      x: cw / 2 - cx * scale,
      y: (ch - 85) / 2 - cy * scale - 6,
      scale,
    };
  } else {
    const scale = Math.min((cw - 40) / 1180, (ch - 70) / 680);
    const cx = 740;
    const cy = 415;
    state.targetCamera = {
      x: cw / 2 - cx * scale,
      y: ch / 2 - cy * scale - 14,
      scale,
    };
  }
  state.camera = { ...state.targetCamera };
}

function resizeCanvas() {
  const rect = canvasWrap.getBoundingClientRect();
  canvas.width = rect.width;
  canvas.height = rect.height;
  fitCameraToMode(state.viewMode);
}

function screenToWorld(sx, sy) {
  return {
    x: (sx - state.camera.x) / state.camera.scale,
    y: (sy - state.camera.y) / state.camera.scale,
  };
}

function getNodeRadius(node) {
  if (node.id === "project-hub" || node.id === "dev-vpc") return 18;
  if (node.node_class === "network") return 13;
  if (node.node_class === "subnet") return 12;
  return 9.5;
}

function getNodeColors(node) {
  if (node.status === "compromised") {
    return { fill: "#ef4444", ring: "#fca5a5", glow: "rgba(239,68,68,0.65)" };
  }
  if (node.status === "isolated") {
    return { fill: "#7e22ce", ring: "#f59e0b", glow: "rgba(168,85,247,0.55)" };
  }
  if (node.status === "suspicious") {
    return { fill: "#f59e0b", ring: "#fde047", glow: "rgba(245,158,11,0.55)" };
  }
  if (node.node_type === "managed") {
    return { fill: "#1d6fe8", ring: "#60a5fa", glow: "rgba(37,99,235,0.35)" };
  }
  if (node.node_type === "cloud") {
    return { fill: "#626d96", ring: "#94a3b8", glow: null };
  }
  if (node.node_type === "unmanaged") {
    return { fill: "#475569", ring: "#94a3b8", glow: null };
  }
  const hasAmberHalo = node.cluster === "fan-a" || node.cluster === "fan-b" || node.cluster === "bridge";
  return {
    fill: "#1fd6bf",
    ring: hasAmberHalo && parseInt(node.id.slice(-1), 10) % 2 === 0 ? "#eab308" : "#2dd4bf",
    glow: null,
  };
}

function drawNodeGlyph(c, node, r) {
  c.save();
  c.strokeStyle = "rgba(9, 14, 26, 0.85)";
  c.fillStyle = "rgba(9, 14, 26, 0.85)";
  c.lineWidth = 1.5;

  if (node.host_type === "hacker") {
    c.beginPath();
    c.moveTo(0, -r * 0.52);
    c.lineTo(r * 0.5, r * 0.42);
    c.lineTo(-r * 0.5, r * 0.42);
    c.closePath();
    c.stroke();
  } else if (node.host_type === "fileserver") {
    c.strokeRect(-r * 0.45, -r * 0.32, r * 0.9, r * 0.65);
    c.beginPath();
    c.moveTo(-r * 0.45, -r * 0.08);
    c.lineTo(r * 0.45, -r * 0.08);
    c.stroke();
  } else if (node.host_type === "workstation" && node.is_project_core) {
    c.strokeRect(-r * 0.42, -r * 0.36, r * 0.84, r * 0.55);
    c.beginPath();
    c.moveTo(-r * 0.25, r * 0.35);
    c.lineTo(r * 0.25, r * 0.35);
    c.stroke();
  } else if (node.cluster === "fan-a" || node.cluster === "bridge") {
    c.beginPath();
    c.moveTo(0, -r * 0.42);
    c.lineTo(r * 0.38, r * 0.32);
    c.lineTo(-r * 0.38, r * 0.32);
    c.closePath();
    c.stroke();
  }
  c.restore();
}

function renderTopology() {
  state.animPhase += 0.025;
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  if (!state.data) {
    requestAnimationFrame(renderTopology);
    return;
  }

  state.camera.x += (state.targetCamera.x - state.camera.x) * 0.16;
  state.camera.y += (state.targetCamera.y - state.camera.y) * 0.16;
  state.camera.scale += (state.targetCamera.scale - state.camera.scale) * 0.16;

  const nodes = state.data.nodes;
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const edges = state.data.edges;

  const visibleNodeIds = new Set(
    nodes
      .filter((n) => {
        if (state.scopeFilter === "project-core" && !n.is_project_core) return false;
        if (n.risk_score < state.minRiskFilter && !n.is_project_core) return false;
        return true;
      })
      .map((n) => n.id)
  );

  ctx.save();
  ctx.translate(state.camera.x, state.camera.y);
  ctx.scale(state.camera.scale, state.camera.scale);

  if (visibleNodeIds.has("project-hub")) {
    ctx.save();
    ctx.strokeStyle = "rgba(59, 130, 246, 0.28)";
    ctx.fillStyle = "rgba(30, 58, 138, 0.09)";
    ctx.setLineDash([6, 5]);
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.roundRect(775, 315, 295, 275, 18);
    ctx.fill();
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = "rgba(147, 197, 253, 0.72)";
    ctx.font = "bold 11px Segoe UI";
    ctx.fillText("PROJECT FILE HUB CLUSTER (4 DEVICES)", 792, 334);
    ctx.restore();
  }

  for (const e of edges) {
    if (e.status === "dormant") continue;
    if (!visibleNodeIds.has(e.source) || !visibleNodeIds.has(e.target)) continue;
    const s = nodeMap.get(e.source);
    const t = nodeMap.get(e.target);
    if (!s || !t) continue;

    ctx.save();
    if (e.status === "blocked") {
      ctx.strokeStyle = "rgba(239, 68, 68, 0.85)";
      ctx.lineWidth = 2.2;
      ctx.setLineDash([6, 6]);
    } else if (e.status === "attack") {
      ctx.strokeStyle = "rgba(239, 68, 68, 0.95)";
      ctx.lineWidth = 3.0;
    } else if (e.kind === "project") {
      ctx.strokeStyle = "rgba(45, 212, 191, 0.72)";
      ctx.lineWidth = 2.2;
    } else if (e.kind === "bridge") {
      ctx.strokeStyle = "rgba(234, 179, 8, 0.34)";
      ctx.lineWidth = 1.0;
    } else {
      ctx.strokeStyle = "rgba(148, 163, 184, 0.26)";
      ctx.lineWidth = 0.9;
    }

    ctx.beginPath();
    ctx.moveTo(s.x, s.y);
    ctx.lineTo(t.x, t.y);
    ctx.stroke();
    ctx.setLineDash([]);

    if (e.status === "blocked" && (e.kind === "project" || e.source === "device-4" || e.target === "device-4" || e.id.startsWith("e-brute-"))) {
      const mx = (s.x + t.x) / 2;
      const my = (s.y + t.y) / 2;
      ctx.fillStyle = "#7f1d1d";
      ctx.strokeStyle = "#ef4444";
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.roundRect(mx - 28, my - 9, 56, 18, 5);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#fecaca";
      ctx.font = "bold 9px Segoe UI";
      ctx.textAlign = "center";
      ctx.fillText("ISOLATED", mx, my + 3);
    }

    if (e.status === "active" && e.kind === "project") {
      const p = (state.animPhase * 0.65) % 1;
      const px = s.x + (t.x - s.x) * p;
      const py = s.y + (t.y - s.y) * p;
      ctx.fillStyle = "#5eead4";
      ctx.beginPath();
      ctx.arc(px, py, 3, 0, Math.PI * 2);
      ctx.fill();
    } else if (e.status === "attack") {
      for (let k = 0; k < 3; k++) {
        const p = (state.animPhase * 1.6 + k * 0.33) % 1;
        const px = s.x + (t.x - s.x) * p;
        const py = s.y + (t.y - s.y) * p;
        ctx.fillStyle = "#fca5a5";
        ctx.beginPath();
        ctx.arc(px, py, 3.8, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.restore();
  }

  for (const node of nodes) {
    if (!visibleNodeIds.has(node.id)) continue;
    const r = getNodeRadius(node);
    const cols = getNodeColors(node);
    const isSelected = state.selectedNodeId === node.id;
    const isHovered = state.hoveredNodeId === node.id;

    ctx.save();
    ctx.translate(node.x, node.y);

    if (node.status === "compromised") {
      const pulseR = r + 5 + Math.sin(state.animPhase * 4) * 3;
      ctx.strokeStyle = "rgba(239, 68, 68, 0.75)";
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(0, 0, pulseR, 0, Math.PI * 2);
      ctx.stroke();
    }

    if (isSelected || isHovered) {
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.arc(0, 0, r + 3.5, 0, Math.PI * 2);
      ctx.stroke();
    } else if (cols.ring) {
      ctx.strokeStyle = cols.ring;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(0, 0, r + 1.5, 0, Math.PI * 2);
      ctx.stroke();
    }

    if (cols.glow) {
      ctx.shadowColor = cols.glow;
      ctx.shadowBlur = 12;
    }

    ctx.fillStyle = cols.fill;
    ctx.beginPath();
    ctx.arc(0, 0, r, 0, Math.PI * 2);
    ctx.fill();
    ctx.shadowBlur = 0;

    drawNodeGlyph(ctx, node, r);

    const showLabel =
      node.is_project_core ||
      ["dev-nat", "dev-vpc", "dev-internet-a", "dev-internet-b", "core-hub-a", "core-hub-b"].includes(node.id) ||
      isHovered ||
      isSelected;

    if (showLabel) {
      ctx.font = node.id === "project-hub" ? "bold 11px Segoe UI" : "600 10px Segoe UI";
      ctx.textAlign = "center";
      ctx.fillStyle = "rgba(9, 14, 26, 0.85)";
      const tw = ctx.measureText(node.label).width + 10;
      ctx.fillRect(-tw / 2, r + 5, tw, 15);
      ctx.fillStyle = node.status === "compromised" ? "#fca5a5" : "#e2e8f0";
      ctx.fillText(node.label, 0, r + 16);
    }

    ctx.restore();
  }

  ctx.restore();
  requestAnimationFrame(renderTopology);
}

/* ---------------- Canvas Interactions ---------------- */

function findNodeAtScreen(sx, sy) {
  if (!state.data) return null;
  const w = screenToWorld(sx, sy);
  let best = null;
  let bestDist = Infinity;
  for (const n of state.data.nodes) {
    if (state.scopeFilter === "project-core" && !n.is_project_core) continue;
    const r = getNodeRadius(n) + 6;
    const d = Math.hypot(n.x - w.x, n.y - w.y);
    if (d <= r && d < bestDist) {
      best = n;
      bestDist = d;
    }
  }
  return best;
}

canvas.addEventListener("mousedown", (e) => {
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;
  const hit = findNodeAtScreen(sx, sy);
  if (hit) {
    state.selectedNodeId = hit.id;
    updateInspector(state.data);
    updateHubClusterList(state.data);
    return;
  }
  state.dragging = true;
  state.dragStart = { x: e.clientX - state.targetCamera.x, y: e.clientY - state.targetCamera.y };
});

window.addEventListener("mousemove", (e) => {
  if (state.dragging) {
    state.targetCamera.x = e.clientX - state.dragStart.x;
    state.targetCamera.y = e.clientY - state.dragStart.y;
    state.camera.x = state.targetCamera.x;
    state.camera.y = state.targetCamera.y;
    return;
  }
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;
  if (sx < 0 || sy < 0 || sx > rect.width || sy > rect.height) {
    tooltip.classList.add("hidden");
    return;
  }
  const hit = findNodeAtScreen(sx, sy);
  state.hoveredNodeId = hit ? hit.id : null;
  if (hit) {
    tooltip.classList.remove("hidden");
    tooltip.style.left = `${Math.min(sx + 14, rect.width - 230)}px`;
    tooltip.style.top = `${Math.max(sy - 10, 10)}px`;
    tooltip.innerHTML = `
      <strong>${hit.label}</strong> (${hit.ip})<br/>
      Status: <strong>${hit.status.toUpperCase()}</strong> · Risk: <strong>${hit.risk_score}/100</strong><br/>
      File Traffic: ${hit.telemetry.file_req_per_min} req/min · ${hit.telemetry.outbound_mbps} MB/s
    `;
  } else {
    tooltip.classList.add("hidden");
  }
});

window.addEventListener("mouseup", () => {
  state.dragging = false;
});

canvas.addEventListener(
  "wheel",
  (e) => {
    e.preventDefault();
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const newScale = Math.max(0.45, Math.min(3.5, state.targetCamera.scale * factor));
    const ratio = newScale / state.targetCamera.scale;
    state.targetCamera.x = sx - (sx - state.targetCamera.x) * ratio;
    state.targetCamera.y = sy - (sy - state.targetCamera.y) * ratio;
    state.targetCamera.scale = newScale;
  },
  { passive: false }
);

/* ---------------- Action Bindings ---------------- */

window.isolateNode = (id) => apiPost("/api/isolate", { node_id: id });
window.restoreNode = (id) => apiPost("/api/restore", { node_id: id });
window.resolveNode = (id) => apiPost("/api/resolve", { node_id: id });
window.runRemediationPlaybook = runRemediationPlaybook;
window.openReportModal = openReportModal;

document.getElementById("btn-sim-attack").onclick = () => {
  const scenario = document.getElementById("attack-scenario-select").value || "exfiltration";
  state.selectedNodeId =
    scenario === "bruteforce" ? "dev-internet-a" : scenario === "ddos" ? "core-hub-a" : "device-4";
  apiPost("/api/simulate/attack", { scenario });
};
document.getElementById("btn-isolate-d4").onclick = () => {
  const tid = (state.data && state.data.active_target_id) || "device-4";
  apiPost("/api/isolate", { node_id: tid });
};
document.getElementById("btn-resolve-d4").onclick = () => {
  const tid = (state.data && state.data.active_target_id) || "device-4";
  runRemediationPlaybook(tid);
};
document.getElementById("btn-random-attack").onclick = () => apiPost("/api/simulate/random-attack");
document.getElementById("btn-reset").onclick = () => apiPost("/api/reset");

document.getElementById("btn-open-report").onclick = openReportModal;
document.getElementById("btn-close-report").onclick = closeReportModal;
document.getElementById("modal-btn-close").onclick = closeReportModal;
document.getElementById("modal-btn-export-json").onclick = exportReportJson;
document.getElementById("modal-btn-print").onclick = () => window.print();
document.getElementById("modal-btn-resolve").onclick = async () => {
  const tid = (state.data && state.data.active_target_id) || "device-4";
  await runRemediationPlaybook(tid);
  openReportModal();
};

document.getElementById("toggle-auto-isolate").onchange = (e) => {
  apiPost("/api/auto-isolate", { enabled: e.target.checked });
};

document.getElementById("btn-toggle-sidebar").onclick = () => {
  const ws = document.getElementById("workspace");
  const collapsed = ws.classList.toggle("sidebar-collapsed");
  document.getElementById("btn-toggle-sidebar").textContent = collapsed ? "⇄ Show Panel" : "⇄ Hide Panel";
  setTimeout(resizeCanvas, 220);
};

document.getElementById("view-full").onclick = () => {
  state.viewMode = "full";
  state.scopeFilter = "all";
  document.getElementById("filter-scope").value = "all";
  document.getElementById("view-full").classList.add("active");
  document.getElementById("view-hub").classList.remove("active");
  fitCameraToMode("full");
};

document.getElementById("view-hub").onclick = () => {
  state.viewMode = "hub";
  document.getElementById("view-hub").classList.add("active");
  document.getElementById("view-full").classList.remove("active");
  fitCameraToMode("hub");
};

document.getElementById("btn-zoom-in").onclick = () => {
  state.targetCamera.scale = Math.min(3.5, state.targetCamera.scale * 1.2);
};
document.getElementById("btn-zoom-out").onclick = () => {
  state.targetCamera.scale = Math.max(0.45, state.targetCamera.scale * 0.82);
};
document.getElementById("btn-zoom-fit").onclick = () => fitCameraToMode(state.viewMode);

document.getElementById("btn-apply-filter").onclick = () => {
  state.minRiskFilter = parseInt(document.getElementById("filter-risk").value, 10) || 0;
  state.scopeFilter = document.getElementById("filter-scope").value;
  if (state.scopeFilter === "project-core") {
    fitCameraToMode("hub");
  }
};

/* ---------------- Init ---------------- */

window.addEventListener("resize", resizeCanvas);
resizeCanvas();
pollState();
setInterval(pollState, 1000);
requestAnimationFrame(renderTopology);
