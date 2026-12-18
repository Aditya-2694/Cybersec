/**
 * Project Doomsday — Dual-Section AI Network Defense Command Center
 * Section 1: Simulated Data (133-node radial topology, 4 scenarios, File Hub log, Report)
 * Section 2: Real Devices (Authorized host agent enrollment, HMAC telemetry, AI scoring, autonomous defense)
 */

const state = {
  activeSection: "simulated", // simulated | real
  activeRealSubView: "agents", // agents | hub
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

  // Real Devices section state
  realServerUrl: window.location.origin.startsWith("http") && !window.location.hostname.includes("vercel.app")
    ? window.location.origin
    : "http://127.0.0.1:8050",
  realServerOnline: false,
  realData: null,
  selectedRealId: null,
  seenRealNotifSeq: 0,
  lastEnrollCommands: null,

  // Project Hub section state
  hubData: null,
  activeRepo: "project-alpha",
  hubExpandedFile: null,
  hubCleared: false,
};

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const canvas = document.getElementById("topology-canvas");
const ctx = canvas.getContext("2d");
const canvasWrap = document.getElementById("canvas-wrap");
const tooltip = document.getElementById("node-tooltip");
const chartCanvas = document.getElementById("telemetry-chart");
const chartCtx = chartCanvas.getContext("2d");

const realCanvas = document.getElementById("real-topology-canvas");
const realCtx = realCanvas.getContext("2d");
const realCanvasWrap = document.getElementById("real-canvas-wrap");
const realChartCanvas = document.getElementById("real-telemetry-chart");
const realChartCtx = realChartCanvas.getContext("2d");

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

/* ---------------- Section Mode Switching ---------------- */

function switchSection(mode) {
  state.activeSection = mode === "real" ? "real" : "simulated";
  const isSim = state.activeSection === "simulated";
  const isReal = state.activeSection === "real";
  const isHubSub = isReal && state.activeRealSubView === "hub";

  document.getElementById("tab-sim-mode").classList.toggle("active", isSim);
  document.getElementById("tab-real-mode").classList.toggle("active", isReal);

  document.getElementById("section-simulated").classList.toggle("hidden", !isSim);
  document.getElementById("section-real").classList.toggle("hidden", !isReal);

  document.getElementById("sim-kpi-strip").classList.toggle("hidden", !isSim);
  document.getElementById("real-kpi-strip").classList.toggle("hidden", !isReal || isHubSub);
  document.getElementById("hub-kpi-strip").classList.toggle("hidden", !isHubSub);

  setTimeout(() => {
    if (isReal && state.activeRealSubView === "agents") resizeRealCanvas();
    else if (isSim) resizeCanvas();
  }, 30);
}

function switchRealSubView(sub) {
  state.activeRealSubView = sub === "hub" ? "hub" : "agents";
  const isHub = state.activeRealSubView === "hub";

  document.getElementById("subtab-real-agents").classList.toggle("active", !isHub);
  document.getElementById("subtab-real-hub").classList.toggle("active", isHub);

  document.getElementById("real-subview-agents").classList.toggle("hidden", isHub);
  document.getElementById("section-hub").classList.toggle("hidden", !isHub);

  if (state.activeSection === "real") {
    document.getElementById("real-kpi-strip").classList.toggle("hidden", isHub);
    document.getElementById("hub-kpi-strip").classList.toggle("hidden", !isHub);
  }

  if (isHub) {
    pollHubState();
  } else {
    setTimeout(resizeRealCanvas, 30);
  }
}

/* ---------------- SECTION 1: Simulated State Application & UI ---------------- */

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
  document.getElementById("badge-sim-count").textContent = s.total_nodes;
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
  const atk = (data.active_attack_type || "exfiltration").toLowerCase();

  // Scenario-aware descriptions: never mention assets/victims belonging to a
  // different attack type than the one currently running.
  const isolatedDesc = {
    exfiltration: `${targetName} severed from network. Project File Hub egress cut — no files can leave. Ready to run Remediation Playbook.`,
    worm: `${targetName} severed from network. Lateral spread to Devices 1–3 stopped — peers safe. Ready to run Remediation Playbook.`,
    bruteforce: `${targetName} severed from network. Brute-force attempts against the Project File Hub now fail. Ready to run Remediation Playbook.`,
    ddos: `${targetName} severed from network. Flood traffic sinkholed — core services stay online. Ready to run Remediation Playbook.`,
  };
  const resolvedDesc = {
    exfiltration: `Exfiltration blocked on ${targetName}, C2 tunnel terminated, and safe Project File Hub link restored.`,
    worm: `Worm payload purged on ${targetName}, Devices 1–3 confirmed clean, and normal cluster traffic restored.`,
    bruteforce: `Credential stuffing stopped at ${targetName}, and Project File Hub login verified.`,
    ddos: `Flood drained from ${targetName}, packet loss normalized, and core network services fully restored.`,
  };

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
    desc.textContent = isolatedDesc[atk] || `${targetName} severed from network. Threat traffic dropped and segment contained. Ready to run Remediation Playbook.`;
    hubTag.textContent = "HUB PROTECTED";
    hubTag.className = "mini-tag safe";
  } else if (data.scenario_stage === "resolved") {
    pill.classList.add("stage-resolved");
    pill.textContent = `RESOLVED: ${targetName.toUpperCase()} CLEAN`;
    desc.textContent = resolvedDesc[atk] || `Threat cleared on ${targetName}, services restored, and normal network traffic resumed.`;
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

function renderContributionBars(contribs) {
  const list = (contribs || []).filter((c) => c.pct > 0);
  if (!list.length) return "";
  return `
    <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-top:4px;">FEATURE CONTRIBUTION BREAKDOWN</div>
    <div class="contrib-list">
      ${list
        .map(
          (c) => `
        <div class="contrib-row">
          <div class="contrib-head"><span>${c.label} (${c.value})</span><strong>+${c.pct}%</strong></div>
          <div class="contrib-bar-bg"><div class="contrib-bar-fill" style="width:${c.pct}%"></div></div>
        </div>`
        )
        .join("")}
    </div>`;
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

  const contribHtml = renderContributionBars(node.contributions);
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
  await new Promise((r) => setTimeout(r, 420));
  renderPlaybook(1);
  await new Promise((r) => setTimeout(r, 420));
  renderPlaybook(2);
  await new Promise((r) => setTimeout(r, 420));

  await apiPost("/api/resolve", { node_id: targetId });
  renderPlaybook(3);
  state.remediating = false;
  setTimeout(() => box.classList.add("hidden"), 3500);
}

/* ---------------- Pop-up Notifications (Shared across Simulated & Real) ---------------- */

function processNotifications(notifications) {
  for (const n of notifications) {
    if (n.seq > state.seenNotifSeq) {
      state.seenNotifSeq = n.seq;
      showToast(n, false);
    }
  }
}

function processRealNotifications(notifications) {
  for (const n of notifications) {
    if (n.seq > state.seenRealNotifSeq) {
      state.seenRealNotifSeq = n.seq;
      showToast(n, true);
    }
  }
}

function showToast(notif, isReal = false) {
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
  if (isReal) {
    if (notif.action === "isolate_real") {
      actionBtns += `<button class="btn btn-isolate" onclick="realAction('${notif.device_id}', 'ISOLATE')">🛡️ Isolate Host</button>`;
    }
    if (notif.action === "resolve_real" || notif.action === "auto_defended") {
      actionBtns += `<button class="btn btn-resolve" onclick="realAction('${notif.device_id}', 'RESOLVE')">✅ Resolve Host</button>`;
    }
  } else {
    if (notif.action === "manual_isolate" || notif.action === "auto_isolating") {
      actionBtns += `<button class="btn btn-isolate" onclick="isolateNode('${notif.node_id}')">🛡️ Isolate Now</button>`;
    }
    if (notif.action === "view_report") {
      actionBtns += `<button class="btn btn-report" onclick="openReportModal()">📋 Check Security Report</button>`;
      actionBtns += `<button class="btn btn-resolve" onclick="runRemediationPlaybook('${notif.node_id}')">✅ Resolve Issue</button>`;
    }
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

/* ---------------- Telemetry Charts ---------------- */

function drawGenericChart(cEl, c2d, history, getA, getB, labelA, labelB, heightPx = 120) {
  const w = cEl.clientWidth || 330;
  if (cEl.width !== w) cEl.width = w;
  cEl.height = heightPx;

  c2d.clearRect(0, 0, w, heightPx);
  if (!history || !history.length) return;

  const pad = { l: 34, r: 10, t: 14, b: 18 };
  const pw = w - pad.l - pad.r;
  const ph = heightPx - pad.t - pad.b;

  const maxVal = Math.max(20, ...history.map((d) => Math.max(getA(d), getB(d))));

  c2d.strokeStyle = "rgba(148,163,184,0.14)";
  c2d.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const y = pad.t + (ph * i) / 3;
    c2d.beginPath();
    c2d.moveTo(pad.l, y);
    c2d.lineTo(w - pad.r, y);
    c2d.stroke();
  }

  const drawSeries = (getter, color) => {
    c2d.strokeStyle = color;
    c2d.lineWidth = 2;
    c2d.beginPath();
    history.forEach((pt, idx) => {
      const x = pad.l + (pw * idx) / Math.max(history.length - 1, 1);
      const y = pad.t + ph - (Math.min(getter(pt), maxVal) / maxVal) * ph;
      if (idx === 0) c2d.moveTo(x, y);
      else c2d.lineTo(x, y);
    });
    c2d.stroke();
  };

  drawSeries(getA, "#2dd4bf");
  drawSeries(getB, "#f59e0b");

  c2d.fillStyle = "#94a3b8";
  c2d.font = "10px Segoe UI";
  c2d.fillText(Math.round(maxVal), 4, pad.t + 8);
  c2d.fillText("0", 14, pad.t + ph);

  c2d.fillStyle = "#2dd4bf";
  c2d.fillText(`● ${labelA}`, pad.l + 4, 11);
  c2d.fillStyle = "#f59e0b";
  c2d.fillText(`● ${labelB}`, pad.l + 90, 11);
}

function drawTelemetryChart(history) {
  drawGenericChart(
    chartCanvas,
    chartCtx,
    history,
    (d) => d.total_mbps,
    (d) => d.device4_req,
    "Net MB/s",
    "Target Req/m",
    120
  );
}

/* ---------------- Simulated Topology Canvas Renderer ---------------- */

function fitCameraToMode(mode) {
  const cw = canvas.width;
  const ch = canvas.height;
  if (!cw || !ch) return;

  if (mode === "hub") {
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
  if (!rect.width || !rect.height) return;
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
  if (node.status === "compromised") return { fill: "#ef4444", ring: "#fca5a5", glow: "rgba(239,68,68,0.65)" };
  if (node.status === "isolated") return { fill: "#7e22ce", ring: "#f59e0b", glow: "rgba(168,85,247,0.55)" };
  if (node.status === "suspicious") return { fill: "#f59e0b", ring: "#fde047", glow: "rgba(245,158,11,0.55)" };
  if (node.node_type === "managed") return { fill: "#1d6fe8", ring: "#60a5fa", glow: "rgba(37,99,235,0.35)" };
  if (node.node_type === "cloud") return { fill: "#626d96", ring: "#94a3b8", glow: null };
  if (node.node_type === "unmanaged") return { fill: "#475569", ring: "#94a3b8", glow: null };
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

  if (state.activeSection === "real") {
    renderRealTopology();
    requestAnimationFrame(renderTopology);
    return;
  }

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
      ctx.fillStyle = "rgba(5, 7, 15, 0.85)";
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

/* ---------------- SECTION 2: Real Devices Logic & Canvas ---------------- */

function resizeRealCanvas() {
  const rect = realCanvasWrap.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  realCanvas.width = rect.width;
  realCanvas.height = rect.height;
}

async function pollRealState() {
  const base = (document.getElementById("real-server-url").value || state.realServerUrl).trim().replace(/\/+$/, "");
  state.realServerUrl = base;

  const dlLink = document.getElementById("btn-download-agent");
  if (dlLink) {
    dlLink.href = `${base}/api/real/download-agent`;
  }

  try {
    const res = await fetch(`${base}/api/real/state`, { cache: "no-store" });
    const ctype = res.headers.get("content-type") || "";
    if (!res.ok || !ctype.includes("application/json")) {
      throw new Error("Non-JSON response");
    }
    const rdata = await res.json();
    state.realServerOnline = true;
    state.realData = rdata;
    applyRealState(rdata);
  } catch (err) {
    state.realServerOnline = false;
    updateRealOfflineBanner();
  }
}

function updateRealOfflineBanner() {
  const pill = document.getElementById("real-conn-pill");
  const desc = document.getElementById("real-conn-desc");
  pill.className = "stage-pill stage-attack";
  pill.textContent = "CENTRAL SERVER: OFFLINE";
  desc.textContent = `Cannot reach ${state.realServerUrl}/api/real/state. Run "python server.py" locally to enroll and monitor real computers.`;
  const dlLink = document.getElementById("btn-download-agent");
  if (dlLink) dlLink.href = "/doomsday_agent.py";
}

function applyRealState(rdata) {
  const pill = document.getElementById("real-conn-pill");
  const desc = document.getElementById("real-conn-desc");
  pill.className = "stage-pill stage-resolved";
  pill.textContent = "CENTRAL AGENT SERVER: CONNECTED";
  desc.textContent = "Authorized hosts send HMAC-SHA256 signed telemetry; Isolation Forest scores & enforces defense autonomously.";

  const s = rdata.stats;
  document.getElementById("rkpi-enrolled").textContent = s.enrolled;
  document.getElementById("rkpi-online").textContent = s.online;
  document.getElementById("rkpi-suspicious").textContent = s.suspicious;
  document.getElementById("rkpi-compromised").textContent = s.compromised;
  document.getElementById("rkpi-isolated").textContent = s.isolated;

  const badge = document.getElementById("badge-real-count");
  badge.textContent = s.compromised > 0 ? `${s.compromised} Threat!` : `${s.online} Live`;
  badge.classList.toggle("alert", s.compromised > 0 || s.suspicious > 0);

  document.getElementById("real-mesh-tag").textContent = `${s.online}/${s.enrolled} Online`;
  document.getElementById("toggle-real-autodefend").checked = !!rdata.auto_defend;

  const devices = rdata.devices || [];
  if (!state.selectedRealId && devices.length) {
    state.selectedRealId = devices[0].device_id;
  }

  updateRealPipeline(devices);
  updateRealTable(devices);
  updateRealInspector(devices);
  updateRealFeed(rdata.events || []);
  processRealNotifications(rdata.notifications || []);

  const selected = devices.find((d) => d.device_id === state.selectedRealId) || devices[0];
  if (selected && selected.history) {
    drawGenericChart(
      realChartCanvas,
      realChartCtx,
      selected.history,
      (d) => d.outbound_mbps,
      (d) => d.risk_score,
      "Out MB/s",
      "Risk Score",
      110
    );
  } else {
    realChartCtx.clearRect(0, 0, realChartCanvas.width, realChartCanvas.height);
  }
}

function updateRealPipeline(devices) {
  const anyEnrolled = devices.length > 0;
  const anyOnline = devices.some((d) => d.online);
  const anyThreat = devices.some((d) => d.status === "suspicious" || d.status === "compromised");
  const anyDefended = devices.some((d) => d.isolated || (d.enforcement_state || "").includes("ENFORCED") || (d.enforcement_state || "").includes("QUARANTINED") || (d.enforcement_state || "").includes("RESTORED"));

  const setPipe = (id, active, alert = false) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = `pipe-step${alert ? " alert" : active ? " active" : ""}`;
  };

  setPipe("pipe-1", anyEnrolled);
  setPipe("pipe-2", anyOnline);
  setPipe("pipe-3", anyOnline);
  setPipe("pipe-4", anyOnline);
  setPipe("pipe-5", anyThreat || anyDefended, anyThreat);
  setPipe("pipe-6", anyDefended, devices.some((d) => d.isolated));
}

function updateRealTable(devices) {
  const tbody = document.getElementById("real-devices-tbody");
  if (!devices.length) {
    tbody.innerHTML = `<tr><td colspan="8" style="color:#94a3b8;text-align:center;padding:24px;">No real computers authorized yet. Use <strong>Authorize &amp; Install Agent</strong> on the right to enroll your first computer.</td></tr>`;
    return;
  }

  tbody.innerHTML = devices
    .map((d) => {
      const tel = d.telemetry || {};
      const selected = d.device_id === state.selectedRealId ? "selected" : "";
      const onlineDot = d.online ? "🟢" : "⚪";
      return `
        <tr class="${selected}" onclick="selectRealDevice('${d.device_id}')">
          <td><strong>${onlineDot} ${d.label}</strong><div style="font-size:10px;color:#94a3b8;">${d.role}</div></td>
          <td>${d.hostname}<div style="font-size:10px;color:#94a3b8;">${d.ip} · ${d.os}</div></td>
          <td>${d.cpu_pct}% / ${d.ram_pct}%</td>
          <td>${tel.outbound_mbps || 0} MB/s · ${tel.external_connections || 0} ext</td>
          <td><strong>${d.risk_score}/100</strong></td>
          <td><span class="status-pill st-${d.status}">${d.status}</span></td>
          <td style="font-size:10px;">${d.enforcement_state}</td>
          <td onclick="event.stopPropagation()">
            ${!d.isolated ? `<button class="btn btn-isolate btn-sm" onclick="realAction('${d.device_id}', 'ISOLATE')">Isolate</button>` : `<button class="btn btn-resolve btn-sm" onclick="realAction('${d.device_id}', 'RESOLVE')">Resolve</button>`}
            <button class="btn btn-ghost btn-sm" onclick="revokeRealDevice('${d.device_id}')" title="Revoke authorization">✕</button>
          </td>
        </tr>`;
    })
    .join("");
}

function updateRealInspector(devices) {
  const box = document.getElementById("real-inspector");
  const tag = document.getElementById("real-insp-tag");
  const dev = devices.find((d) => d.device_id === state.selectedRealId) || devices[0];

  if (!dev) {
    tag.textContent = "Select Host";
    box.innerHTML = `<div style="color:#94a3b8;font-size:12px;">Enroll and connect an authorized computer to inspect live CPU, sockets, AI risk breakdown, and trigger defense actions.</div>`;
    return;
  }

  tag.textContent = dev.online ? "ONLINE" : "OFFLINE";
  tag.className = `mini-tag ${dev.online ? "safe" : ""}`;

  const tel = dev.telemetry || {};
  const riskColor = dev.risk_score >= 75 ? "#f87171" : dev.risk_score >= 45 ? "#fbbf24" : "#2dd4bf";
  const contribHtml = renderContributionBars(dev.contributions);
  const reasonsHtml =
    dev.reasons && dev.reasons.length
      ? `<ul class="reasons-list">${dev.reasons.map((r) => `<li>${r}</li>`).join("")}</ul>`
      : `<div style="color:#94a3b8;font-size:11px;margin:6px 0 8px;">No host anomalies detected by Isolation Forest.</div>`;

  const ips = (dev.remote_ips || []).length
    ? `<div style="font-size:10.5px;color:#94a3b8;margin-bottom:8px;">External Peers: <code>${dev.remote_ips.slice(0, 5).join(", ")}</code></div>`
    : "";

  box.innerHTML = `
    <div class="insp-top">
      <div>
        <div style="font-weight:700;font-size:14px;">${dev.label}</div>
        <div style="color:#94a3b8;font-size:11px;">${dev.hostname} · ${dev.ip}</div>
      </div>
      <div class="risk-badge" style="color:${riskColor};">Risk ${dev.risk_score}/100</div>
    </div>
    <div class="insp-grid">
      <div class="insp-metric"><span>Outbound / Inbound</span><strong>${tel.outbound_mbps || 0} / ${tel.inbound_mbps || 0} MB/s</strong></div>
      <div class="insp-metric"><span>External Sockets</span><strong>${tel.external_connections || 0} active</strong></div>
      <div class="insp-metric"><span>Failed Logins</span><strong>${tel.failed_logins || 0}</strong></div>
      <div class="insp-metric"><span>Enforcement</span><strong style="font-size:10.5px;">${dev.enforcement_state}</strong></div>
    </div>
    ${ips}
    ${contribHtml}
    <div style="font-size:11px;font-weight:700;color:#94a3b8;">AI EXPLAINABILITY</div>
    ${reasonsHtml}
    <div class="insp-actions">
      ${!dev.isolated ? `<button class="btn btn-isolate" onclick="realAction('${dev.device_id}', 'ISOLATE')">🛡️ Isolate Host</button>` : ""}
      ${dev.isolated || dev.status !== "safe" ? `<button class="btn btn-resolve" onclick="realAction('${dev.device_id}', 'RESOLVE')">✅ Resolve &amp; Restore</button>` : ""}
    </div>
  `;
}

function updateRealFeed(events) {
  const feed = document.getElementById("real-event-feed");
  document.getElementById("real-event-count").textContent = `${events.length} events`;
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

function renderRealTopology() {
  const w = realCanvas.width;
  const h = realCanvas.height;
  if (!w || !h) return;

  realCtx.clearRect(0, 0, w, h);
  const cx = w / 2;
  const cy = h / 2;

  // Concentric radar rings
  realCtx.save();
  [65, 115].forEach((rad) => {
    realCtx.strokeStyle = "rgba(59, 130, 246, 0.14)";
    realCtx.setLineDash([4, 6]);
    realCtx.beginPath();
    realCtx.arc(cx, cy, rad, 0, Math.PI * 2);
    realCtx.stroke();
  });
  realCtx.setLineDash([]);

  const devices = (state.realData && state.realData.devices) || [];
  const radius = Math.min(w, h) * 0.34;

  // Draw links & nodes for enrolled real computers
  devices.forEach((dev, i) => {
    const ang = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(devices.length, 1);
    const dx = cx + radius * Math.cos(ang);
    const dy = cy + radius * Math.sin(ang);

    realCtx.save();
    if (dev.isolated) {
      realCtx.strokeStyle = "rgba(239, 68, 68, 0.9)";
      realCtx.lineWidth = 2.2;
      realCtx.setLineDash([6, 6]);
    } else if (dev.status === "compromised") {
      realCtx.strokeStyle = "rgba(239, 68, 68, 0.95)";
      realCtx.lineWidth = 2.8;
    } else if (dev.online) {
      realCtx.strokeStyle = "rgba(45, 212, 191, 0.72)";
      realCtx.lineWidth = 2;
    } else {
      realCtx.strokeStyle = "rgba(148, 163, 184, 0.25)";
      realCtx.lineWidth = 1.2;
    }
    realCtx.beginPath();
    realCtx.moveTo(cx, cy);
    realCtx.lineTo(dx, dy);
    realCtx.stroke();
    realCtx.setLineDash([]);

    // Moving heartbeat particle
    if (dev.online && !dev.isolated) {
      const p = (state.animPhase * 0.9 + i * 0.2) % 1;
      const px = dx + (cx - dx) * p;
      const py = dy + (cy - dy) * p;
      realCtx.fillStyle = dev.status === "compromised" ? "#fca5a5" : "#5eead4";
      realCtx.beginPath();
      realCtx.arc(px, py, 3, 0, Math.PI * 2);
      realCtx.fill();
    } else if (dev.isolated) {
      const mx = (cx + dx) / 2;
      const my = (cy + dy) / 2;
      realCtx.fillStyle = "#7f1d1d";
      realCtx.strokeStyle = "#ef4444";
      realCtx.beginPath();
      realCtx.roundRect(mx - 28, my - 9, 56, 18, 5);
      realCtx.fill();
      realCtx.stroke();
      realCtx.fillStyle = "#fecaca";
      realCtx.font = "bold 9px Segoe UI";
      realCtx.textAlign = "center";
      realCtx.fillText("ISOLATED", mx, my + 3);
    }

    // Device Circle
    const fill =
      dev.status === "compromised"
        ? "#ef4444"
        : dev.isolated
        ? "#7e22ce"
        : dev.status === "suspicious"
        ? "#f59e0b"
        : dev.online
        ? "#1fd6bf"
        : "#475569";

    if (dev.status === "compromised") {
      realCtx.strokeStyle = "rgba(239, 68, 68, 0.75)";
      realCtx.lineWidth = 2.5;
      realCtx.beginPath();
      realCtx.arc(dx, dy, 19 + Math.sin(state.animPhase * 4) * 3, 0, Math.PI * 2);
      realCtx.stroke();
    }

    realCtx.fillStyle = fill;
    realCtx.beginPath();
    realCtx.arc(dx, dy, 15, 0, Math.PI * 2);
    realCtx.fill();
    realCtx.strokeStyle = dev.device_id === state.selectedRealId ? "#ffffff" : "rgba(255,255,255,0.4)";
    realCtx.lineWidth = dev.device_id === state.selectedRealId ? 2.5 : 1.5;
    realCtx.stroke();

    realCtx.fillStyle = "#e2e8f0";
    realCtx.font = "bold 11px Segoe UI";
    realCtx.textAlign = "center";
    realCtx.fillText(`${dev.label} (${dev.risk_score})`, dx, dy + 28);
    realCtx.restore();
  });

  // Central Server Hub Node
  realCtx.fillStyle = state.realServerOnline ? "#2563eb" : "#64748b";
  realCtx.shadowColor = "rgba(59, 130, 246, 0.55)";
  realCtx.shadowBlur = 16;
  realCtx.beginPath();
  realCtx.arc(cx, cy, 22, 0, Math.PI * 2);
  realCtx.fill();
  realCtx.shadowBlur = 0;
  realCtx.strokeStyle = "#93c5fd";
  realCtx.lineWidth = 2;
  realCtx.stroke();

  realCtx.fillStyle = "#ffffff";
  realCtx.font = "bold 11px Segoe UI";
  realCtx.textAlign = "center";
  realCtx.fillText("Doomsday Central Server", cx, cy + 35);
  realCtx.restore();
}

window.selectRealDevice = (deviceId) => {
  state.selectedRealId = deviceId;
  if (state.realData) applyRealState(state.realData);
};

window.realAction = async (deviceId, action) => {
  const base = state.realServerUrl;
  const res = await fetch(`${base}/api/real/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ device_id: deviceId, action }),
  });
  const data = await res.json();
  state.realData = data;
  applyRealState(data);
};

window.revokeRealDevice = async (deviceId) => {
  const base = state.realServerUrl;
  const res = await fetch(`${base}/api/real/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ device_id: deviceId }),
  });
  const data = await res.json();
  state.realData = data;
  if (state.selectedRealId === deviceId) state.selectedRealId = null;
  applyRealState(data);
};

/* ---------------- Canvas Interactions (Simulated) ---------------- */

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
  if (state.activeSection !== "simulated") return;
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

/* ---------------- Event Bindings ---------------- */

window.isolateNode = (id) => apiPost("/api/isolate", { node_id: id });
window.restoreNode = (id) => apiPost("/api/restore", { node_id: id });
window.resolveNode = (id) => apiPost("/api/resolve", { node_id: id });
window.runRemediationPlaybook = runRemediationPlaybook;
window.openReportModal = openReportModal;

document.getElementById("tab-sim-mode").onclick = () => switchSection("simulated");
document.getElementById("tab-real-mode").onclick = () => switchSection("real");
document.getElementById("subtab-real-agents").onclick = () => switchRealSubView("agents");
document.getElementById("subtab-real-hub").onclick = () => switchRealSubView("hub");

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
  if (state.scopeFilter === "project-core") fitCameraToMode("hub");
};

// Real Devices Event Bindings
document.getElementById("real-server-url").value = state.realServerUrl;
document.getElementById("real-server-url").onchange = () => pollRealState();

document.getElementById("btn-open-enroll").onclick = () => {
  document.getElementById("enroll-name").focus();
};

document.getElementById("toggle-real-autodefend").onchange = async (e) => {
  try {
    const res = await fetch(`${state.realServerUrl}/api/real/auto-defend`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: e.target.checked }),
    });
    const data = await res.json();
    state.realData = data;
    applyRealState(data);
  } catch (err) {
    // Ignore when server offline
  }
};

document.getElementById("enroll-form").onsubmit = async (e) => {
  e.preventDefault();
  const name = document.getElementById("enroll-name").value.trim();
  const role = document.getElementById("enroll-role").value;
  const autoIso = document.getElementById("enroll-auto-iso").checked;
  const base = (document.getElementById("real-server-url").value || state.realServerUrl).trim().replace(/\/+$/, "");

  try {
    const res = await fetch(`${base}/api/real/enroll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, role, auto_isolate: autoIso, server_url: base }),
    });
    const out = await res.json();
    state.lastEnrollCommands = out;
    state.selectedRealId = out.device_id;
    document.getElementById("enroll-cmd-normal").textContent = out.install_command;
    document.getElementById("enroll-output").classList.remove("hidden");
    document.getElementById("enroll-name").value = "";
    if (out.state) {
      state.realData = out.state;
      applyRealState(out.state);
    }
  } catch (err) {
    showToast(
      {
        title: "Central Server Unreachable",
        message: `Start "python server.py" locally at ${base} to authorize and enroll real computers.`,
        severity: "critical",
      },
      false
    );
  }
};

document.getElementById("btn-copy-cmd").onclick = () => {
  if (state.lastEnrollCommands) {
    navigator.clipboard?.writeText(state.lastEnrollCommands.install_command);
  }
};
document.getElementById("btn-copy-test-cmd").onclick = () => {
  if (state.lastEnrollCommands) {
    navigator.clipboard?.writeText(state.lastEnrollCommands.test_anomaly_command);
  }
};
document.getElementById("btn-use-in-hub").onclick = () => {
  if (state.lastEnrollCommands) {
    setHubCredentials(state.lastEnrollCommands.device_id, state.lastEnrollCommands.token);
    switchSection("real");
    switchRealSubView("hub");
    verifyHubClearance();
  }
};

/* ---------------- SECTION 3: Zero-Trust Project Hub (GitHub Vault) ---------------- */

function loadHubCredentials() {
  const savedId = localStorage.getItem("dd_hub_device_id") || "";
  const savedTok = localStorage.getItem("dd_hub_device_token") || "";
  document.getElementById("hub-device-id").value = savedId;
  document.getElementById("hub-device-token").value = savedTok;
}

function setHubCredentials(devId, token) {
  document.getElementById("hub-device-id").value = devId || "";
  document.getElementById("hub-device-token").value = token || "";
  localStorage.setItem("dd_hub_device_id", devId || "");
  localStorage.setItem("dd_hub_device_token", token || "");
}

function getHubCredentials() {
  const device_id = document.getElementById("hub-device-id").value.trim();
  const token = document.getElementById("hub-device-token").value.trim();
  localStorage.setItem("dd_hub_device_id", device_id);
  localStorage.setItem("dd_hub_device_token", token);
  return { device_id, token };
}

function showHubFeedback(msg, isError = false) {
  const el = document.getElementById("hub-action-feedback");
  el.textContent = msg;
  el.className = `hub-feedback${isError ? " error" : ""}`;
  el.classList.remove("hidden");
}

async function pollHubState() {
  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/state`, { cache: "no-store" });
    const ctype = res.headers.get("content-type") || "";
    if (!res.ok || !ctype.includes("application/json")) return;
    const hdata = await res.json();
    state.hubData = hdata;
    applyHubState(hdata);
  } catch (err) {
    // Offline fallback ignored unless user interacts
  }
}

async function verifyHubClearance() {
  const { device_id, token } = getHubCredentials();
  const pill = document.getElementById("hub-gate-pill");
  const desc = document.getElementById("hub-gate-desc");

  if (!device_id || !token) {
    pill.className = "stage-pill";
    pill.textContent = "ZERO-TRUST GATE: VERIFY DEVICE";
    desc.textContent = "Enter your enrolled Device ID and Agent Token while doomsday_agent.py is running.";
    return false;
  }

  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/clearance`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_id, token }),
    });
    const out = await res.json();
    state.hubCleared = !!out.ok;
    pill.className = "stage-pill";
    if (out.ok) {
      pill.classList.add("stage-resolved");
      pill.textContent = `CLEARED: ${out.device_label.toUpperCase()} (${out.risk_score}/100)`;
      desc.textContent = `${out.message} You can safely push & pull project files.`;
    } else {
      pill.classList.add("stage-attack");
      pill.textContent = `BLOCKED: ${out.code || "DENIED"}`;
      desc.textContent = out.message || "Project Hub access denied.";
    }
    return !!out.ok;
  } catch (err) {
    pill.className = "stage-pill stage-attack";
    pill.textContent = "CENTRAL SERVER OFFLINE";
    desc.textContent = `Start "python server.py" at ${state.realServerUrl} to access Project Hub.`;
    return false;
  }
}

function applyHubState(hdata) {
  if (!hdata || !hdata.repos) return;
  const rep = hdata.report || {};

  document.getElementById("hkpi-repos").textContent = rep.total_repos ?? hdata.repos.length;
  document.getElementById("hkpi-files").textContent = rep.total_files ?? 0;
  document.getElementById("hkpi-cleared").textContent = rep.safe_devices_count ?? 0;
  document.getElementById("hkpi-blocked").textContent = rep.blocked_devices_count ?? 0;
  document.getElementById("hkpi-quarantined").textContent = rep.quarantined_uploads ?? 0;

  const hubBadge = document.getElementById("badge-hub-count");
  hubBadge.textContent = rep.blocked_devices_count > 0 ? `${rep.blocked_devices_count} Blocked` : `${rep.total_files || 0} Files`;
  hubBadge.classList.toggle("alert", (rep.blocked_devices_count || 0) > 0);

  // Repo selector
  const sel = document.getElementById("hub-repo-select");
  const prev = state.activeRepo;
  sel.innerHTML = hdata.repos
    .map((r) => `<option value="${escapeHtml(r.name)}">${escapeHtml(r.name)} (${r.files.length} files)</option>`)
    .join("");
  if (hdata.repos.some((r) => r.name === prev)) sel.value = prev;
  else if (hdata.repos.length) state.activeRepo = hdata.repos[0].name;
  document.getElementById("hub-repo-tag").textContent = state.activeRepo;

  // Files table
  const activeRepoObj = hdata.repos.find((r) => r.name === state.activeRepo) || hdata.repos[0];
  const tbody = document.getElementById("hub-files-tbody");
  const files = activeRepoObj ? activeRepoObj.files : [];

  if (!files.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="color:#94a3b8;text-align:center;padding:20px;">No files in this repository yet. Push your first file above!</td></tr>`;
  } else {
    tbody.innerHTML = files
      .map(
        (f) => `
      <tr>
        <td><strong>📄 ${escapeHtml(f.filename)}</strong></td>
        <td><code>v${f.latest_version}</code></td>
        <td>${escapeHtml(f.size_human)}</td>
        <td><code>${escapeHtml(f.sha_short)}</code></td>
        <td>${escapeHtml(f.uploaded_by)}</td>
        <td style="max-width:190px;overflow:hidden;text-overflow:ellipsis;" title="${escapeHtml(f.commit_message)}">${escapeHtml(f.commit_message)}</td>
        <td>
          <button class="btn btn-report btn-sm" onclick="pullHubFile('${escapeHtml(f.filename)}')">⬇ Pull</button>
          <button class="btn btn-secondary btn-sm" onclick="toggleHubVersions('${escapeHtml(f.filename)}')">🕒 (${f.versions.length})</button>
        </td>
      </tr>`
      )
      .join("");
  }

  // Version history drawer
  const drawer = document.getElementById("hub-versions-drawer");
  if (state.hubExpandedFile && files.some((x) => x.filename === state.hubExpandedFile)) {
    const fObj = files.find((x) => x.filename === state.hubExpandedFile);
    drawer.classList.remove("hidden");
    drawer.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <strong style="font-size:12px;">Version History: ${escapeHtml(fObj.filename)}</strong>
        <button class="btn btn-ghost btn-sm" onclick="toggleHubVersions(null)">✕</button>
      </div>
      ${fObj.versions
        .map(
          (v) => `
        <div class="hub-ver-row">
          <div><code>v${v.version}</code> · ${escapeHtml(v.size_human)} · <code>${escapeHtml(v.sha_short)}</code> · ${escapeHtml(v.uploaded_by)} · <em>${escapeHtml(v.commit_message)}</em></div>
          <div style="display:flex;gap:5px;">
            <button class="btn btn-secondary btn-sm" onclick="pullHubFile('${escapeHtml(fObj.filename)}', ${v.version})">⬇ v${v.version}</button>
            ${v.version !== fObj.latest_version ? `<button class="btn btn-isolate btn-sm" onclick="rollbackHubFile('${escapeHtml(fObj.filename)}', ${v.version})">↺ Restore</button>` : ""}
          </div>
        </div>`
        )
        .join("")}
    `;
  } else {
    drawer.classList.add("hidden");
  }

  // Zero-Trust Device Gate sidebar list
  const gateList = document.getElementById("hub-device-gate-list");
  const devs = (state.realData && state.realData.devices) || [];
  document.getElementById("hub-cleared-tag").textContent = `${rep.safe_devices_count || 0} Cleared`;
  if (!devs.length) {
    gateList.innerHTML = `<div style="color:#94a3b8;font-size:11.5px;">No real devices authorized yet.</div>`;
  } else {
    gateList.innerHTML = devs
      .map((d) => {
        const cleared = d.online && d.status === "safe" && !d.isolated;
        const badgeCls = cleared ? "st-safe" : d.isolated ? "st-isolated" : d.online ? "st-compromised" : "st-pending";
        const badgeTxt = cleared ? "CLEARED" : d.isolated ? "BLOCKED (ISOLATED)" : d.online ? d.status.toUpperCase() : "OFFLINE";
        return `
          <div class="hub-dev-row" onclick="document.getElementById('hub-device-id').value='${escapeHtml(d.device_id)}';verifyHubClearance();">
            <div class="dev-meta">
              <span class="dev-name">${escapeHtml(d.label)} <code style="font-size:10px;color:#94a3b8;">(${escapeHtml(d.device_id)})</code></span>
              <span class="dev-sub">${escapeHtml(d.ip)} · Risk ${d.risk_score}/100</span>
            </div>
            <span class="status-pill ${badgeCls}">${badgeTxt}</span>
          </div>`;
      })
      .join("");
  }

  // Quarantined Uploads Shield
  const qList = document.getElementById("hub-quarantine-list");
  const qItems = hdata.quarantined || [];
  document.getElementById("hub-q-tag").textContent = `${qItems.length} Blocked`;
  if (!qItems.length) {
    qList.innerHTML = `<div style="color:#94a3b8;font-size:11px;">No malicious uploads detected.</div>`;
  } else {
    qList.innerHTML = qItems
      .slice(0, 8)
      .map(
        (q) => `
      <div class="transfer-row tx-denied">
        <div><strong>${escapeHtml(q.filename)}</strong> (${escapeHtml(q.device)})<div style="font-size:10px;color:#fca5a5;">${escapeHtml(q.reason)}</div></div>
        <span class="tx-outcome" style="color:#fca5a5;">QUARANTINED</span>
      </div>`
      )
      .join("");
  }

  // Hub Audit Log
  const hFeed = document.getElementById("hub-event-feed");
  const hEvs = hdata.events || [];
  document.getElementById("hub-event-count").textContent = `${hEvs.length} events`;
  hFeed.innerHTML = hEvs
    .slice(0, 22)
    .map(
      (ev) => `
    <div class="event-item sev-${ev.severity}">
      <span class="event-time">${escapeHtml(ev.time)}</span>
      <strong>${escapeHtml(ev.device)}</strong> · ${escapeHtml(ev.action)} <code>${escapeHtml(ev.file)}</code> → <strong>${escapeHtml(ev.outcome)}</strong>
    </div>`
    )
    .join("");

  // Keep clearance banner updated if credentials filled
  if (document.getElementById("hub-device-id").value.trim() && document.getElementById("hub-device-token").value.trim()) {
    verifyHubClearance();
  }
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

document.getElementById("hub-repo-select").onchange = (e) => {
  state.activeRepo = e.target.value;
  state.hubExpandedFile = null;
  if (state.hubData) applyHubState(state.hubData);
};

document.getElementById("hub-create-repo-form").onsubmit = async (e) => {
  e.preventDefault();
  const name = document.getElementById("hub-new-repo-name").value.trim();
  if (!name) return;
  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/repos`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name }),
    });
    const out = await res.json();
    if (out.ok && out.state) {
      state.activeRepo = out.repo;
      state.hubData = out.state;
      document.getElementById("hub-new-repo-name").value = "";
      applyHubState(out.state);
      showHubFeedback(`Repository '${out.repo}' ready.`, false);
    }
  } catch (err) {
    showHubFeedback("Cannot reach Central Server to create repository.", true);
  }
};

document.getElementById("btn-hub-verify").onclick = () => verifyHubClearance();

document.getElementById("hub-push-form").onsubmit = async (e) => {
  e.preventDefault();
  const { device_id, token } = getHubCredentials();
  if (!device_id || !token) {
    showHubFeedback("Enter your Device ID and Agent Token first.", true);
    return;
  }

  const fileInput = document.getElementById("hub-file-input");
  const quickName = document.getElementById("hub-quick-filename").value.trim();
  const quickBody = document.getElementById("hub-quick-content").value;
  const commitMsg = document.getElementById("hub-commit-msg").value.trim() || "Push file";

  let filename = "";
  let contentB64 = "";

  if (fileInput.files && fileInput.files.length > 0) {
    const file = fileInput.files[0];
    filename = file.name;
    const buf = await file.arrayBuffer();
    contentB64 = arrayBufferToBase64(buf);
  } else if (quickName) {
    filename = quickName;
    const enc = new TextEncoder().encode(quickBody);
    contentB64 = arrayBufferToBase64(enc.buffer);
  } else {
    showHubFeedback("Choose a file from disk OR enter a quick filename & content.", true);
    return;
  }

  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/push`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_id,
        token,
        repo: state.activeRepo,
        filename,
        commit_message: commitMsg,
        content_b64: contentB64,
      }),
    });
    const out = await res.json();
    if (out.state) {
      state.hubData = out.state;
      applyHubState(out.state);
    }
    if (!res.ok || !out.ok) {
      showHubFeedback(out.error || "Push denied by Project Hub Security Gate.", true);
    } else {
      fileInput.value = "";
      document.getElementById("hub-quick-filename").value = "";
      document.getElementById("hub-quick-content").value = "";
      document.getElementById("hub-commit-msg").value = "";
      showHubFeedback(`Pushed '${filename}' v${out.version.version} (SHA-256 ${out.version.sha_short}, CLEAN).`, false);
    }
    pollRealState();
  } catch (err) {
    showHubFeedback("Central Server unreachable.", true);
  }
};

window.pullHubFile = async (filename, version = null) => {
  const { device_id, token } = getHubCredentials();
  if (!device_id || !token) {
    showHubFeedback("Enter your Device ID and Agent Token first to pull files.", true);
    return;
  }
  const params = new URLSearchParams({
    device_id,
    token,
    repo: state.activeRepo,
    file: filename,
  });
  if (version) params.set("version", String(version));

  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/download?${params.toString()}`, { cache: "no-store" });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({ error: "Access denied" }));
      showHubFeedback(errData.error || `Download blocked (${res.status})`, true);
      pollHubState();
      pollRealState();
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    showHubFeedback(`Pulled '${filename}' cleanly from '${state.activeRepo}'.`, false);
    pollHubState();
  } catch (err) {
    showHubFeedback("Central Server unreachable.", true);
  }
};

window.toggleHubVersions = (filename) => {
  state.hubExpandedFile = state.hubExpandedFile === filename ? null : filename;
  if (state.hubData) applyHubState(state.hubData);
};

window.rollbackHubFile = async (filename, version) => {
  const { device_id, token } = getHubCredentials();
  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_id, token, repo: state.activeRepo, filename, version }),
    });
    const out = await res.json();
    if (out.state) {
      state.hubData = out.state;
      applyHubState(out.state);
    }
    if (!res.ok || !out.ok) {
      showHubFeedback(out.error || "Rollback denied.", true);
    } else {
      showHubFeedback(`Restored '${filename}' to v${version} as v${out.version.version}.`, false);
    }
  } catch (err) {
    showHubFeedback("Central Server unreachable.", true);
  }
};

document.getElementById("btn-hub-test-bulk").onclick = async () => {
  const { device_id } = getHubCredentials();
  if (!device_id) {
    showHubFeedback("Enter or select a Device ID first to test bulk pull protection.", true);
    return;
  }
  try {
    const res = await fetch(`${state.realServerUrl}/api/hub/test-bulk-pull`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_id, repo: state.activeRepo }),
    });
    const hdata = await res.json();
    state.hubData = hdata;
    applyHubState(hdata);
    pollRealState();
    showHubFeedback(`Bulk pull spike simulated for '${device_id}' — Zero-Trust Gate locked Hub access!`, true);
  } catch (err) {
    showHubFeedback("Central Server unreachable.", true);
  }
};

document.getElementById("btn-hub-report").onclick = () => {
  if (!state.hubData || !state.hubData.report) return;
  const r = state.hubData.report;
  document.getElementById("report-timestamp").textContent = `Real Project Hub Report · ${r.generated_at}`;
  const blockedRows = (r.blocked_devices || [])
    .map(
      (b) => `<tr><td>${escapeHtml(b.label)}</td><td>${escapeHtml(b.ip)}</td><td><span class="status-pill st-${escapeHtml(b.status)}">${escapeHtml(b.status)}</span></td><td>0% Hub Access (Blocked)</td></tr>`
    )
    .join("");
  const safeRows = (r.safe_devices || [])
    .map(
      (s) => `<tr><td>${escapeHtml(s.label)}</td><td>${escapeHtml(s.ip)}</td><td><span class="status-pill st-safe">safe</span></td><td>${s.risk}/100 (Cleared)</td></tr>`
    )
    .join("");

  document.getElementById("report-body").innerHTML = `
    <div class="report-banner">
      <strong>Vault Status:</strong> ${escapeHtml(r.vault_status)}<br/>
      <strong>Protected Repositories:</strong> ${r.total_repos} (${r.total_files} clean files)<br/>
      <strong>Malicious Uploads Quarantined:</strong> ${r.quarantined_uploads}
    </div>
    <div class="report-grid">
      <div class="report-box"><h4>Cleared Real Teammates</h4><strong>${r.safe_devices_count} Online &amp; Safe</strong></div>
      <div class="report-box"><h4>Blocked / Compromised Hosts</h4><strong style="color:#fca5a5;">${r.blocked_devices_count} Quarantined (0% Access)</strong></div>
    </div>
    <div>
      <h4 style="font-size:12px;color:#94a3b8;margin-bottom:6px;text-transform:uppercase;">Live Device Gate Verification</h4>
      <table class="report-table">
        <thead><tr><th>Device</th><th>IP</th><th>Status</th><th>Hub Clearance</th></tr></thead>
        <tbody>${blockedRows}${safeRows || '<tr><td colspan="4" style="color:#94a3b8;">No online real devices currently cleared.</td></tr>'}</tbody>
      </table>
    </div>
  `;
  document.getElementById("report-modal").classList.remove("hidden");
};

/* ---------------- Init ---------------- */

loadHubCredentials();
window.addEventListener("resize", () => {
  resizeCanvas();
  resizeRealCanvas();
});
resizeCanvas();
pollState();
pollRealState();
pollHubState();
setInterval(pollState, 1000);
setInterval(pollRealState, 1500);
setInterval(pollHubState, 1500);
requestAnimationFrame(renderTopology);
