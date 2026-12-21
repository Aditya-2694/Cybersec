/* ============================================================================
   KUCING HUB — Ground-Up Application Controller
   Warm Daylight Editorial Workspace · Live Server + Vercel Static Fallback
   ============================================================================ */

(() => {
  "use strict";

  const VIEW_META = {
    overview: {
      title: "Overview",
      crumb: "Executive posture across simulated lab, live computers, and shared vault",
      cta: "Launch Scenario",
    },
    lab: {
      title: "Threat Lab",
      crumb: "AI-driven simulation, Isolation Forest diagnostics, and hub traffic inspection",
      cta: "Trigger Attack",
    },
    fleet: {
      title: "Live Fleet",
      crumb: "Real authorized computers reporting HMAC-signed host telemetry",
      cta: "+ Enroll Computer",
    },
    vault: {
      title: "Shared Vault",
      crumb: "Zero-trust versioned repositories protected by real-time device clearance",
      cta: "Push File",
    },
    activity: {
      title: "Activity & Audit",
      crumb: "Unified chronological log across lab, transfers, agents, and vault",
      cta: "Export Report",
    },
    reports: {
      title: "Incident Reports",
      crumb: "Executive containment summaries and print-ready PDF exports",
      cta: "Print / PDF",
    },
  };

  const state = {
    activeView: "overview",
    lens: "arch", // arch | matrix
    reportMode: "sim", // sim | vault
    vaultTab: "files", // files | quarantine | audit
    staticMode: false,
    clientSim: null,
    serverBase: (localStorage.getItem("aegis_server_base") || "").replace(/\/+$/, ""),
    sim: null,
    real: null,
    hub: null,
    selectedNodeId: "device-4",
    selectedRepo: localStorage.getItem("aegis_selected_repo") || "project-alpha",
    selectedDeviceId: null,
    creds: {
      deviceId: sessionStorage.getItem("aegis_cred_id") || "",
      token: sessionStorage.getItem("aegis_cred_token") || "",
      cleared: null, // null | true | false
      message: "",
    },
    alerts: [],
    unreadAlerts: 0,
    simAlertsBooted: false,
    realAlertsBooted: false,
    seenSimSeqs: new Set(),
    seenRealSeqs: new Set(),
    pendingPushFile: null,
    demoTimer: null,
    polling: null,
    fleetGuideStep: 0,
    fleetGuideDismissed: false,
    vaultGuideStep: 0,
    vaultGuideDismissed: false,
    matrix: {
      panX: 0,
      panY: 0,
      zoom: 1,
      dragging: false,
      dragStartX: 0,
      dragStartY: 0,
      dragMoved: false,
      hoverId: null,
      layoutNodes: [],
      layoutZones: [],
      search: "",
      riskFilter: "all",
      deviceFilter: "all",
      pathMode: false,
      initialized: false,
    },
  };

  // ---------------------------------------------------------------------------
  // Utilities
  // ---------------------------------------------------------------------------
  const $ = (id) => document.getElementById(id);

  function isDark() {
    return document.documentElement.dataset.theme === "dark";
  }

  function applyTheme(mode) {
    const next = mode === "dark" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("aegis_theme", next);
    } catch (_) {}
    const btn = $("btn-theme-toggle");
    if (btn) {
      btn.title = next === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode";
      btn.setAttribute("aria-label", btn.title);
    }
    if (state.sim) {
      renderOverview();
      renderArchDiagrams();
      renderTelemetryChart();
      if (state.lens === "matrix") renderClusterMatrix();
    }
    if (state.real) {
      renderFleetWeb();
    }
  }

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function statusTone(node) {
    if (!node) return "ok";
    if (node.isolated) return "iso";
    if (node.status === "compromised") return "crit";
    if (node.status === "suspicious") return "warn";
    return "ok";
  }

  function toneLabel(tone) {
    if (tone === "iso") return "ISOLATED";
    if (tone === "crit") return "COMPROMISED";
    if (tone === "warn") return "SUSPICIOUS";
    return "SAFE";
  }

  function pillClassForTone(tone) {
    if (tone === "iso") return "pill-iso";
    if (tone === "crit") return "pill-crit";
    if (tone === "warn") return "pill-warn";
    return "pill-ok";
  }

  function sevFromString(s) {
    const k = String(s || "").toLowerCase();
    if (k.includes("crit") || k.includes("deny") || k.includes("quarantine") || k.includes("blocked")) return "critical";
    if (k.includes("warn")) return "warning";
    if (k.includes("succ") || k.includes("allow") || k.includes("clean") || k.includes("resolv")) return "success";
    return "info";
  }

  function apiUrl(path) {
    if (path.startsWith("/api/real") || path.startsWith("/api/hub")) {
      return state.serverBase ? `${state.serverBase}${path}` : path;
    }
    return path;
  }

  async function apiGet(path) {
    const res = await fetch(apiUrl(path), { cache: "no-store" });
    const ct = res.headers.get("content-type") || "";
    if (!ct.includes("application/json")) {
      throw new Error(`Non-JSON response (${res.status})`);
    }
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error || data.message || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function apiPost(path, body = {}) {
    if (state.staticMode && !path.startsWith("/api/real") && !path.startsWith("/api/hub")) {
      return state.clientSim.handlePost(path, body);
    }
    const res = await fetch(apiUrl(path), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const ct = res.headers.get("content-type") || "";
    const data = ct.includes("application/json") ? await res.json() : {};
    if (!res.ok) {
      const err = new Error(data.error || data.message || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function nodeMap(simState) {
    const map = {};
    (simState?.nodes || []).forEach((n) => {
      map[n.id] = n;
    });
    return map;
  }

  function targetNode(simState) {
    if (!simState) return null;
    const map = nodeMap(simState);
    return map[simState.active_target_id] || map["device-4"] || simState.nodes[0] || null;
  }

  function copyText(text, btn) {
    if (!navigator.clipboard) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    } else {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    if (btn) {
      const orig = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = orig), 1400);
    }
  }

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || "");
        const idx = res.indexOf(",");
        resolve(idx >= 0 ? res.slice(idx + 1) : res);
      };
      reader.onerror = () => reject(reader.error || new Error("Read failed"));
      reader.readAsDataURL(file);
    });
  }

  // ---------------------------------------------------------------------------
  // Notifications / Toasts & Alerts Drawer
  // ---------------------------------------------------------------------------
  function pushToast(title, message, severity = "info", actions = []) {
    const root = $("toast-root");
    if (!root) return;
    // Keep at most 1 compact bottom-center toast so UI buttons & tables are never covered
    while (root.children.length >= 1) {
      root.removeChild(root.firstElementChild);
    }
    const el = document.createElement("div");
    el.className = `toast sev-${severity}`;
    el.innerHTML = `
      <div class="toast-top">
        <strong>${esc(title)}</strong>
        <button class="btn btn-xs btn-ghost" aria-label="Dismiss">✕</button>
      </div>
      <p>${esc(message)}</p>
      ${actions.length ? `<div class="toast-actions"></div>` : ""}
    `;
    el.querySelector("button").addEventListener("click", () => el.remove());
    if (actions.length) {
      const bar = el.querySelector(".toast-actions");
      actions.forEach((a) => {
        const b = document.createElement("button");
        b.className = `btn btn-xs ${a.cls || "btn-secondary"}`;
        b.textContent = a.label;
        b.addEventListener("click", () => {
          a.onClick();
          el.remove();
        });
        bar.appendChild(b);
      });
    }
    root.appendChild(el);
    setTimeout(() => {
      if (el.parentElement) el.remove();
    }, 5200);
  }

  function recordAlert(item, showToastNow) {
    state.alerts.unshift(item);
    if (state.alerts.length > 40) state.alerts.length = 40;
    if (showToastNow) {
      state.unreadAlerts += 1;
      const actions = [];
      if (item.source === "lab" && item.nodeId) {
        actions.push({
          label: "Inspect",
          cls: "btn-secondary",
          onClick: () => {
            state.selectedNodeId = item.nodeId;
            switchView("lab");
          },
        });
        if (item.action === "isolate_prompt") {
          actions.push({
            label: "Isolate",
            cls: "btn-danger",
            onClick: () => doIsolate(item.nodeId),
          });
        } else if (item.action === "isolated" || item.action === "view_report") {
          actions.push({
            label: "Report",
            cls: "btn-primary",
            onClick: () => {
              state.reportMode = "sim";
              switchView("reports");
            },
          });
        }
      }
      if (item.source === "fleet" && item.deviceId) {
        actions.push({
          label: "Inspect",
          cls: "btn-secondary",
          onClick: () => openDeviceDrawer(item.deviceId),
        });
      }
      pushToast(item.title, item.message, item.severity, actions);
    }
    renderAlertBadgeAndDrawer();
  }

  function ingestSimNotifications(notifs = []) {
    if (!state.simAlertsBooted) {
      notifs.forEach((n) => state.seenSimSeqs.add(n.seq ?? `${n.time}-${n.title}`));
      state.simAlertsBooted = true;
      return;
    }
    notifs.forEach((n) => {
      const key = n.seq ?? `${n.time}-${n.title}`;
      if (state.seenSimSeqs.has(key)) return;
      state.seenSimSeqs.add(key);
      recordAlert(
        {
          id: `sim-${key}`,
          source: "lab",
          time: n.time || "",
          title: n.title || "Simulation Alert",
          message: n.message || "",
          severity: n.severity || "info",
          nodeId: n.node_id || state.sim?.active_target_id || "device-4",
          action: n.action || "",
        },
        true
      );
    });
  }

  function ingestRealNotifications(notifs = []) {
    if (!state.realAlertsBooted) {
      notifs.forEach((n) => state.seenRealSeqs.add(n.seq ?? `${n.time}-${n.title}`));
      state.realAlertsBooted = true;
      return;
    }
    notifs.forEach((n) => {
      const key = n.seq ?? `${n.time}-${n.title}`;
      if (state.seenRealSeqs.has(key)) return;
      state.seenRealSeqs.add(key);
      recordAlert(
        {
          id: `real-${key}`,
          source: "fleet",
          time: n.time || "",
          title: n.title || "Live Fleet Alert",
          message: n.message || "",
          severity: n.severity || "warning",
          deviceId: n.device_id || "",
          action: n.action || "",
        },
        true
      );
    });
  }

  function renderAlertBadgeAndDrawer() {
    const badge = $("alert-count");
    if (badge) {
      badge.textContent = String(state.unreadAlerts);
      badge.classList.toggle("hidden", state.unreadAlerts <= 0);
    }
    const list = $("alerts-list");
    if (!list) return;
    if (!state.alerts.length) {
      list.innerHTML = `<div class="muted-sm" style="text-align:center;padding:36px 12px;">No new alerts in this session. Trigger a simulation or enroll a computer to see live notifications here.</div>`;
      return;
    }
    list.innerHTML = state.alerts
      .map(
        (a) => `
      <div class="alert-card sev-${esc(a.severity)}">
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
          <strong>${esc(a.title)}</strong>
          <span class="mono-sm">${esc(a.time)}</span>
        </div>
        <p>${esc(a.message)}</p>
        <div style="display:flex;gap:6px;align-items:center;margin-top:4px;">
          <span class="pill pill-slate">${a.source === "lab" ? "Threat Lab" : "Live Fleet"}</span>
        </div>
      </div>`
      )
      .join("");
  }

  // ---------------------------------------------------------------------------
  // Navigation & Overlays
  // ---------------------------------------------------------------------------
  function switchView(viewName, opts = {}) {
    if (!VIEW_META[viewName]) return;
    state.activeView = viewName;
    document.querySelectorAll(".view").forEach((el) => {
      el.classList.toggle("active", el.dataset.view === viewName);
    });
    document.querySelectorAll(".nav-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.view === viewName);
    });
    const meta = VIEW_META[viewName];
    $("topbar-title").textContent = meta.title;
    $("topbar-crumb").textContent = meta.crumb;
    $("topbar-cta").textContent = meta.cta;
    closeMobileSidebar();

    // Close Fleet Guide automatically whenever leaving Live Fleet
    if (viewName !== "fleet") {
      const gm = $("modal-fleet-guide");
      if (gm && !gm.classList.contains("hidden")) gm.classList.add("hidden");
    }
    // Close Vault Guide automatically whenever leaving Shared Vault
    if (viewName !== "vault") {
      const vgm = $("modal-vault-guide");
      if (vgm && !vgm.classList.contains("hidden")) vgm.classList.add("hidden");
    }

    // Redraw canvases cleanly when entering lab
    if (viewName === "lab") {
      requestAnimationFrame(() => {
        renderTelemetryChart();
        if (state.lens === "matrix") {
          fitClusterMatrix();
          renderClusterMatrix();
        }
      });
    }
    if (viewName === "fleet" && !opts.skipGuide) {
      let hideAuto = false;
      try {
        hideAuto = localStorage.getItem("kucing_hide_fleet_guide") === "1";
      } catch (_) {}
      if (!state.fleetGuideDismissed && !hideAuto) {
        openFleetGuide(0);
      }
    }
    if (viewName === "vault" && !opts.skipGuide) {
      let hideVaultAuto = false;
      try {
        hideVaultAuto = localStorage.getItem("kucing_hide_vault_guide") === "1";
      } catch (_) {}
      if (!state.vaultGuideDismissed && !hideVaultAuto) {
        openVaultGuide(0);
      }
    }
    if (viewName === "reports") {
      renderReportsView();
    }
    if (viewName === "activity") {
      renderActivityView();
    }
  }

  function handleTopbarCta() {
    switch (state.activeView) {
      case "overview":
        switchView("lab");
        break;
      case "lab":
        doAttack($("lab-scenario-select").value);
        break;
      case "fleet":
        openEnrollModal();
        break;
      case "vault":
        openPushModal();
        break;
      case "activity":
        switchView("reports");
        break;
      case "reports":
        window.print();
        break;
    }
  }

  function openMobileSidebar() {
    $("sidebar").classList.add("open");
    $("sidebar-backdrop").classList.add("show");
  }

  function closeMobileSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebar-backdrop").classList.remove("show");
  }

  function openModal(id) {
    const el = $(id);
    if (el) el.classList.remove("hidden");
  }

  const FLEET_GUIDE_STEPS = [
    {
      badge: "Step 1 of 4",
      title: "Download the agent & enroll a computer",
      img: "guide/step1-enroll.png",
      alt: "Annotated Live Fleet header highlighting Download Agent and Enroll Computer",
      bullets: [
        "Click Download Agent to save doomsday_agent.py onto the computer you want to monitor.",
        "Click + Enroll Computer to create unique security keys for that machine.",
        "If friends connect over the internet, paste your public server URL (Render or Cloudflare tunnel) into Central Server URL first.",
      ],
    },
    {
      badge: "Step 2 of 4",
      title: "Generate credentials & copy the run command",
      img: "guide/step2-keys.png",
      alt: "Annotated Enroll Computer popup showing Display Name, Generate Credentials, and Copy button",
      bullets: [
        "Enter a friendly Display Name (e.g. Design-Laptop-02), choose its Role, and click Generate Credentials.",
        "Save the Device ID, Bearer Token, and HMAC secret right away — the secret is shown only once.",
        "Click Copy on the Standard Agent Run command so it's ready to paste into PowerShell or Terminal.",
      ],
    },
    {
      badge: "Step 3 of 4",
      title: "Run doomsday_agent.py on that computer",
      img: "guide/step3-terminal.png",
      alt: "Clean PowerShell terminal example showing live telemetry and safe AI risk score output",
      bullets: [
        "Open PowerShell / Terminal in the folder containing doomsday_agent.py and paste the copied command.",
        "Within a few seconds, you will see Sent telemetry lines with live CPU, Outbound MB/s, ExtConns, and AI Risk (0–100).",
        "Leave that window running. Optional: add --test-anomaly to test alerts, or --enforce-firewall (Admin/Root) for real firewall isolation.",
      ],
    },
    {
      badge: "Step 4 of 4",
      title: "Monitor live risk, inspect sockets & contain threats",
      img: "guide/step4-monitor.png",
      alt: "Annotated Authorized Computers table highlighting row inspection, AI Risk score, and Isolate/Revoke buttons",
      bullets: [
        "Click any computer row to inspect live CPU/RAM, remote sockets, and Isolation Forest feature bars.",
        "Keep Auto-Defend ON so critical anomalies trigger an alert and isolate the device automatically.",
        "Use Isolate or Revoke anytime for manual control — revoked tokens immediately block telemetry and Shared Vault access.",
      ],
    },
  ];

  function renderFleetGuide() {
    const step = FLEET_GUIDE_STEPS[state.fleetGuideStep] || FLEET_GUIDE_STEPS[0];
    const img = $("guide-shot-img");
    if (img) {
      img.src = step.img;
      img.alt = step.alt;
    }
    $("guide-step-badge").textContent = step.badge;
    $("guide-step-heading").textContent = step.title;
    $("guide-step-bullets").innerHTML = step.bullets.map((b) => `<li>${esc(b)}</li>`).join("");
    document.querySelectorAll("[data-guide-step]").forEach((btn) => {
      btn.classList.toggle("active", Number(btn.dataset.guideStep) === state.fleetGuideStep);
    });
    const prev = $("btn-guide-prev");
    const next = $("btn-guide-next");
    if (prev) prev.disabled = state.fleetGuideStep === 0;
    if (next) next.textContent = state.fleetGuideStep === FLEET_GUIDE_STEPS.length - 1 ? "Got It, Open Live Fleet" : "Next Step →";
  }

  function openFleetGuide(stepIdx = 0) {
    state.fleetGuideStep = Math.max(0, Math.min(FLEET_GUIDE_STEPS.length - 1, stepIdx));
    const chk = $("guide-dont-show");
    if (chk) {
      try {
        chk.checked = localStorage.getItem("kucing_hide_fleet_guide") === "1";
      } catch (_) {}
    }
    renderFleetGuide();
    openModal("modal-fleet-guide");
  }

  const VAULT_GUIDE_STEPS = [
    {
      badge: "Step 1 of 4",
      title: "Verify your enrolled device clearance",
      img: "guide/vault-step1-clearance.png",
      alt: "Annotated Shared Vault clearance bar showing Device ID, Bearer Token, and Verify Access",
      bullets: [
        "Paste the Device ID issued when you enrolled your computer in Live Fleet.",
        "Paste that device's Bearer Token (dd_tok_...) so the vault can confirm your identity.",
        "Click Verify Access — revoked or compromised devices are blocked from pushing or downloading files.",
      ],
    },
    {
      badge: "Step 2 of 4",
      title: "Create or select a team repository",
      img: "guide/vault-step2-repos.png",
      alt: "Annotated Shared Vault repositories sidebar highlighting + New, repo card, and Push File",
      bullets: [
        "Click + New in the Repositories panel to create a shared workspace for your project.",
        "Select any repository (such as project-alpha) to inspect its files, quarantine locker, and audit log.",
        "Click Push File in the top-right header when you're ready to upload a new version.",
      ],
    },
    {
      badge: "Step 3 of 4",
      title: "Upload files with automatic malware & hash checks",
      img: "guide/vault-step3-push.png",
      alt: "Push File to Vault modal preview highlighting file dropzone, commit message, and Scan & Push button",
      bullets: [
        "Drop or choose a project file — every upload is scanned for malware, risky extensions (.exe, .ps1, .bat), and EICAR signatures.",
        "Add a short Commit Message describing what changed so teammates can follow version history.",
        "Click Scan & Push to generate a SHA-256 fingerprint — unsafe files are automatically locked in Quarantine Locker.",
      ],
    },
    {
      badge: "Step 4 of 4",
      title: "Verify integrity, roll back versions & test AI blocking",
      img: "guide/vault-step4-security.png",
      alt: "Annotated Shared Vault file list highlighting SHA-256 & CLEAN badge, Pull/History buttons, and Test Bulk-Pull Anomaly",
      bullets: [
        "Check each file's SHA-256 fingerprint and green CLEAN badge before downloading onto team machines.",
        "Use Pull to download or open History to inspect older commits and roll back safely anytime.",
        "Click Test Bulk-Pull Anomaly to simulate abnormal download spikes and confirm the hub locks access immediately.",
      ],
    },
  ];

  function renderVaultGuide() {
    const step = VAULT_GUIDE_STEPS[state.vaultGuideStep] || VAULT_GUIDE_STEPS[0];
    const img = $("vault-guide-shot-img");
    if (img) {
      img.src = step.img;
      img.alt = step.alt;
    }
    $("vault-guide-step-badge").textContent = step.badge;
    $("vault-guide-step-heading").textContent = step.title;
    $("vault-guide-step-bullets").innerHTML = step.bullets.map((b) => `<li>${esc(b)}</li>`).join("");
    document.querySelectorAll("[data-vault-guide-step]").forEach((btn) => {
      btn.classList.toggle("active", Number(btn.dataset.vaultGuideStep) === state.vaultGuideStep);
    });
    const prev = $("btn-vault-guide-prev");
    const next = $("btn-vault-guide-next");
    if (prev) prev.disabled = state.vaultGuideStep === 0;
    if (next) next.textContent = state.vaultGuideStep === VAULT_GUIDE_STEPS.length - 1 ? "Got It, Open Shared Vault" : "Next Step →";
  }

  function openVaultGuide(stepIdx = 0) {
    state.vaultGuideStep = Math.max(0, Math.min(VAULT_GUIDE_STEPS.length - 1, stepIdx));
    const chk = $("vault-guide-dont-show");
    if (chk) {
      try {
        chk.checked = localStorage.getItem("kucing_hide_vault_guide") === "1";
      } catch (_) {}
    }
    renderVaultGuide();
    openModal("modal-vault-guide");
  }

  function closeModal(id) {
    const el = $(id);
    if (el) el.classList.add("hidden");
    if (id === "modal-fleet-guide") {
      state.fleetGuideDismissed = true;
      const chk = $("guide-dont-show");
      try {
        if (chk && chk.checked) localStorage.setItem("kucing_hide_fleet_guide", "1");
        else localStorage.removeItem("kucing_hide_fleet_guide");
      } catch (_) {}
    }
    if (id === "modal-vault-guide") {
      state.vaultGuideDismissed = true;
      const chk = $("vault-guide-dont-show");
      try {
        if (chk && chk.checked) localStorage.setItem("kucing_hide_vault_guide", "1");
        else localStorage.removeItem("kucing_hide_vault_guide");
      } catch (_) {}
    }
  }

  function setDrawer(drawerId, backdropId, show) {
    $(drawerId).classList.toggle("hidden", !show);
    $(backdropId).classList.toggle("hidden", !show);
  }

  // ---------------------------------------------------------------------------
  // Backend Actions (Threat Lab)
  // ---------------------------------------------------------------------------
  async function doAttack(scenario = "exfiltration") {
    try {
      const next = await apiPost("/api/simulate/attack", { scenario });
      applySimState(next);
      const tgt = targetNode(next);
      if (tgt) state.selectedNodeId = tgt.id;
      renderAll();
    } catch (e) {
      pushToast("Simulation Error", e.message, "critical");
    }
  }

  async function doRandomAttack() {
    try {
      const next = await apiPost("/api/simulate/random-attack", {});
      applySimState(next);
      const tgt = targetNode(next);
      if (tgt) state.selectedNodeId = tgt.id;
      renderAll();
    } catch (e) {
      pushToast("Simulation Error", e.message, "critical");
    }
  }

  async function doIsolate(nodeId) {
    try {
      const next = await apiPost("/api/isolate", { node_id: nodeId });
      applySimState(next);
      renderAll();
    } catch (e) {
      pushToast("Isolate Failed", e.message, "critical");
    }
  }

  async function doRestore(nodeId) {
    try {
      const next = await apiPost("/api/restore", { node_id: nodeId });
      applySimState(next);
      renderAll();
    } catch (e) {
      pushToast("Restore Failed", e.message, "critical");
    }
  }

  async function doReset() {
    if (state.demoTimer) {
      clearTimeout(state.demoTimer);
      state.demoTimer = null;
    }
    try {
      const next = await apiPost("/api/reset", {});
      applySimState(next);
      state.selectedNodeId = "device-4";
      renderAll();
      pushToast("Baseline Restored", "All 133 nodes returned to healthy telemetry.", "success");
    } catch (e) {
      pushToast("Reset Failed", e.message, "critical");
    }
  }

  async function doResolveWithPlaybook(nodeId) {
    const map = nodeMap(state.sim);
    const node = map[nodeId] || targetNode(state.sim);
    $("playbook-sub").textContent = `Running 3-step automated containment & recovery on ${node ? node.label : nodeId}`;
    const steps = Array.from(document.querySelectorAll("#playbook-steps .pb-step"));
    steps.forEach((s) => s.classList.remove("running", "done"));
    $("btn-playbook-done").classList.add("hidden");
    openModal("modal-playbook");

    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    for (let i = 0; i < steps.length; i++) {
      steps[i].classList.add("running");
      await wait(650);
      if (i === 2) {
        try {
          const next = await apiPost("/api/resolve", { node_id: nodeId });
          applySimState(next);
          renderAll();
        } catch (e) {
          pushToast("Resolution Error", e.message, "critical");
        }
      }
      steps[i].classList.remove("running");
      steps[i].classList.add("done");
    }
    $("btn-playbook-done").classList.remove("hidden");
  }

  async function runGuidedDemo() {
    const btn = $("btn-lab-demo");
    if (state.demoTimer) {
      clearTimeout(state.demoTimer);
      state.demoTimer = null;
      btn.textContent = "Guided Demo";
      return;
    }
    btn.textContent = "Stop Demo";
    const sc = $("lab-scenario-select").value || "exfiltration";
    await doAttack(sc);
    state.demoTimer = setTimeout(async () => {
      const tgt = targetNode(state.sim);
      if (tgt && !tgt.isolated) {
        pushToast("Guided Demo — Containment", `Step 2: Isolating ${tgt.label} from Project File Hub.`, "warning");
        await doIsolate(tgt.id);
      }
      state.demoTimer = setTimeout(async () => {
        const tgt2 = targetNode(state.sim);
        state.demoTimer = null;
        btn.textContent = "Guided Demo";
        if (tgt2 && (tgt2.isolated || tgt2.compromised)) {
          await doResolveWithPlaybook(tgt2.id);
        }
      }, 2600);
    }, 2400);
  }

  // ---------------------------------------------------------------------------
  // Architectural SVG Diagram (Light Editorial Whiteboard)
  // ---------------------------------------------------------------------------
  function buildArchSvg(simState, interactivePrefix = "lab") {
    if (!simState) return `<div class="muted-sm">Loading topology…</div>`;
    const map = nodeMap(simState);
    const hub = map["project-hub"] || { id: "project-hub", label: "Project File Hub", ip: "10.24.50.100", status: "safe", risk_score: 0, telemetry: { file_req_per_min: 0, outbound_mbps: 0 } };
    const d1 = map["device-1"] || {};
    const d2 = map["device-2"] || {};
    const d3 = map["device-3"] || {};
    const d4 = map["device-4"] || {};
    const c2 = map["hacker-c2"] || { id: "hacker-c2", label: "External C2", ip: "185.220.101.42", status: "safe", risk_score: 0, telemetry: {} };
    const coreA = map["core-hub-a"] || { id: "core-hub-a", label: "Core Hub Alpha", ip: "10.24.1.1", status: "safe", risk_score: 0, telemetry: {} };
    const coreB = map["core-hub-b"] || { id: "core-hub-b", label: "Core Hub Beta", ip: "10.24.2.1", status: "safe", risk_score: 0, telemetry: {} };

    const activeAttack =
      simState.scenario_stage === "attack" || simState.scenario_stage === "attack_detected";
    const attackType = simState.active_attack_type || "exfiltration";
    const devInetA = map["dev-internet-a"] || null;
    const isScenarioActive =
      simState.scenario_stage === "attack_detected" || simState.scenario_stage === "isolated";
    const showBrute = isScenarioActive && attackType === "bruteforce" && devInetA;
    const showWorm = isScenarioActive && attackType === "worm";
    const showDdos = isScenarioActive && attackType === "ddos";
    const edgeStatus = (src, dst) => {
      const e = (simState.edges || []).find(
        (x) => (x.source === src && x.target === dst) || (x.source === dst && x.target === src)
      );
      return e ? e.status : "active";
    };

    const dark = isDark();
    const palette = dark
      ? {
          ok: { stroke: "rgba(52,211,153,0.34)", accent: "#10B981", bg: "#19191E", pillBg: "rgba(16,185,129,0.16)", pillFg: "#6EE7B7", label: "SAFE" },
          warn: { stroke: "rgba(251,191,36,0.38)", accent: "#F59E0B", bg: "#1F1B14", pillBg: "rgba(245,158,11,0.18)", pillFg: "#FCD34D", label: "WARN" },
          crit: { stroke: "rgba(251,113,133,0.44)", accent: "#E11D48", bg: "#211519", pillBg: "rgba(225,29,72,0.22)", pillFg: "#FDA4AF", label: "THREAT" },
          iso: { stroke: "rgba(165,180,252,0.42)", accent: "#6366F1", bg: "#171824", pillBg: "rgba(99,102,241,0.22)", pillFg: "#C7D2FE", label: "ISOLATED" },
          dormant: { stroke: "#31313A", accent: "#6B6962", bg: "#16161B", pillBg: "#23232A", pillFg: "#A8A69E", label: "EXTERNAL" },
        }
      : {
          ok: { stroke: "#A7F3D0", accent: "#059669", bg: "#FFFFFF", pillBg: "#ECFDF5", pillFg: "#047857", label: "SAFE" },
          warn: { stroke: "#FCD34D", accent: "#D97706", bg: "#FFFDF5", pillBg: "#FFFBEB", pillFg: "#B45309", label: "WARN" },
          crit: { stroke: "#FDA4AF", accent: "#E11D48", bg: "#FFF9FA", pillBg: "#FFF1F2", pillFg: "#BE123C", label: "THREAT" },
          iso: { stroke: "#A5B4FC", accent: "#4F46E5", bg: "#F8F9FF", pillBg: "#EEF2FF", pillFg: "#4338CA", label: "ISOLATED" },
          dormant: { stroke: "#D8D4CA", accent: "#78766F", bg: "#F9F8F5", pillBg: "#F4F4F5", pillFg: "#52525B", label: "EXTERNAL" },
        };
    const titleInk = dark ? "#F3F2EE" : "#141413";
    const ipInk = dark ? "#8A887F" : "#78766F";
    const metricsInk = dark ? "#B9B7AE" : "#504F4A";
    const zoneBg = dark ? "rgba(25,25,31,0.68)" : "rgba(255,255,255,0.72)";
    const zoneStroke = dark ? "#2E2E37" : "#E4E1D9";
    const selectedStroke = dark ? "#60A5FA" : "#1D4ED8";

    const drawCard = (node, x, y, w, h, opts = {}) => {
      const isSelected = interactivePrefix === "lab" && state.selectedNodeId === node.id;
      const isDormantC2 = opts.isC2 && !activeAttack && !node.compromised && !node.isolated;
      const tone = isDormantC2 ? "dormant" : statusTone(node);
      const p = palette[tone] || palette.ok;
      const border = isSelected ? selectedStroke : p.stroke;
      const sw = isSelected ? 2.4 : opts.isHub ? 2 : 1.4;
      const req = node.telemetry?.file_req_per_min != null ? `${Math.round(node.telemetry.file_req_per_min)} req/m` : "";
      const out = node.telemetry?.outbound_mbps != null ? `${Number(node.telemetry.outbound_mbps).toFixed(1)} MB/s` : "";
      const line2 = opts.isC2 ? (activeAttack ? "C2 Tunnel Active" : "Blocked / Dormant") : `${req} · ${out}`;

      return `
        <g class="arch-node-group" data-arch-node="${esc(node.id)}" transform="translate(${x},${y})">
          <rect class="arch-node-box" width="${w}" height="${h}" rx="12" fill="${p.bg}" stroke="${border}" stroke-width="${sw}" />
          <rect x="0" y="12" width="4" height="${h - 24}" rx="2" fill="${p.accent}" />
          <text x="15" y="24" font-size="12.5" font-weight="700" fill="${titleInk}" font-family="Plus Jakarta Sans, sans-serif">${esc(opts.title || node.label || node.id)}</text>
          <text x="15" y="45" font-size="10.2" fill="${ipInk}" font-family="JetBrains Mono, monospace">${esc(node.ip || "—")}</text>
          <g transform="translate(${w - 68}, 31)">
            <rect width="56" height="19" rx="9.5" fill="${p.pillBg}" stroke="${p.stroke}" stroke-width="0.9" />
            <text x="28" y="13" text-anchor="middle" font-size="8.6" font-weight="700" fill="${p.pillFg}" font-family="Plus Jakarta Sans, sans-serif">${isDormantC2 ? "EXT" : p.label}</text>
          </g>
          <text x="15" y="${h - 12}" font-size="10.2" font-weight="600" fill="${metricsInk}" font-family="JetBrains Mono, monospace">${esc(line2)}</text>
        </g>`;
    };

    const drawLink = (d, styleMode, labelObj = null) => {
      let stroke = dark ? "#3E3E48" : "#C9C5B9";
      let width = 1.8;
      let cls = "flow-dash";
      if (styleMode === "attack") {
        stroke = dark ? "#FB7185" : "#E11D48";
        width = 2.8;
        cls = "flow-dash-fast";
      } else if (styleMode === "blocked") {
        stroke = dark ? "#818CF8" : "#4F46E5";
        width = 2;
        cls = "";
      } else if (styleMode === "trusted") {
        stroke = "#10B981";
        width = 2;
        cls = "flow-dash";
      } else if (styleMode === "dormant") {
        stroke = dark ? "#2E2E37" : "#DCD8CE";
        width = 1.4;
        cls = "";
      }
      const dashAttr = styleMode === "blocked" ? 'stroke-dasharray="5 5"' : "";
      let badge = "";
      if (labelObj) {
        const bg =
          styleMode === "attack"
            ? dark ? "#2A151B" : "#FFF1F2"
            : styleMode === "blocked"
            ? dark ? "#1A1B2E" : "#EEF2FF"
            : dark ? "#1A1A20" : "#FFFFFF";
        const fg =
          styleMode === "attack"
            ? dark ? "#FDA4AF" : "#BE123C"
            : styleMode === "blocked"
            ? dark ? "#C7D2FE" : "#4338CA"
            : metricsInk;
        const bd =
          styleMode === "attack"
            ? dark ? "rgba(251,113,133,0.4)" : "#FECDD3"
            : styleMode === "blocked"
            ? dark ? "rgba(165,180,252,0.4)" : "#C7D2FE"
            : zoneStroke;
        badge = `
          <g transform="translate(${labelObj.x - 42}, ${labelObj.y - 11})">
            <rect width="84" height="22" rx="11" fill="${bg}" stroke="${bd}" stroke-width="1"/>
            <text x="42" y="14.5" text-anchor="middle" font-size="9.5" font-weight="700" fill="${fg}" font-family="Plus Jakarta Sans, sans-serif">${esc(labelObj.text)}</text>
          </g>`;
      }
      return `<path d="${d}" fill="none" stroke="${stroke}" stroke-width="${width}" stroke-linecap="round" class="${cls}" ${dashAttr} />${badge}`;
    };

    const d4HubMode = d4.isolated
      ? "blocked"
      : d4.compromised
      ? "attack"
      : "trusted";
    const c2D4Mode = d4.isolated
      ? "blocked"
      : (activeAttack || isScenarioActive) && (d4.compromised || edgeStatus("hacker-c2", "device-4") === "attack")
      ? "attack"
      : "dormant";
    const coreAMode = coreA.isolated ? "blocked" : coreA.compromised ? "attack" : "trusted";
    const coreBMode = coreB.isolated ? "blocked" : showDdos ? "attack" : coreB.compromised ? "attack" : "trusted";
    const d1Mode = d1.isolated ? "blocked" : d1.compromised ? "attack" : "trusted";
    const d2Mode = d2.isolated ? "blocked" : d2.compromised ? "attack" : "trusted";
    const d3Mode = d3.isolated ? "blocked" : d3.compromised ? "attack" : "trusted";

    const scenarioOverlay = showWorm
      ? `
        ${drawLink("M731,144 C731,34 335,34 335,62", d4.isolated ? "blocked" : "attack", { x: 525, y: 38, text: d4.isolated ? "WORM BLOCKED" : "SMB PROBE" })}
        ${drawLink("M731,220 C731,330 335,330 335,302", d4.isolated ? "blocked" : "attack")}
        ${drawLink("M648,182 C600,126 458,126 420,174", d4.isolated ? "blocked" : "attack")}
      `
      : showBrute
      ? `
        ${drawLink("M525,226 L525,260", devInetA.isolated ? "blocked" : "attack", { x: 525, y: 244, text: devInetA.isolated ? "LOGIN BLOCKED" : "BRUTE-FORCE" })}
        ${drawCard(devInetA, 438, 260, 174, 72, { title: "Dev Internet A" })}
        ${drawLink("M612,296 C780,296 946,296 946,220", devInetA.isolated ? "blocked" : "attack")}
      `
      : showDdos
      ? `
        ${drawLink("M947,144 C947,20 108,20 108,70", coreA.isolated ? "blocked" : "attack", { x: 525, y: 22, text: coreA.isolated ? "FLOOD SINKHOLED" : "DDoS FLOOD" })}
        ${drawLink("M947,220 C947,344 108,344 108,294", "attack", { x: 525, y: 342, text: "FLOOD DETECTED" })}
      `
      : "";

    return `
      <svg class="arch-svg" viewBox="0 0 1050 364" role="img" aria-label="Project File Hub Architecture Diagram">
        <!-- Zone Frame -->
        <rect x="236" y="10" width="590" height="344" rx="18" fill="${zoneBg}" stroke="${zoneStroke}" stroke-width="1.2" stroke-dasharray="6 5" />
        <text x="256" y="30" font-size="10.5" font-weight="700" fill="${ipInk}" letter-spacing="0.08em" font-family="Plus Jakarta Sans, sans-serif">PROTECTED PROJECT HUB ZONE</text>

        <!-- Connectors (clean non-crossing orthogonal/curved routing) -->
        ${drawLink("M198,108 C220,108 220,48 256,48 L508,48 C525,48 525,62 525,138", coreAMode)}
        ${drawLink("M198,256 C220,256 220,318 256,318 L508,318 C525,318 525,302 525,226", coreBMode)}

        ${drawLink("M420,98 C432,98 428,158 438,160", d1Mode)}
        ${drawLink("M420,182 L438,182", d2Mode)}
        ${drawLink("M420,266 C432,266 428,206 438,204", d3Mode)}

        ${drawLink(
          "M612,182 L648,182",
          d4HubMode,
          attackType === "exfiltration" && d4.isolated
            ? { x: 630, y: 126, text: "FIREWALL DROP" }
            : attackType === "exfiltration" && d4.compromised
            ? { x: 630, y: 126, text: "EXFIL SPIKE" }
            : null
        )}
        ${drawLink(
          "M814,182 L862,182",
          c2D4Mode,
          d4.isolated
            ? { x: 838, y: 230, text: "C2 SEVERED" }
            : c2D4Mode === "attack"
            ? { x: 838, y: 230, text: "HIJACKED" }
            : null
        )}

        <!-- Left Core Gateways -->
        ${drawCard(coreA, 18, 70, 180, 76, { title: "Core Hub Alpha" })}
        ${drawCard(coreB, 18, 218, 180, 76, { title: "Core Hub Beta" })}

        <!-- Peer Devices 1-3 -->
        ${drawCard(d1, 250, 62, 170, 72, { title: "Device 1 (WS-01)" })}
        ${drawCard(d2, 250, 146, 170, 72, { title: "Device 2 (WS-02)" })}
        ${drawCard(d3, 250, 230, 170, 72, { title: "Device 3 (WS-03)" })}

        <!-- Central Hub -->
        ${drawCard(hub, 438, 138, 174, 88, { title: "Project File Hub", isHub: true })}

        <!-- Device 4 -->
        ${drawCard(d4, 648, 144, 166, 76, { title: "Device 4 (WS-04)" })}

        <!-- External C2 -->
        ${drawCard(c2, 862, 144, 170, 76, { title: "External C2", isC2: true })}

        <!-- Dynamic Scenario Overlay (Worm / Brute-Force / DDoS) -->
        ${scenarioOverlay}
      </svg>`;
  }

  function wireArchClicks(container, isOverview = false) {
    container.querySelectorAll("[data-arch-node]").forEach((g) => {
      g.addEventListener("click", () => {
        const nid = g.getAttribute("data-arch-node");
        if (!nid) return;
        state.selectedNodeId = nid;
        if (isOverview) {
          switchView("lab");
        }
        renderInspector();
        renderArchDiagrams();
      });
    });
  }

  function renderArchDiagrams() {
    if (!state.sim) return;
    const ov = $("ov-arch-mount");
    const lab = $("lab-arch-mount");
    if (ov) {
      ov.innerHTML = buildArchSvg(state.sim, "ov");
      wireArchClicks(ov, true);
    }
    if (lab) {
      lab.innerHTML = buildArchSvg(state.sim, "lab");
      wireArchClicks(lab, false);
    }
  }

  // ---------------------------------------------------------------------------
  // 133-Node Organic Dual-Hub Radial Fan Layout (keeps existing Kucing colors)
  // ---------------------------------------------------------------------------
  function buildClusterLayout(nodes) {
    // Hero Network Map layout (13 large legible machine cards matching reference UI + 120 quiet satellite dots)
    const OX = 20;
    const OY = 8;
    const pt = (x, y) => ({ x: x - OX, y: y - OY });

    const coords = new Map();
    const setPos = (id, x, y, r, opts = {}) => {
      const p = pt(x, y);
      coords.set(id, { lx: p.x, ly: p.y, r, ...opts });
    };

    // 13 large rectangular core device cards (zero overlap, crisp corridors for Lock/Alert/Scan badges!)
    const hubA = { x: 190, y: 175 };
    const hubB = { x: 190, y: 485 };
    const hubC = { x: 680, y: 100 };

    setPos("core-hub-a", hubA.x, hubA.y, 12, { isCore: true, isHub: true, isTile: true, cw: 134, ch: 68, hostKind: "server", labelText: "Core Hub Alpha" });
    setPos("core-hub-b", hubB.x, hubB.y, 12, { isCore: true, isHub: true, isTile: true, cw: 134, ch: 68, hostKind: "server", labelText: "Core Hub Beta" });
    setPos("core-hub-c", hubC.x, hubC.y, 11, { isCore: true, isHub: true, isTile: true, cw: 134, ch: 64, hostKind: "gateway", labelText: "Edge Gateway C" });

    // Quiet satellite arcs behind Core Hub Alpha (left side)
    const fanARings = [
      [96, 12, 118, 242],
      [120, 16, 112, 248],
      [144, 18, 108, 252],
    ];
    let aIdx = 1;
    for (const [radius, count, degStart, degEnd] of fanARings) {
      for (let i = 0; i < count; i++) {
        const ang = ((degStart + (degEnd - degStart) * (i / Math.max(count - 1, 1))) * Math.PI) / 180;
        setPos(`net-a-${aIdx}`, hubA.x + radius * Math.cos(ang), hubA.y + radius * Math.sin(ang), 4.0);
        aIdx++;
      }
    }

    // Compact 4x6 shared bridge dot cluster between Alpha & Beta
    let brIdx = 1;
    for (let row = 0; row < 4; row++) {
      for (let col = 0; col < 6; col++) {
        setPos(`bridge-${brIdx}`, 132 + col * 23, 286 + row * 28, 3.8);
        brIdx++;
      }
    }

    // Quiet satellite arcs behind Core Hub Beta (left side)
    const fanBRings = [
      [96, 10, 118, 242],
      [120, 12, 112, 248],
      [144, 14, 108, 252],
    ];
    let bIdx = 1;
    for (const [radius, count, degStart, degEnd] of fanBRings) {
      for (let i = 0; i < count; i++) {
        const ang = ((degStart + (degEnd - degStart) * (i / Math.max(count - 1, 1))) * Math.PI) / 180;
        setPos(`net-b-${bIdx}`, hubB.x + radius * Math.cos(ang), hubB.y + radius * Math.sin(ang), 4.0);
        bIdx++;
      }
    }

    // Clean upward arc of cloud dots above Edge Gateway C
    for (let i = 0; i < 14; i++) {
      const ring = i % 2;
      const k = Math.floor(i / 2);
      const rad = ring === 0 ? 54 : 74;
      const deg = ring === 0 ? -156 + (132 * k) / 6 : -148 + (116 * k) / 6;
      const ang = (deg * Math.PI) / 180;
      setPos(`cloud-c-${i + 1}`, hubC.x + rad * Math.cos(ang), hubC.y + rad * Math.sin(ang), 3.6);
    }

    // Hero core mesh (matches uploaded SOC reference UI proportions & spacing)
    setPos("dev-nat", 395, 315, 11, { isCore: true, isTile: true, cw: 118, ch: 62, hostKind: "gateway", labelText: "Dev NAT" });
    setPos("device-1", 475, 115, 11, { isCore: true, isTile: true, cw: 132, ch: 66, hostKind: "pc", labelText: "Device 1 (WS-01)" });
    setPos("device-2", 475, 515, 11, { isCore: true, isTile: true, cw: 132, ch: 66, hostKind: "pc", labelText: "Device 2 (WS-02)" });
    setPos("project-hub", 680, 315, 14, { isCore: true, isHub: true, isTile: true, cw: 148, ch: 76, hostKind: "server", labelText: "Project File Hub" });
    setPos("device-3", 680, 520, 11, { isCore: true, isTile: true, cw: 132, ch: 66, hostKind: "pc", labelText: "Device 3 (WS-03)" });
    setPos("device-4", 905, 315, 12, { isCore: true, isTile: true, cw: 136, ch: 70, hostKind: "pc", labelText: "Device 4 (WS-04)" });
    setPos("dev-internet-a", 905, 125, 11, { isCore: true, isTile: true, cw: 134, ch: 64, hostKind: "globe", labelText: "Dev Internet A" });
    setPos("dev-vpc", 905, 515, 12, { isCore: true, isTile: true, cw: 138, ch: 66, hostKind: "gateway", labelText: "Development VPC" });
    setPos("hacker-c2", 1120, 210, 12, { isCore: true, isTile: true, cw: 134, ch: 68, hostKind: "alert", labelText: "External C2" });
    setPos("dev-internet-b", 1120, 515, 11, { isCore: true, isTile: true, cw: 134, ch: 64, hostKind: "globe", labelText: "Dev Internet B" });

    const layoutNodes = nodes.map((n) => {
      const mapped = coords.get(n.id);
      if (mapped) return { ...n, ...mapped };
      return {
        ...n,
        lx: (n.x || 700) - OX,
        ly: (n.y || 380) - OY,
        r: 4.0,
        isCore: Boolean(n.is_project_core),
        isTile: false,
      };
    });

    return { layoutNodes, layoutZones: [] };
  }

  function fitClusterMatrix() {
    const canvas = $("cluster-canvas");
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    // Exact bounds of all 133 nodes incl. leftmost Alpha/Beta satellite arcs & rightmost External C2 card
    const nodes = state.matrix.layoutNodes && state.matrix.layoutNodes.length
      ? state.matrix.layoutNodes
      : (state.sim ? buildClusterLayout(state.sim.nodes || []).layoutNodes : []);
    let minX = 10, maxX = 1190, minY = 10, maxY = 615;
    if (nodes.length) {
      minX = Math.min(...nodes.map((n) => n.lx - (n.isTile ? (n.cw || 134) / 2 : n.r + 4)));
      maxX = Math.max(...nodes.map((n) => n.lx + (n.isTile ? (n.cw || 134) / 2 : n.r + 4)));
      minY = Math.min(...nodes.map((n) => n.ly - (n.isTile ? (n.ch || 66) / 2 : n.r + 4)));
      maxY = Math.max(...nodes.map((n) => n.ly + (n.isTile ? (n.ch || 66) / 2 : n.r + 4)));
    }
    const worldW = Math.max(400, maxX - minX);
    const worldH = Math.max(300, maxY - minY);
    const s = Math.min(rect.width / worldW, rect.height / worldH) * 0.92;
    state.matrix.zoom = s;
    state.matrix.panX = (rect.width - worldW * s) / 2 - minX * s;
    state.matrix.panY = (rect.height - worldH * s) / 2 - minY * s;
    state.matrix.initialized = true;
  }

  function centerOnNode(nodeId, zoomMin = 1.0) {
    const canvas = $("cluster-canvas");
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    const target = state.matrix.layoutNodes.find((n) => n.id === nodeId);
    if (!target || !rect.width || !rect.height) return;
    state.matrix.zoom = Math.max(state.matrix.zoom, zoomMin);
    state.matrix.panX = rect.width / 2 - target.lx * state.matrix.zoom;
    state.matrix.panY = rect.height / 2 - target.ly * state.matrix.zoom;
  }

  function drawEdgeBadge(ctx, mx, my, kind, color, bg) {
    const sz = 18;
    roundRect(ctx, mx - sz / 2, my - sz / 2, sz, sz, 4.5);
    ctx.fillStyle = bg;
    ctx.fill();
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.2;
    ctx.stroke();

    ctx.save();
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.lineWidth = 1.3;
    ctx.lineCap = "round";
    if (kind === "lock") {
      // Shackle + lock body
      ctx.beginPath();
      ctx.arc(mx, my - 2, 3, Math.PI, 0);
      ctx.stroke();
      ctx.fillRect(mx - 4, my - 1.5, 8, 6);
    } else if (kind === "alert") {
      // Exclamation triangle glyph
      ctx.beginPath();
      ctx.moveTo(mx, my - 5);
      ctx.lineTo(mx + 4.8, my + 4.2);
      ctx.lineTo(mx - 4.8, my + 4.2);
      ctx.closePath();
      ctx.stroke();
      ctx.fillRect(mx - 0.7, my - 1.6, 1.4, 3.2);
      ctx.fillRect(mx - 0.7, my + 2.3, 1.4, 1.1);
    } else {
      // Scan reticle glyph
      ctx.strokeRect(mx - 4, my - 4, 8, 8);
      ctx.beginPath();
      ctx.arc(mx, my, 1.6, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }

  function drawHostGlyph(ctx, x, y, kind, color) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.lineWidth = 1.35;
    ctx.lineCap = "round";
    if (kind === "server") {
      ctx.strokeRect(x - 6, y - 4.5, 12, 3.8);
      ctx.strokeRect(x - 6, y + 0.5, 12, 3.8);
      ctx.fillRect(x + 2.5, y - 3, 1.4, 1.2);
      ctx.fillRect(x + 2.5, y + 2, 1.4, 1.2);
    } else if (kind === "pc") {
      ctx.strokeRect(x - 6, y - 4.5, 12, 7.5);
      ctx.beginPath();
      ctx.moveTo(x - 3, y + 4.8);
      ctx.lineTo(x + 3, y + 4.8);
      ctx.stroke();
    } else if (kind === "gateway") {
      ctx.beginPath();
      ctx.moveTo(x, y - 5.5);
      ctx.lineTo(x + 5.5, y);
      ctx.lineTo(x, y + 5.5);
      ctx.lineTo(x - 5.5, y);
      ctx.closePath();
      ctx.stroke();
    } else if (kind === "alert") {
      ctx.beginPath();
      ctx.moveTo(x, y - 5.5);
      ctx.lineTo(x + 5.5, y + 4.5);
      ctx.lineTo(x - 5.5, y + 4.5);
      ctx.closePath();
      ctx.stroke();
      ctx.fillRect(x - 0.8, y - 2, 1.6, 3.4);
      ctx.fillRect(x - 0.8, y + 2.3, 1.6, 1.3);
    } else {
      ctx.beginPath();
      ctx.arc(x, y, 5, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 5, y);
      ctx.lineTo(x + 5, y);
      ctx.stroke();
    }
    ctx.restore();
  }

  function renderMatrixMinimap(viewW, viewH, layoutNodes, dark) {
    const mm = $("matrix-minimap");
    if (!mm) return;
    const ctx = mm.getContext("2d");
    const mw = mm.width;
    const mh = mm.height;
    ctx.clearRect(0, 0, mw, mh);
    const sx = mw / 1210;
    const sy = mh / 626;
    const sc = Math.min(sx, sy) * 0.88;
    const ox = (mw - 1210 * sc) / 2 + 12 * sc;
    const oy = (mh - 626 * sc) / 2;

    layoutNodes.forEach((n) => {
      const tone = statusTone(n);
      ctx.fillStyle =
        tone === "iso"
          ? "#818CF8"
          : tone === "crit"
          ? "#FB7185"
          : tone === "warn"
          ? "#F59E0B"
          : n.isHub
          ? "#60A5FA"
          : dark ? "#22C55E" : "#059669";
      const x = ox + n.lx * sc;
      const y = oy + n.ly * sc;
      if (n.isTile) {
        ctx.fillRect(x - 3, y - 1.8, 6, 3.6);
      } else {
        ctx.fillRect(x - 1, y - 1, 2, 2);
      }
    });

    // Live viewport rectangle
    const vx0 = ox + (-state.matrix.panX / state.matrix.zoom) * sc;
    const vy0 = oy + (-state.matrix.panY / state.matrix.zoom) * sc;
    const vw = (viewW / state.matrix.zoom) * sc;
    const vh = (viewH / state.matrix.zoom) * sc;
    ctx.strokeStyle = dark ? "#4ADE80" : "#059669";
    ctx.lineWidth = 1.2;
    ctx.strokeRect(
      Math.max(1, vx0),
      Math.max(1, vy0),
      Math.min(mw - 2, Math.max(8, vw)),
      Math.min(mh - 2, Math.max(8, vh))
    );
  }

  function renderClusterMatrix() {
    const canvas = $("cluster-canvas");
    if (!canvas || !state.sim || state.lens !== "matrix") return;
    const parent = canvas.parentElement;
    const rect = parent.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(rect.width * dpr) || canvas.height !== Math.round(rect.height * dpr)) {
      canvas.width = Math.round(rect.width * dpr);
      canvas.height = Math.round(rect.height * dpr);
    }

    const { layoutNodes, layoutZones } = buildClusterLayout(state.sim.nodes || []);
    state.matrix.layoutNodes = layoutNodes;
    state.matrix.layoutZones = layoutZones;
    if (!state.matrix.initialized) fitClusterMatrix();

    const posMap = {};
    const degreeMap = {};
    layoutNodes.forEach((n) => {
      posMap[n.id] = n;
      degreeMap[n.id] = 0;
    });

    const edges = (state.sim.edges || []).filter((e) => !(e.kind === "attack" && e.status === "dormant"));
    const neighborSet = new Set();
    if (state.selectedNodeId) neighborSet.add(state.selectedNodeId);
    edges.forEach((e) => {
      if (degreeMap[e.source] != null) degreeMap[e.source]++;
      if (degreeMap[e.target] != null) degreeMap[e.target]++;
      if (e.source === state.selectedNodeId) neighborSet.add(e.target);
      if (e.target === state.selectedNodeId) neighborSet.add(e.source);
    });

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, rect.width, rect.height);

    ctx.save();
    ctx.translate(state.matrix.panX, state.matrix.panY);
    ctx.scale(state.matrix.zoom, state.matrix.zoom);

    const dark = isDark();
    const q = state.matrix.search.trim().toLowerCase();
    const rf = state.matrix.riskFilter;
    const df = state.matrix.deviceFilter || "all";
    const pathOn = Boolean(state.matrix.pathMode && state.selectedNodeId);

    const isNodeMatch = (n) => {
      if (q && !`${n.label} ${n.ip} ${n.id} ${n.cluster}`.toLowerCase().includes(q)) return false;
      if ((rf === "warn" || df === "warn") && n.risk_score < 40) return false;
      if (rf === "crit" && n.risk_score < 70) return false;
      if ((rf === "iso" || df === "iso") && !n.isolated) return false;
      if (df === "core" && !n.isTile) return false;
      if (pathOn && !neighborSet.has(n.id)) return false;
      return true;
    };

    const matchMap = {};
    layoutNodes.forEach((n) => (matchMap[n.id] = isNodeMatch(n)));

    const badgeBg = dark ? "#12151B" : "#FFFFFF";
    const edgeBadges = [];

    // 1. Base radial fan, bridge & infra edges
    edges.forEach((e) => {
      if (e.status === "attack" || e.status === "blocked") return;
      const a = posMap[e.source];
      const b = posMap[e.target];
      if (!a || !b) return;
      const isPathEdge = pathOn && (e.source === state.selectedNodeId || e.target === state.selectedNodeId);
      const anyMatch = matchMap[a.id] && matchMap[b.id];

      ctx.beginPath();
      ctx.moveTo(a.lx, a.ly);
      ctx.lineTo(b.lx, b.ly);
      if (isPathEdge) {
        ctx.strokeStyle = dark ? "#4ADE80" : "#059669";
        ctx.lineWidth = 2.4;
        ctx.globalAlpha = 1;
        if (a.isTile && b.isTile) {
          edgeBadges.push({ mx: (a.lx + b.lx) / 2, my: (a.ly + b.ly) / 2, kind: "scan", color: dark ? "#4ADE80" : "#059669" });
        }
      } else {
        if (e.kind === "bridge") {
          ctx.strokeStyle = dark ? "rgba(148,163,184,0.30)" : "rgba(71,85,105,0.28)";
          ctx.lineWidth = 1.0;
        } else if (e.kind === "infra" || e.kind === "project") {
          ctx.strokeStyle = dark ? "rgba(148,163,184,0.42)" : "rgba(71,85,105,0.38)";
          ctx.lineWidth = 1.35;
          if (a.isTile && b.isTile && !pathOn) {
            edgeBadges.push({ mx: (a.lx + b.lx) / 2, my: (a.ly + b.ly) / 2, kind: "lock", color: dark ? "#94A3B8" : "#64748B" });
          }
        } else {
          ctx.strokeStyle = dark ? "rgba(148,163,184,0.22)" : "rgba(100,116,139,0.20)";
          ctx.lineWidth = 0.9;
        }
        ctx.globalAlpha = anyMatch && !pathOn ? 1 : pathOn ? 0.10 : 0.14;
      }
      ctx.setLineDash([]);
      ctx.stroke();
    });

    // 2. Highlighted attack / blocked edges on top
    edges.forEach((e) => {
      if (e.status !== "attack" && e.status !== "blocked") return;
      const a = posMap[e.source];
      const b = posMap[e.target];
      if (!a || !b) return;
      ctx.globalAlpha = 1;
      ctx.beginPath();
      ctx.moveTo(a.lx, a.ly);
      ctx.lineTo(b.lx, b.ly);
      if (e.status === "attack") {
        ctx.strokeStyle = dark ? "#FB7185" : "#E11D48";
        ctx.lineWidth = 2.6;
        ctx.setLineDash([6, 4]);
        if (a.isTile && b.isTile) {
          edgeBadges.push({ mx: (a.lx + b.lx) / 2, my: (a.ly + b.ly) / 2, kind: "alert", color: dark ? "#FB7185" : "#E11D48" });
        }
      } else {
        ctx.strokeStyle = dark ? "#818CF8" : "#4F46E5";
        ctx.lineWidth = 2.2;
        ctx.setLineDash([4, 4]);
        if (a.isTile && b.isTile) {
          edgeBadges.push({ mx: (a.lx + b.lx) / 2, my: (a.ly + b.ly) / 2, kind: "lock", color: dark ? "#818CF8" : "#4F46E5" });
        }
      }
      ctx.stroke();
      ctx.setLineDash([]);
    });

    // Draw Lock / Scan / Alert mid-edge badges
    ctx.globalAlpha = 1;
    edgeBadges.forEach((b) => drawEdgeBadge(ctx, b.mx, b.my, b.kind, b.color, badgeBg));

    // 3. Draw 120 radial leaf nodes (crisp dots keeping the barbell silhouette)
    layoutNodes.forEach((n) => {
      if (n.isTile) return;
      const match = matchMap[n.id];
      const tone = statusTone(n);
      const fill =
        tone === "iso"
          ? dark ? "#818CF8" : "#4F46E5"
          : tone === "crit"
          ? dark ? "#FB7185" : "#E11D48"
          : tone === "warn"
          ? "#F59E0B"
          : "#10B981";
      ctx.globalAlpha = match ? 1 : 0.14;
      if (n.id === state.selectedNodeId || n.id === state.matrix.hoverId || tone === "crit" || tone === "iso") {
        ctx.beginPath();
        ctx.arc(n.lx, n.ly, n.r + 4.5, 0, Math.PI * 2);
        ctx.fillStyle = tone === "crit" ? "rgba(251,113,133,0.28)" : tone === "iso" ? "rgba(129,140,248,0.28)" : "rgba(74,222,128,0.26)";
        ctx.fill();
      }
      ctx.beginPath();
      ctx.arc(n.lx, n.ly, n.r, 0, Math.PI * 2);
      ctx.fillStyle = fill;
      ctx.fill();
      ctx.strokeStyle = dark ? "#12151B" : "#FFFFFF";
      ctx.lineWidth = 1.4;
      ctx.stroke();
      ctx.globalAlpha = 1;
    });

    // 4. Draw 13 core machine nodes as LARGE glowing rectangular tiles (matching reference UI)
    layoutNodes.forEach((n) => {
      if (!n.isTile) return;
      const match = matchMap[n.id];
      const tone = statusTone(n);
      const isSelected = n.id === state.selectedNodeId;
      const isHover = n.id === state.matrix.hoverId;
      const cw = n.cw || 134;
      const ch = n.ch || 66;
      const x0 = n.lx - cw / 2;
      const y0 = n.ly - ch / 2;

      const accent =
        tone === "iso"
          ? dark ? "#818CF8" : "#4F46E5"
          : tone === "crit"
          ? dark ? "#F87171" : "#E11D48"
          : tone === "warn"
          ? "#F59E0B"
          : isSelected || isHover
          ? dark ? "#4ADE80" : "#059669"
          : n.isHub
          ? dark ? "#60A5FA" : "#1D4ED8"
          : dark ? "#22C55E" : "#059669";

      ctx.globalAlpha = match ? 1 : 0.22;

      // Ambient glow behind threatened, isolated, or selected tile
      if (tone === "crit" || tone === "iso" || isSelected || isHover) {
        ctx.save();
        ctx.shadowColor = accent;
        ctx.shadowBlur = tone === "crit" ? 32 : 24;
        roundRect(ctx, x0, y0, cw, ch, 7);
        ctx.fillStyle = dark ? "#0F1217" : "#FFFFFF";
        ctx.fill();
        ctx.restore();
      }

      roundRect(ctx, x0, y0, cw, ch, 7);
      ctx.fillStyle =
        tone === "crit"
          ? dark ? "#211014" : "#FFF5F6"
          : tone === "iso"
          ? dark ? "#16172A" : "#F5F6FF"
          : dark ? "#111419" : "#FFFFFF";
      ctx.fill();
      ctx.strokeStyle = isSelected || tone === "crit" || tone === "iso" ? accent : dark ? "#2A313D" : "#CBD5E1";
      ctx.lineWidth = isSelected || tone === "crit" || tone === "iso" ? 2.0 : 1.25;
      ctx.stroke();

      // Crisp centered icon glyph near top
      drawHostGlyph(ctx, n.lx, y0 + 16, n.hostKind || "pc", accent);

      // Node Name (crisp bold title)
      const title = n.labelText || n.label;
      ctx.font = "700 11.4px 'Plus Jakarta Sans', sans-serif";
      ctx.textAlign = "center";
      ctx.fillStyle = dark ? "#F1F5F9" : "#141413";
      ctx.fillText(title, n.lx, y0 + 36);

      // Mono IP + tiny issue/link badge below
      ctx.font = "500 9.4px 'JetBrains Mono', monospace";
      ctx.fillStyle = dark ? "#94A3B8" : "#64748B";
      ctx.fillText(n.ip, n.lx, y0 + 50);

      const deg = degreeMap[n.id] || 0;
      const chip = tone === "crit" ? `Risk ${n.risk_score}` : tone === "iso" ? "ISOLATED" : `${deg} links`;
      ctx.font = "700 8.2px 'JetBrains Mono', monospace";
      ctx.fillStyle = tone === "crit" || tone === "iso" ? accent : dark ? "#64748B" : "#94A3B8";
      ctx.fillText(chip, n.lx, y0 + ch - 5);

      ctx.textAlign = "left";
      ctx.globalAlpha = 1;
    });

    // Label pill if user clicks/hovers a leaf node
    const focusLeaf = layoutNodes.find((n) => !n.isTile && (n.id === state.selectedNodeId || n.id === state.matrix.hoverId || statusTone(n) === "crit" || statusTone(n) === "iso"));
    if (focusLeaf) {
      drawNodeTag(
        ctx,
        focusLeaf,
        focusLeaf.label,
        dark ? "rgba(20,24,33,0.94)" : "rgba(255,255,255,0.96)",
        dark ? "#F1F5F9" : "#141413",
        "above",
        dark ? "rgba(74,222,128,0.55)" : "rgba(5,150,105,0.45)"
      );
    }

    ctx.restore();
    renderMatrixMinimap(rect.width, rect.height, layoutNodes, dark);
  }

  function renderDevicesPane() {
    if (!state.sim) return;
    const listEl = $("lab-devices-list");
    if (!listEl) return;
    const nodes = state.sim.nodes || [];
    const st = state.sim.stats || {};

    $("dev-net-count").textContent = String(nodes.length);
    const threats = (st.compromised_nodes || 0) + (st.isolated_nodes || 0);
    $("dev-net-sub").textContent = threats
      ? `${threats} flagged · ${st.safe_nodes || 0} safe`
      : `Online · ${nodes.length} active nodes`;

    const peakRisk = nodes.reduce((m, n) => Math.max(m, Number(n.risk_score || 0)), 0);
    $("dev-threat-num").textContent = String(peakRisk);
    const arc = $("dev-threat-arc");
    if (arc) {
      const circ = 106.8;
      arc.setAttribute("stroke-dashoffset", String(circ - (Math.min(100, peakRisk) / 100) * circ));
      arc.setAttribute("stroke", peakRisk >= 70 ? "var(--crit)" : peakRisk >= 40 ? "var(--warn)" : "var(--ok)");
    }

    const q = state.matrix.search.trim().toLowerCase();
    const df = state.matrix.deviceFilter || "all";
    const coreOrder = [
      "project-hub", "device-4", "device-1", "device-2", "device-3",
      "core-hub-a", "core-hub-b", "core-hub-c", "dev-nat", "dev-vpc",
      "dev-internet-a", "dev-internet-b", "hacker-c2",
    ];
    const coreSet = new Set(coreOrder);

    // Edge counts per node
    const deg = {};
    (state.sim.edges || []).forEach((e) => {
      if (e.kind === "attack" && e.status === "dormant") return;
      deg[e.source] = (deg[e.source] || 0) + 1;
      deg[e.target] = (deg[e.target] || 0) + 1;
    });

    const filtered = nodes.filter((n) => {
      if (q && !`${n.label} ${n.ip} ${n.id} ${n.cluster}`.toLowerCase().includes(q)) return false;
      if (df === "warn" && n.risk_score < 40) return false;
      if (df === "iso" && !n.isolated) return false;
      if (df === "core" && !coreSet.has(n.id)) return false;
      return true;
    });

    filtered.sort((a, b) => {
      const pa = (a.isolated || a.compromised ? 0 : coreSet.has(a.id) ? 1 : 2);
      const pb = (b.isolated || b.compromised ? 0 : coreSet.has(b.id) ? 1 : 2);
      if (pa !== pb) return pa - pb;
      if (b.risk_score !== a.risk_score) return b.risk_score - a.risk_score;
      return coreOrder.indexOf(a.id) - coreOrder.indexOf(b.id);
    });

    const shown = filtered.slice(0, 32);
    listEl.innerHTML = shown.length
      ? shown
          .map((n) => {
            const tone = statusTone(n);
            const ringColor = tone === "iso" ? "var(--iso)" : tone === "crit" ? "var(--crit)" : tone === "warn" ? "var(--warn)" : "var(--ok)";
            const circ = 75.4;
            const dashOff = circ - (Math.min(100, Number(n.risk_score || 0)) / 100) * circ;
            const iconTxt = n.id.includes("hub") ? "▤" : n.id === "hacker-c2" ? "⚠" : n.id.includes("internet") ? "◎" : "▭";
            const statusWord = n.isolated ? "Isolated" : n.compromised ? "Threat" : n.status === "suspicious" ? "Warning" : "Active";
            return `
            <button type="button" class="dev-card ${state.selectedNodeId === n.id ? "selected" : ""} tone-${tone}" data-dev-list-id="${esc(n.id)}">
              <span class="dev-card-icon tone-${tone}">${iconTxt}</span>
              <span class="dev-card-body">
                <span class="dev-card-name">${esc(n.label)}</span>
                <span class="dev-card-sub">${esc(statusWord)} · ${deg[n.id] || 0} links</span>
                <span class="dev-card-sub" style="opacity:.78;">${esc(n.ip)}</span>
              </span>
              <span class="dev-card-ring">
                <svg viewBox="0 0 28 28">
                  <circle cx="14" cy="14" r="12" fill="none" stroke="var(--ring-track)" stroke-width="2.6" />
                  <circle cx="14" cy="14" r="12" fill="none" stroke="${ringColor}" stroke-width="2.6" stroke-linecap="round" stroke-dasharray="${circ}" stroke-dashoffset="${dashOff.toFixed(1)}" transform="rotate(-90 14 14)" />
                </svg>
                <span>${Number(n.risk_score || 0)}</span>
              </span>
            </button>`;
          })
          .join("") +
        (filtered.length > 32
          ? `<div class="muted-sm" style="text-align:center;padding:6px;">+${filtered.length - 32} more nodes — use Search to narrow</div>`
          : "")
      : `<div class="muted-sm" style="text-align:center;padding:24px 8px;">No matching devices.</div>`;

    listEl.querySelectorAll("[data-dev-list-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nid = btn.getAttribute("data-dev-list-id");
        state.selectedNodeId = nid;
        renderInspector();
        renderDevicesPane();
        if (state.lens === "matrix") {
          centerOnNode(nid, 0.96);
          renderClusterMatrix();
        } else {
          renderArchDiagrams();
        }
      });
    });
  }

  function roundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  function pickMatrixNode(clientX, clientY) {
    const canvas = $("cluster-canvas");
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const wx = (clientX - rect.left - state.matrix.panX) / state.matrix.zoom;
    const wy = (clientY - rect.top - state.matrix.panY) / state.matrix.zoom;
    // Check rectangular core tiles first so clicking anywhere inside a card selects it
    for (const n of state.matrix.layoutNodes) {
      if (!n.isTile) continue;
      const hw = (n.cw || 96) / 2;
      const hh = (n.ch || 48) / 2;
      if (wx >= n.lx - hw && wx <= n.lx + hw && wy >= n.ly - hh && wy <= n.ly + hh) {
        return n;
      }
    }
    let best = null;
    let bestD = Infinity;
    for (const n of state.matrix.layoutNodes) {
      if (n.isTile) continue;
      const d = Math.hypot(wx - n.lx, wy - n.ly);
      if (d <= Math.max(11, n.r + 6) && d < bestD) {
        best = n;
        bestD = d;
      }
    }
    return best;
  }

  // ---------------------------------------------------------------------------
  // Telemetry Chart (Crisp Light Area Chart)
  // ---------------------------------------------------------------------------
  function renderTelemetryChart() {
    const canvas = $("telemetry-canvas");
    if (!canvas || !state.sim) return;
    const hist = state.sim.telemetry_history || [];
    const rect = canvas.parentElement.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, rect.width, rect.height);

    const pad = { top: 18, right: 16, bottom: 26, left: 42 };
    const w = rect.width - pad.left - pad.right;
    const h = rect.height - pad.top - pad.bottom;

    if (hist.length < 2) {
      ctx.fillStyle = "#78766F";
      ctx.font = "500 12px 'Plus Jakarta Sans', sans-serif";
      ctx.fillText("Collecting live telemetry…", pad.left, pad.top + h / 2);
      return;
    }

    const maxMbps = Math.max(10, ...hist.map((p) => Number(p.total_mbps || 0))) * 1.15;

    const dark = isDark();
    // Gridlines
    ctx.strokeStyle = dark ? "#27272F" : "#ECEAE3";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (h / 4) * i;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + w, y);
      ctx.stroke();

      const val = Math.round(maxMbps * (1 - i / 4));
      ctx.fillStyle = dark ? "#8A887F" : "#8B8880";
      ctx.font = "500 10px 'JetBrains Mono', monospace";
      ctx.fillText(`${val}`, 6, y + 3);
    }

    const xAt = (i) => pad.left + (i / Math.max(1, hist.length - 1)) * w;
    const yMbps = (v) => pad.top + h - (Math.min(maxMbps, v) / maxMbps) * h;
    const yRisk = (v) => pad.top + h - (Math.min(100, Math.max(0, v)) / 100) * h;

    const lineCobalt = dark ? "#60A5FA" : "#1D4ED8";
    const lineCrit = dark ? "#FB7185" : "#E11D48";

    // Area fill for MB/s
    ctx.beginPath();
    hist.forEach((p, i) => {
      const x = xAt(i);
      const y = yMbps(Number(p.total_mbps || 0));
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineTo(xAt(hist.length - 1), pad.top + h);
    ctx.lineTo(xAt(0), pad.top + h);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + h);
    grad.addColorStop(0, dark ? "rgba(96, 165, 250, 0.22)" : "rgba(29, 78, 216, 0.16)");
    grad.addColorStop(1, dark ? "rgba(96, 165, 250, 0.01)" : "rgba(29, 78, 216, 0.01)");
    ctx.fillStyle = grad;
    ctx.fill();

    // Cobalt line: Outbound MB/s
    ctx.beginPath();
    hist.forEach((p, i) => {
      const x = xAt(i);
      const y = yMbps(Number(p.total_mbps || 0));
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = lineCobalt;
    ctx.lineWidth = 2;
    ctx.stroke();

    // Crimson dashed line: Peak AI Risk
    ctx.beginPath();
    ctx.setLineDash([4, 4]);
    hist.forEach((p, i) => {
      const x = xAt(i);
      const y = yRisk(Number(p.max_risk || 0));
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = lineCrit;
    ctx.lineWidth = 1.8;
    ctx.stroke();
    ctx.setLineDash([]);

    // X-axis first/last labels
    ctx.fillStyle = dark ? "#8A887F" : "#8B8880";
    ctx.font = "500 10px 'JetBrains Mono', monospace";
    ctx.fillText(hist[0].label || "", pad.left, rect.height - 7);
    const endLbl = hist[hist.length - 1].label || "";
    ctx.fillText(endLbl, pad.left + w - ctx.measureText(endLbl).width, rect.height - 7);

    // Inline legend
    ctx.fillStyle = lineCobalt;
    ctx.fillRect(pad.left, 4, 10, 3);
    ctx.fillStyle = dark ? "#B9B7AE" : "#504F4A";
    ctx.font = "600 10.5px 'Plus Jakarta Sans', sans-serif";
    ctx.fillText("Traffic (MB/s)", pad.left + 15, 9);

    ctx.fillStyle = lineCrit;
    ctx.fillRect(pad.left + 104, 4, 10, 3);
    ctx.fillStyle = dark ? "#B9B7AE" : "#504F4A";
    ctx.fillText("Peak Risk (0-100)", pad.left + 119, 9);
  }

  // ---------------------------------------------------------------------------
  // Render Views
  // ---------------------------------------------------------------------------
  function renderChrome() {
    const stats = state.sim?.stats || {};
    const compromised = stats.compromised_nodes || 0;
    const isolated = stats.isolated_nodes || 0;
    const chip = $("global-posture-chip");
    const chipText = $("global-posture-text");

    if (compromised > 0) {
      chip.className = "status-chip chip-crit";
      chipText.textContent = `${compromised} Active Threat${compromised > 1 ? "s" : ""}`;
    } else if (isolated > 0) {
      chip.className = "status-chip chip-iso";
      chipText.textContent = `${isolated} Node${isolated > 1 ? "s" : ""} Contained`;
    } else {
      chip.className = "status-chip chip-ok";
      chipText.textContent = "All Systems Protected";
    }

    $("nav-badge-lab").textContent = String(stats.total_nodes || 0);
    $("nav-badge-fleet").textContent = String(state.real?.stats?.enrolled || 0);
    const totalRepos = (state.hub?.repos || []).length;
    $("nav-badge-vault").textContent = String(totalRepos);

    const mm = stats.model_metrics;
    $("sidebar-ml-line").textContent = mm ? `Model F1: ${mm.f1_score}%` : "Model F1: —";
    $("sidebar-clock").textContent = state.sim?.timestamp || "—";

    const dot = $("runtime-dot");
    if (state.staticMode) {
      dot.className = "dot dot-warn";
      $("runtime-label").textContent = "Standalone Demo";
      $("runtime-sub").textContent = "Browser Isolation Forest";
    } else {
      dot.className = "dot dot-ok";
      $("runtime-label").textContent = "Live Server";
      $("runtime-sub").textContent = state.serverBase || window.location.host;
    }
  }

  function renderOverview() {
    if (!state.sim) return;
    const st = state.sim.stats;
    const tgt = targetNode(state.sim);
    const mm = st.model_metrics || {};
    const hero = document.querySelector(".hero-card");

    const hasThreat = st.compromised_nodes > 0;
    const hasIso = st.isolated_nodes > 0;

    hero.classList.toggle("state-crit", hasThreat);
    hero.classList.toggle("state-iso", !hasThreat && hasIso);

    if (hasThreat) {
      $("ov-stage-pill").textContent = "ACTIVE THREAT DETECTED";
      $("ov-headline").textContent = `${tgt ? tgt.label : "An endpoint"} is exhibiting anomalous behavior.`;
      $("ov-desc").textContent = `Isolation Forest flagged risk score ${tgt ? tgt.risk_score : "—"}/100 under the ${state.sim.active_attack_type} scenario. Isolate immediately or inspect feature attribution.`;
    } else if (hasIso) {
      $("ov-stage-pill").textContent = "CONTAINED · ZERO ACCESS";
      $("ov-headline").textContent = `Threat contained — ${tgt ? tgt.label : "node"} isolated safely.`;
      $("ov-desc").textContent = "External C2 traffic is severed and Project File Hub egress is blocked. Run the 3-step Auto-Heal playbook when ready to restore clean access.";
    } else {
      $("ov-stage-pill").textContent = "BASELINE HEALTHY";
      $("ov-headline").textContent = "Project files and endpoints are operating normally.";
      $("ov-desc").textContent = "Continuous AI anomaly detection watches simulated hub traffic, signed host telemetry, and every repository push inside your Zero-Trust Shared Vault.";
    }

    $("ov-model-meta").textContent = `Isolation Forest · ${mm.avg_inference_ms ?? st.avg_detection_ms ?? "—"} ms inference`;
    const posture = hasThreat ? Math.max(18, 100 - (tgt?.risk_score || 70)) : hasIso ? 92 : 100;
    $("ov-posture-score").textContent = String(Math.round(posture));
    const arc = $("ov-ring-arc");
    const circ = 364.4;
    arc.style.strokeDashoffset = String(circ * (1 - posture / 100));
    arc.style.stroke = hasThreat
      ? isDark() ? "#FB7185" : "#E11D48"
      : hasIso
      ? isDark() ? "#818CF8" : "#4F46E5"
      : isDark() ? "#10B981" : "#047857";

    $("ov-safe-count").textContent = String(st.safe_nodes);
    $("ov-threat-count").textContent = String(st.compromised_nodes + st.suspicious_nodes);
    $("ov-iso-count").textContent = String(st.isolated_nodes);

    $("kpi-lab-total").textContent = String(st.total_nodes);
    $("kpi-lab-tag").textContent = hasThreat ? "Alert" : hasIso ? "Contained" : "Healthy";
    $("kpi-lab-tag").className = `kpi-tag ${hasThreat ? "tag-crit" : hasIso ? "tag-iso" : "tag-ok"}`;
    $("kpi-lab-sub").textContent = `${st.safe_nodes} safe · ${st.files_protected} files protected`;

    $("kpi-ml-acc").textContent = `${st.detection_accuracy ?? mm.accuracy ?? "—"}%`;
    $("kpi-ml-tag").textContent = `F1 ${mm.f1_score ?? "—"}%`;
    $("kpi-ml-sub").textContent = `${mm.samples_tested ?? "—"} labeled validation vectors`;

    const rStats = state.real?.stats || { enrolled: 0, online: 0, isolated: 0 };
    $("kpi-fleet-total").textContent = String(rStats.enrolled);
    $("kpi-fleet-tag").textContent = `${rStats.online} online`;
    $("kpi-fleet-tag").className = `kpi-tag ${rStats.online > 0 ? "tag-ok" : "tag-slate"}`;
    $("kpi-fleet-sub").textContent = state.real ? `${rStats.isolated} quarantined · HMAC verified` : "Start Python server for real hosts";

    const repos = state.hub?.repos || [];
    const totalFiles = repos.reduce((sum, r) => sum + (r.files?.length || 0), 0);
    const qCount = (state.hub?.quarantined || []).length;
    $("kpi-vault-files").textContent = String(totalFiles);
    $("kpi-vault-tag").textContent = qCount > 0 ? `${qCount} blocked` : "Clean";
    $("kpi-vault-tag").className = `kpi-tag ${qCount > 0 ? "tag-warn" : "tag-ok"}`;
    $("kpi-vault-sub").textContent = `${repos.length} repositories · ${qCount} quarantined`;

    // Quick overview diagram buttons
    const canIsolate = !!tgt && !tgt.isolated && (tgt.compromised || tgt.status === "suspicious");
    const canResolve = !!tgt && (tgt.isolated || tgt.compromised);
    $("ov-arch-isolate").disabled = !canIsolate;
    $("ov-arch-resolve").disabled = !canResolve;

    const latestTh = (state.sim.telemetry_history || []).slice(-1)[0];
    $("ov-hub-throughput").textContent = `Throughput: ${latestTh ? Number(latestTh.total_mbps || 0).toFixed(1) : "0.0"} MB/s`;

    // Activity feed on overview (top 6)
    const merged = collectUnifiedActivity().slice(0, 6);
    $("ov-activity-list").innerHTML = merged.length
      ? merged
          .map(
            (e) => `
          <div class="feed-item">
            <span class="feed-dot sev-${esc(e.severity)}"></span>
            <div class="feed-copy">
              <div class="feed-msg">${esc(e.message)}</div>
              <div class="feed-meta"><span>${esc(e.time)}</span><span>${esc(e.sourceLabel)}</span><span>${esc(e.actor)}</span></div>
            </div>
          </div>`
          )
          .join("")
      : `<div class="muted-sm" style="padding:28px 20px;text-align:center;">No events logged yet.</div>`;

    // Snapshot block (real fleet + vault)
    const devices = state.real?.devices || [];
    const devRows = devices.length
      ? devices.slice(0, 3).map(
          (d) => `
        <div class="snap-row">
          <div class="snap-row-main">
            <span class="dot ${d.online ? (d.isolated ? "dot-iso" : d.status === "compromised" ? "dot-crit" : "dot-ok") : "dot-offline"}"></span>
            <div><strong>${esc(d.label)}</strong><small>${esc(d.role)} · ${esc(d.ip)}</small></div>
          </div>
          <span class="pill ${d.online ? "pill-ok" : "pill-slate"}">${d.online ? `Risk ${d.risk_score}` : "Offline"}</span>
        </div>`
        ).join("")
      : `<div class="muted-sm" style="padding:4px 0;">No physical computers enrolled yet.</div>`;

    const repoRows = repos.length
      ? repos.slice(0, 3).map(
          (r) => `
        <div class="snap-row">
          <div class="snap-row-main">
            <div><strong style="font-family:var(--font-mono);">${esc(r.name)}</strong><small>${r.files.length} file${r.files.length === 1 ? "" : "s"} · ${esc(r.created_at)}</small></div>
          </div>
          <button class="btn btn-xs btn-ghost" data-jump-repo="${esc(r.name)}">Open →</button>
        </div>`
        ).join("")
      : `<div class="muted-sm" style="padding:4px 0;">Vault unavailable in static demo mode.</div>`;

    $("ov-snapshot-block").innerHTML = `
      <div class="snap-section">
        <div class="snap-label">Live Computers (${devices.length})</div>
        ${devRows}
      </div>
      <div class="snap-section">
        <div class="snap-label">Shared Vault Repositories (${repos.length})</div>
        ${repoRows}
      </div>
    `;
    $("ov-snapshot-block").querySelectorAll("[data-jump-repo]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedRepo = btn.getAttribute("data-jump-repo");
        localStorage.setItem("aegis_selected_repo", state.selectedRepo);
        renderVault();
        switchView("vault");
      });
    });
  }

  function renderLab() {
    if (!state.sim) return;
    const st = state.sim.stats;
    const tgt = targetNode(state.sim);

    $("toggle-auto-isolate").checked = !!state.sim.auto_isolate;
    $("lab-counts-line").textContent = `${st.total_nodes} nodes · ${st.safe_nodes} safe · ${st.compromised_nodes} threat · ${st.isolated_nodes} isolated`;
    $("lab-files-protected").textContent = `${st.files_protected} files protected`;

    const banner = $("lab-status-banner");
    if (tgt && tgt.compromised && !tgt.isolated) {
      banner.className = "banner banner-crit";
      $("lab-banner-title").textContent = `Active ${state.sim.active_attack_type.replace("_", " ").toUpperCase()} — ${tgt.label}`;
      $("lab-banner-text").textContent = `Risk score ${tgt.risk_score}/100. Unauthorized activity detected by Isolation Forest. Isolate immediately or let Auto-AI contain it.`;
    } else if (tgt && tgt.isolated) {
      banner.className = "banner banner-iso";
      $("lab-banner-title").textContent = `Endpoint Contained — ${tgt.label} Isolated`;
      $("lab-banner-text").textContent = "Hub bulk-transfer requests are denied at the firewall and external C2 traffic is blocked.";
    } else {
      banner.className = "banner banner-ok";
      $("lab-banner-title").textContent = state.sim.scenario_stage === "resolved" ? "Issue Resolved & Baseline Restored" : "Baseline Healthy";
      $("lab-banner-text").textContent = `All ${st.total_nodes} simulated nodes and the Project File Hub are operating within normal thresholds.`;
    }

    $("lab-banner-isolate").disabled = !tgt || tgt.isolated || !tgt.compromised;
    $("lab-banner-resolve").disabled = !tgt || (!tgt.isolated && !tgt.compromised);

    const mm = st.model_metrics || {};
    $("lab-ml-pill").textContent = `F1 ${mm.f1_score ?? "—"}%`;
    $("ml-acc").textContent = mm.accuracy != null ? `${mm.accuracy}%` : "—";
    $("ml-prec").textContent = mm.precision != null ? `${mm.precision}%` : "—";
    $("ml-rec").textContent = mm.recall != null ? `${mm.recall}%` : "—";
    $("ml-f1").textContent = mm.f1_score != null ? `${mm.f1_score}%` : "—";
    $("ml-samples").textContent = mm.samples_tested != null ? String(mm.samples_tested) : "—";
    $("ml-lat").textContent = mm.avg_inference_ms != null ? `${mm.avg_inference_ms} ms` : "—";

    const transfers = state.sim.file_transfers || [];
    $("lab-transfers-tbody").innerHTML = transfers.length
      ? transfers
          .slice(0, 14)
          .map((t) => {
            const denied = String(t.outcome || "").toUpperCase().includes("DENIED");
            const shortOut = denied ? "DENIED · 403" : "ALLOWED · 200";
            return `
            <tr>
              <td class="mono-sm">${esc(t.time)}</td>
              <td><strong>${esc(t.device)}</strong></td>
              <td class="mono-sm">${esc(t.file)} <span style="opacity:.6">(${esc(t.size)})</span></td>
              <td>${esc(t.action)}</td>
              <td><span class="pill ${denied ? "pill-crit" : "pill-ok"}" title="${esc(t.outcome)}">${esc(shortOut)}</span></td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No simulated transfers recorded yet.</td></tr>`;

    renderInspector();
    if (state.activeView === "lab") {
      renderTelemetryChart();
      if (state.lens === "matrix") {
        renderDevicesPane();
        renderClusterMatrix();
      }
    }
  }

  function renderInspector() {
    if (!state.sim) return;
    const map = nodeMap(state.sim);
    const node = map[state.selectedNodeId] || targetNode(state.sim);
    if (!node) return;
    const tone = statusTone(node);

    $("insp-name").textContent = node.label;
    $("insp-meta").textContent = `${node.ip} · ${node.node_class || node.cluster || "Node"}`;
    $("insp-risk-badge").className = `risk-badge risk-${tone}`;
    $("insp-risk-num").textContent = String(node.risk_score);
    $("insp-status-text").textContent = toneLabel(tone);

    const activeLinks = (state.sim.edges || []).filter(
      (e) => !(e.kind === "attack" && e.status === "dormant") && (e.source === node.id || e.target === node.id)
    ).length;
    if ($("insp-meta-ip")) $("insp-meta-ip").textContent = node.ip || "—";
    if ($("insp-meta-type")) $("insp-meta-type").textContent = String(node.host_type || node.node_class || "Node").replace(/^./, (c) => c.toUpperCase());
    if ($("insp-meta-state")) $("insp-meta-state").textContent = node.isolated ? "Isolated" : node.compromised ? "Compromised" : node.status === "suspicious" ? "Warning" : "Active";
    if ($("insp-meta-conns")) $("insp-meta-conns").textContent = `${activeLinks} links`;

    const t = node.telemetry || {};
    $("insp-req").textContent = `${Math.round(t.file_req_per_min || 0)}/m`;
    $("insp-out").textContent = `${Number(t.outbound_mbps || 0).toFixed(2)} MB/s`;
    $("insp-fail").textContent = String(t.failed_logins || 0);
    $("insp-ext").textContent = String(t.external_connections || 0);

    const contribs = node.contributions || [];
    $("insp-contribs").innerHTML = contribs.length
      ? contribs
          .map(
            (c) => `
          <div class="contrib-row">
            <div class="contrib-meta"><span>${esc(c.label)}</span><span>+${esc(c.pct)}%</span></div>
            <div class="bar-track"><div class="bar-fill fill-${tone === "ok" ? "ok" : tone === "crit" ? "crit" : tone === "warn" ? "warn" : "iso"}" style="width:${Math.min(100, Math.max(2, Number(c.pct || 0)))}%"></div></div>
          </div>`
          )
          .join("")
      : `<div class="muted-sm">No anomalous deviations from baseline.</div>`;

    const reasons = node.reasons || [];
    $("insp-reasons").innerHTML = reasons.length
      ? reasons.map((r) => `<li>${esc(r)}</li>`).join("")
      : `<li>Operating smoothly within Isolation Forest baseline bounds.</li>`;

    $("insp-btn-isolate").textContent = node.isolated ? "Restore Node" : "Isolate Node";
    $("insp-btn-isolate").disabled = node.id === "project-hub";
    $("insp-btn-resolve").disabled = !node.isolated && !node.compromised;

    // Analyse Path toggle button state
    const apBtn = $("insp-btn-analyse-path");
    const apLbl = $("insp-analyse-label");
    const topPathBtn = $("btn-matrix-path");
    if (apBtn) apBtn.classList.toggle("active", Boolean(state.matrix.pathMode));
    if (apLbl) apLbl.textContent = state.matrix.pathMode ? "Clear Path Focus" : "Analyse Path";
    if (topPathBtn) topPathBtn.textContent = state.matrix.pathMode ? "Clear Path" : "Analyse Path";

    // Relationships (real connected neighbor nodes from edges)
    const relEl = $("insp-relationships");
    const relCnt = $("insp-rel-count");
    if (relEl) {
      const links = (state.sim.edges || [])
        .filter((e) => !(e.kind === "attack" && e.status === "dormant"))
        .filter((e) => e.source === node.id || e.target === node.id);
      const tileIds = new Set([
        "core-hub-a", "core-hub-b", "core-hub-c", "dev-nat", "dev-vpc",
        "dev-internet-a", "dev-internet-b", "project-hub",
        "device-1", "device-2", "device-3", "device-4", "hacker-c2",
      ]);
      // Prioritize attack/blocked & major hub/device links ahead of repetitive leaf nodes
      links.sort((a, b) => {
        const oa = a.source === node.id ? a.target : a.source;
        const ob = b.source === node.id ? b.target : b.source;
        const pa = a.status === "attack" ? 0 : tileIds.has(oa) ? 1 : a.status === "blocked" ? 2 : 3;
        const pb = b.status === "attack" ? 0 : tileIds.has(ob) ? 1 : b.status === "blocked" ? 2 : 3;
        return pa - pb;
      });
      if (relCnt) relCnt.textContent = `${links.length} link${links.length === 1 ? "" : "s"}`;
      const showLinks = links.slice(0, 6);
      relEl.innerHTML = showLinks.length
        ? showLinks
            .map((e) => {
              const otherId = e.source === node.id ? e.target : e.source;
              const other = map[otherId];
              if (!other) return "";
              const badgeTxt = e.status === "attack" ? "ATTACK" : e.status === "blocked" ? "LOCKED" : e.kind.toUpperCase();
              const badgeCls = e.status === "attack" ? "pill-crit" : e.status === "blocked" ? "pill-iso" : "pill-ok";
              return `
              <button type="button" class="rel-card" data-rel-node="${esc(other.id)}">
                <span><strong>${esc(other.label)}</strong><span>${esc(other.ip)}</span></span>
                <span class="pill ${badgeCls}">${esc(badgeTxt)}</span>
              </button>`;
            })
            .join("") +
          (links.length > 6 ? `<div class="muted-sm">+${links.length - 6} more leaf links</div>` : "")
        : `<div class="muted-sm">No active relationships.</div>`;
      relEl.querySelectorAll("[data-rel-node]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const nid = btn.getAttribute("data-rel-node");
          state.selectedNodeId = nid;
          renderInspector();
          renderDevicesPane();
          if (state.lens === "matrix") {
            centerOnNode(nid, 0.96);
            renderClusterMatrix();
          } else {
            renderArchDiagrams();
          }
        });
      });
    }

    // Activity Timeline (recent events for this node, fallback to latest lab events)
    const tlEl = $("insp-timeline");
    if (tlEl) {
      const evs = state.sim.events || [];
      const matching = evs.filter(
        (ev) => ev.node_id === node.id || String(ev.message || "").toLowerCase().includes(String(node.label || "").toLowerCase().split(" ")[0])
      );
      const list = (matching.length ? matching : evs).slice(0, 5);
      tlEl.innerHTML = list.length
        ? list.map((ev) => `<li><strong>${esc(ev.time)}</strong>${esc(ev.message)}</li>`).join("")
        : `<li>No recent activity recorded.</li>`;
    }
  }

  function renderFleet() {
    const r = state.real;
    $("fleet-server-status").textContent = state.serverBase ? `Target: ${state.serverBase}` : "Connected to current origin";

    if (!r) {
      $("fleet-tbody").innerHTML = `<tr><td colspan="8" class="empty-cell">Live Fleet requires the Python central server (<code>python server.py</code>). Set a Central Server URL above if running from static hosting.</td></tr>`;
      $("fleet-events-list").innerHTML = `<div class="muted-sm" style="padding:24px 20px;text-align:center;">Waiting for central server connection…</div>`;
      return;
    }

    $("toggle-auto-defend").checked = !!r.auto_defend;
    const st = r.stats || {};
    $("fl-enrolled").textContent = String(st.enrolled || 0);
    $("fl-online").textContent = String(st.online || 0);
    $("fl-flagged").textContent = String((st.suspicious || 0) + (st.compromised || 0));
    $("fl-isolated").textContent = String(st.isolated || 0);

    const mm = st.model_metrics;
    $("fleet-ml-summary").textContent = mm ? `Host ML: F1 ${mm.f1_score}% · ${mm.avg_inference_ms}ms` : "Host ML Ready";

    const devices = r.devices || [];
    renderFleetWeb();
    $("fleet-tbody").innerHTML = devices.length
      ? devices
          .map((d) => {
            const stCls = d.isolated
              ? "pill-iso"
              : d.status === "compromised"
              ? "pill-crit"
              : d.status === "suspicious"
              ? "pill-warn"
              : d.online
              ? "pill-ok"
              : "pill-slate";
            const stText = d.isolated ? "ISOLATED" : d.online ? String(d.status || "safe").toUpperCase() : "OFFLINE";
            return `
            <tr class="row-clickable" data-dev-row="${esc(d.device_id)}">
              <td>
                <strong>${esc(d.label)}</strong>
                <div class="mono-sm">${esc(d.device_id)} · ${esc(d.role)}</div>
              </td>
              <td><span class="pill ${stCls}">${esc(stText)}</span></td>
              <td>
                <div>${esc(d.ip)}</div>
                <div class="muted-sm">${esc(d.os)}</div>
              </td>
              <td>
                <div class="meter-inline">
                  <span>CPU ${Number(d.cpu_pct || 0).toFixed(0)}% · RAM ${Number(d.ram_pct || 0).toFixed(0)}%</span>
                  <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, Number(d.cpu_pct || 0))}%"></div></div>
                </div>
              </td>
              <td class="mono-sm">${Number(d.telemetry?.outbound_mbps || 0).toFixed(2)} MB/s</td>
              <td><strong class="mono-sm">${esc(d.risk_score)}/100</strong></td>
              <td><span class="pill pill-slate">${esc(d.enforcement_state || "—")}</span></td>
              <td class="ta-right" style="white-space:nowrap;">
                ${
                  d.isolated
                    ? `<button class="btn btn-xs btn-ok" data-dev-act="RESOLVE" data-dev-id="${esc(d.device_id)}">Resolve</button>`
                    : `<button class="btn btn-xs btn-secondary" data-dev-act="ISOLATE" data-dev-id="${esc(d.device_id)}">Isolate</button>`
                }
                <button class="btn btn-xs btn-ghost" data-dev-revoke="${esc(d.device_id)}">Revoke</button>
              </td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="8" class="empty-cell">No computers enrolled yet. Click <strong>+ Enroll Computer</strong> to generate credentials.</td></tr>`;

    $("fleet-tbody").querySelectorAll("[data-dev-row]").forEach((row) => {
      row.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        openDeviceDrawer(row.getAttribute("data-dev-row"));
      });
    });

    $("fleet-tbody").querySelectorAll("[data-dev-act]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-dev-id");
        const action = btn.getAttribute("data-dev-act");
        try {
          state.real = await apiPost("/api/real/action", { device_id: id, action });
          renderAll();
          if (state.selectedDeviceId === id) openDeviceDrawer(id);
        } catch (err) {
          pushToast("Agent Action Failed", err.message, "critical");
        }
      });
    });

    $("fleet-tbody").querySelectorAll("[data-dev-revoke]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-dev-revoke");
        if (!confirm(`Revoke access and remove ${id}?`)) return;
        try {
          state.real = await apiPost("/api/real/revoke", { device_id: id });
          renderAll();
        } catch (err) {
          pushToast("Revoke Failed", err.message, "critical");
        }
      });
    });

    const events = r.events || [];
    $("fleet-events-list").innerHTML = events.length
      ? events
          .slice(0, 12)
          .map(
            (ev) => `
          <div class="feed-item">
            <span class="feed-dot sev-${esc(ev.severity || "info")}"></span>
            <div class="feed-copy">
              <div class="feed-msg">${esc(ev.message)}</div>
              <div class="feed-meta"><span>${esc(ev.time)}</span><span>${esc(ev.device_id)}</span></div>
            </div>
          </div>`
          )
          .join("")
      : `<div class="muted-sm" style="padding:24px 20px;text-align:center;">No live agent events yet.</div>`;
  }

  function renderFleetWeb() {
    const mount = $("fleet-web-mount");
    const summary = $("fleet-web-summary");
    const tooltip = $("fleet-web-tooltip");
    if (!mount) return;

    const r = state.real;
    const devices = r?.devices || [];
    const onlineCount = devices.filter((d) => d.online).length;
    const isoCount = devices.filter((d) => d.isolated).length;
    if (summary) {
      summary.textContent = `${devices.length} enrolled · ${onlineCount} online${isoCount ? ` · ${isoCount} quarantined` : ""}`;
    }

    const dark = isDark();
    const W = 980;
    const H = 376;
    const cx = W / 2;
    const cy = H / 2 - 4;

    const colors = dark
      ? {
          ring: "rgba(148,163,184,0.16)",
          cross: "rgba(148,163,184,0.22)",
          hubBg: "#131D30",
          hubStroke: "#60A5FA",
          hubGlow: "rgba(96,165,250,0.34)",
          nodeBg: "#171820",
          text: "#F3F2EE",
          sub: "#94A3B8",
          pillBg: "rgba(18,22,31,0.92)",
          pillBorder: "rgba(148,163,184,0.26)",
          ok: "#10B981",
          warn: "#F59E0B",
          crit: "#FB7185",
          iso: "#818CF8",
          off: "#64748B",
          socket: "#64748B",
        }
      : {
          ring: "rgba(100,116,139,0.18)",
          cross: "rgba(100,116,139,0.22)",
          hubBg: "#FFFFFF",
          hubStroke: "#1D4ED8",
          hubGlow: "rgba(29,78,216,0.20)",
          nodeBg: "#FFFFFF",
          text: "#141413",
          sub: "#6B6962",
          pillBg: "rgba(255,255,255,0.94)",
          pillBorder: "rgba(100,116,139,0.24)",
          ok: "#059669",
          warn: "#D97706",
          crit: "#E11D48",
          iso: "#4F46E5",
          off: "#94A3B8",
          socket: "#94A3B8",
        };

    const devPalette = (d) => {
      if (d.isolated) return { stroke: colors.iso, label: "ISOLATED", cls: "", dash: 'stroke-dasharray="5 5"' };
      if (d.status === "compromised") return { stroke: colors.crit, label: "THREAT", cls: "flow-dash-fast", dash: "" };
      if (d.status === "suspicious") return { stroke: colors.warn, label: "WARN", cls: "flow-dash", dash: "" };
      if (d.online) return { stroke: colors.ok, label: "ONLINE", cls: "flow-dash", dash: "" };
      return { stroke: colors.off, label: "OFFLINE", cls: "", dash: 'stroke-dasharray="4 5"' };
    };

    // Elliptical positions so devices form a balanced wide web
    const nodes = devices.map((d, idx) => {
      const n = devices.length;
      let rx = 278;
      let ry = 112;
      let ang;
      if (n === 1) {
        ang = 0;
        rx = 260;
        ry = 0;
      } else if (n === 2) {
        ang = idx === 0 ? Math.PI : 0;
        rx = 275;
        ry = 0;
      } else {
        const startDeg = n === 3 ? -90 : -150;
        ang = ((startDeg + (360 * idx) / n) * Math.PI) / 180;
        if (n > 8 && idx % 2 === 1) {
          rx = 345;
          ry = 136;
        }
      }
      return {
        d,
        ang,
        x: cx + rx * Math.cos(ang),
        y: cy + ry * Math.sin(ang),
      };
    });

    // Build peer cross-links (outer web ring connecting adjacent devices)
    const crossLinks = [];
    if (nodes.length >= 3) {
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const b = nodes[(i + 1) % nodes.length];
        crossLinks.push(
          `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="${colors.cross}" stroke-width="1" stroke-dasharray="3 5" />`
        );
      }
    }

    // Build hub-to-device spokes + mid-spoke badges + outer remote_ips socket filaments
    const spokes = [];
    const socketEls = [];
    const nodeEls = [];

    nodes.forEach((p) => {
      const pal = devPalette(p.d);
      const isSelected = state.selectedDeviceId === p.d.device_id;
      const strokeW = p.d.status === "compromised" ? 2.6 : p.d.isolated ? 2.1 : 1.9;
      spokes.push(
        `<line x1="${cx}" y1="${cy}" x2="${p.x.toFixed(1)}" y2="${p.y.toFixed(1)}" stroke="${pal.stroke}" stroke-width="${strokeW}" stroke-linecap="round" class="${pal.cls}" ${pal.dash} />`
      );

      // Show crisp mid-spoke status badge on active threats, isolated, or small fleets (<=6)
      if (p.d.isolated || p.d.status === "compromised" || p.d.status === "suspicious" || nodes.length <= 4) {
        const mx = (cx + p.x) / 2;
        const my = (cy + p.y) / 2;
        const pw = Math.max(54, pal.label.length * 7.2 + 16);
        spokes.push(`
          <g transform="translate(${(mx - pw / 2).toFixed(1)}, ${(my - 10).toFixed(1)})">
            <rect width="${pw.toFixed(1)}" height="20" rx="10" fill="${colors.pillBg}" stroke="${pal.stroke}" stroke-width="1" />
            <text x="${(pw / 2).toFixed(1)}" y="13.5" text-anchor="middle" font-size="8.6" font-weight="700" fill="${pal.stroke}" font-family="Plus Jakarta Sans, sans-serif">${esc(pal.label)}</text>
          </g>`);
      }

      // Outer satellite dots for real outbound remote_ips (up to 4 per device)
      const ips = (p.d.remote_ips || []).slice(0, 4);
      if (ips.length) {
        const baseAng = Math.atan2(p.y - cy, p.x - cx);
        const spread = 0.42;
        ips.forEach((ip, k) => {
          const offset = (k - (ips.length - 1) / 2) * spread;
          const a = baseAng + offset;
          const sx = p.x + 56 * Math.cos(a);
          const sy = p.y + 50 * Math.sin(a);
          const ipShort = typeof ip === "string" ? ip : ip.ip || String(ip);
          socketEls.push(
            `<line x1="${p.x.toFixed(1)}" y1="${p.y.toFixed(1)}" x2="${sx.toFixed(1)}" y2="${sy.toFixed(1)}" stroke="${colors.socket}" stroke-opacity="0.45" stroke-width="1" stroke-dasharray="2 3" />`,
            `<circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="4.5" fill="${colors.nodeBg}" stroke="${pal.stroke}" stroke-width="1.3"><title>${esc(ipShort)}</title></circle>`
          );
        });
      }

      // Device circle node + monitor glyph + risk chip + crisp label below
      const labelShort = String(p.d.label || p.d.device_id).slice(0, 20);
      const subLine = `${p.d.ip || "Pending"} · ${Number(p.d.risk_score || 0)}/100`;
      const lw = Math.max(labelShort.length * 6.9, subLine.length * 5.9, 86) + 16;

      nodeEls.push(`
        <g class="fleet-web-node" data-fleet-node="${esc(p.d.device_id)}" transform="translate(${p.x.toFixed(1)}, ${p.y.toFixed(1)})">
          <circle r="29" fill="${pal.stroke}" fill-opacity="${isSelected ? "0.24" : p.d.online || p.d.isolated ? "0.14" : "0.06"}" />
          <circle class="fw-core" r="22" fill="${colors.nodeBg}" stroke="${isSelected ? colors.hubStroke : pal.stroke}" stroke-width="${isSelected ? "2.8" : "2.1"}" />
          <!-- Monitor icon -->
          <rect x="-8.5" y="-7.5" width="17" height="11.5" rx="2" fill="none" stroke="${pal.stroke}" stroke-width="1.7" />
          <line x1="-4" y1="7.5" x2="4" y2="7.5" stroke="${pal.stroke}" stroke-width="1.7" stroke-linecap="round" />
          <line x1="0" y1="4" x2="0" y2="7.5" stroke="${pal.stroke}" stroke-width="1.7" />
          <!-- Risk corner pill -->
          <g transform="translate(12, -24)">
            <rect width="26" height="16" rx="8" fill="${pal.stroke}" />
            <text x="13" y="11.5" text-anchor="middle" font-size="8.6" font-weight="800" fill="#FFFFFF" font-family="JetBrains Mono, monospace">${Number(p.d.risk_score || 0)}</text>
          </g>
          <!-- Device label pill below -->
          <g transform="translate(${(-lw / 2).toFixed(1)}, 30)">
            <rect width="${lw.toFixed(1)}" height="32" rx="7" fill="${colors.pillBg}" stroke="${colors.pillBorder}" stroke-width="1" />
            <text x="${(lw / 2).toFixed(1)}" y="13.5" text-anchor="middle" font-size="10.8" font-weight="700" fill="${colors.text}" font-family="Plus Jakarta Sans, sans-serif">${esc(labelShort)}</text>
            <text x="${(lw / 2).toFixed(1)}" y="25.5" text-anchor="middle" font-size="8.8" fill="${colors.sub}" font-family="JetBrains Mono, monospace">${esc(subLine)}</text>
          </g>
        </g>`);
    });

    // Empty state placeholder slots if 0 devices enrolled
    let emptyHint = "";
    if (!devices.length) {
      const slots = [0, 1, 2, 3].map((i) => {
        const a = ((-145 + i * 90) * Math.PI) / 180;
        const sx = cx + 235 * Math.cos(a);
        const sy = cy + 96 * Math.sin(a);
        return `
          <line x1="${cx}" y1="${cy}" x2="${sx.toFixed(1)}" y2="${sy.toFixed(1)}" stroke="${colors.cross}" stroke-width="1.2" stroke-dasharray="4 6" />
          <circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="15" fill="${colors.nodeBg}" stroke="${colors.cross}" stroke-width="1.4" stroke-dasharray="4 4" />
          <text x="${sx.toFixed(1)}" y="${(sy + 4).toFixed(1)}" text-anchor="middle" font-size="10" font-weight="600" fill="${colors.sub}" font-family="JetBrains Mono, monospace">+</text>`;
      });
      emptyHint = slots.join("") + `
        <g transform="translate(${cx - 178}, ${H - 42})">
          <rect width="356" height="28" rx="14" fill="${colors.pillBg}" stroke="${colors.pillBorder}" stroke-width="1" />
          <text x="178" y="18" text-anchor="middle" font-size="11" font-weight="600" fill="${colors.sub}" font-family="Plus Jakarta Sans, sans-serif">Enroll a computer to connect it to the Live Fleet web</text>
        </g>`;
    }

    // Center Kucing Hub Node
    const hubEl = `
      <g transform="translate(${cx}, ${cy})">
        <circle class="fw-hub-pulse" r="46" fill="${colors.hubGlow}" />
        <circle r="34" fill="${colors.hubBg}" stroke="${colors.hubStroke}" stroke-width="2.6" />
        <circle r="27" fill="none" stroke="${colors.hubStroke}" stroke-opacity="0.28" stroke-width="1.2" stroke-dasharray="3 3" />
        <text y="-2" text-anchor="middle" font-size="10.2" font-weight="800" fill="${colors.text}" font-family="Plus Jakarta Sans, sans-serif">KUCING</text>
        <text y="11" text-anchor="middle" font-size="9.5" font-weight="700" fill="${colors.hubStroke}" font-family="Plus Jakarta Sans, sans-serif">HUB</text>
        <g transform="translate(-58, 42)">
          <rect width="116" height="20" rx="10" fill="${colors.pillBg}" stroke="${colors.hubStroke}" stroke-opacity="0.45" stroke-width="1" />
          <text x="58" y="13.5" text-anchor="middle" font-size="8.6" font-weight="700" fill="${colors.sub}" font-family="JetBrains Mono, monospace">CENTRAL SERVER</text>
        </g>
      </g>`;

    mount.innerHTML = `
      <svg class="fleet-web-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Live Fleet Connected Devices Web">
        <!-- Concentric Radar Web Rings -->
        <ellipse cx="${cx}" cy="${cy}" rx="145" ry="62" fill="none" stroke="${colors.ring}" stroke-width="1" stroke-dasharray="4 6" />
        <ellipse cx="${cx}" cy="${cy}" rx="278" ry="112" fill="none" stroke="${colors.ring}" stroke-width="1" stroke-dasharray="4 6" />
        <ellipse cx="${cx}" cy="${cy}" rx="372" ry="150" fill="none" stroke="${colors.ring}" stroke-opacity="0.6" stroke-width="1" stroke-dasharray="3 7" />

        ${crossLinks.join("")}
        ${spokes.join("")}
        ${socketEls.join("")}
        ${emptyHint}
        ${nodeEls.join("")}
        ${hubEl}
      </svg>`;

    // Click & Hover interactions
    const stage = $("fleet-web-stage");
    mount.querySelectorAll("[data-fleet-node]").forEach((el) => {
      const id = el.getAttribute("data-fleet-node");
      const d = devices.find((x) => x.device_id === id);
      if (!d) return;
      el.addEventListener("click", () => {
        openDeviceDrawer(id);
        renderFleetWeb();
      });
      el.addEventListener("mousemove", (e) => {
        if (!tooltip || !stage) return;
        const sr = stage.getBoundingClientRect();
        const stateTxt = d.isolated ? "ISOLATED" : d.online ? String(d.status || "safe").toUpperCase() : "OFFLINE";
        tooltip.innerHTML = `
          <strong>${esc(d.label)}</strong>
          <span>${esc(d.device_id)} · ${esc(stateTxt)}</span>
          <span>IP: ${esc(d.ip || "Pending")} · Risk ${Number(d.risk_score || 0)}/100</span>
          <span>CPU ${Number(d.cpu_pct || 0).toFixed(0)}% · Out ${Number(d.telemetry?.outbound_mbps || 0).toFixed(2)} MB/s</span>`;
        tooltip.style.left = `${Math.min(sr.width - 210, Math.max(10, e.clientX - sr.left + 14))}px`;
        tooltip.style.top = `${Math.min(sr.height - 86, Math.max(10, e.clientY - sr.top - 12))}px`;
        tooltip.classList.remove("hidden");
      });
      el.addEventListener("mouseleave", () => {
        if (tooltip) tooltip.classList.add("hidden");
      });
    });
  }

  function openDeviceDrawer(deviceId) {
    const d = (state.real?.devices || []).find((x) => x.device_id === deviceId);
    if (!d) return;
    state.selectedDeviceId = deviceId;
    $("dev-drawer-name").textContent = d.label;
    $("dev-drawer-meta").textContent = `${d.device_id} · ${d.ip} · ${d.hostname}`;
    const t = d.telemetry || {};
    const contribs = d.contributions || [];
    const reasons = d.reasons || [];
    const ips = d.remote_ips || [];

    $("device-drawer-body").innerHTML = `
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <span class="pill ${d.online ? "pill-ok" : "pill-slate"}">${d.online ? "Online" : "Offline"}</span>
        <span class="pill ${d.isolated ? "pill-iso" : d.status === "compromised" ? "pill-crit" : "pill-ok"}">${esc(String(d.status).toUpperCase())}</span>
        <span class="pill pill-slate">Risk ${esc(d.risk_score)}/100</span>
      </div>
      <div class="insp-metrics-grid">
        <div class="mini-stat"><span>CPU / RAM</span><strong>${Number(d.cpu_pct || 0).toFixed(0)}% / ${Number(d.ram_pct || 0).toFixed(0)}%</strong></div>
        <div class="mini-stat"><span>Outbound</span><strong>${Number(t.outbound_mbps || 0).toFixed(2)} MB/s</strong></div>
        <div class="mini-stat"><span>Ext. Sockets</span><strong>${esc(t.external_connections || 0)}</strong></div>
        <div class="mini-stat"><span>Failed Logins</span><strong>${esc(t.failed_logins || 0)}</strong></div>
      </div>
      <div class="insp-section">
        <h4>Feature Attribution</h4>
        <div class="contrib-list">
          ${contribs.length
            ? contribs.map((c) => `
              <div class="contrib-row">
                <div class="contrib-meta"><span>${esc(c.label)}</span><span>+${esc(c.pct)}%</span></div>
                <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, Number(c.pct || 0))}%"></div></div>
              </div>`).join("")
            : `<div class="muted-sm">No active anomalies reported.</div>`}
        </div>
      </div>
      <div class="insp-section">
        <h4>AI Notes</h4>
        <ul class="reason-list">
          ${reasons.length ? reasons.map((x) => `<li>${esc(x)}</li>`).join("") : `<li>Device telemetry matches healthy host baseline.</li>`}
        </ul>
      </div>
      <div class="insp-section">
        <h4>Active Remote IPs (${ips.length})</h4>
        <div class="mono-sm" style="word-break:break-all;">${ips.length ? esc(ips.join(", ")) : "None reported"}</div>
      </div>
      <div style="display:flex;gap:8px;margin-top:8px;">
        <button class="btn btn-secondary" style="flex:1" id="dd-iso">${d.isolated ? "Restore Host" : "Isolate Host"}</button>
        <button class="btn btn-ok" style="flex:1" id="dd-res">Resolve</button>
      </div>
    `;
    $("dd-iso").addEventListener("click", async () => {
      state.real = await apiPost("/api/real/action", { device_id: deviceId, action: d.isolated ? "RESTORE" : "ISOLATE" });
      renderAll();
      openDeviceDrawer(deviceId);
    });
    $("dd-res").addEventListener("click", async () => {
      state.real = await apiPost("/api/real/action", { device_id: deviceId, action: "RESOLVE" });
      renderAll();
      openDeviceDrawer(deviceId);
    });
    setDrawer("device-drawer", "device-backdrop", true);
  }

  function renderVault() {
    const cc = $("vault-clearance-card");
    cc.classList.toggle("cleared", state.creds.cleared === true);
    cc.classList.toggle("blocked", state.creds.cleared === false);
    if (state.creds.cleared === true) {
      $("vault-clearance-title").textContent = "Zero-Trust Clearance Verified";
      $("vault-clearance-sub").textContent = state.creds.message || `Authorized session active for ${state.creds.deviceId}.`;
    } else if (state.creds.cleared === false) {
      $("vault-clearance-title").textContent = "Access Blocked by Zero-Trust Gate";
      $("vault-clearance-sub").textContent = state.creds.message || "Verify that your device is online, authorized, and not quarantined.";
    } else {
      $("vault-clearance-title").textContent = "Device Clearance Required for Push & Pull";
      $("vault-clearance-sub").textContent = "Enter an enrolled Device ID and Bearer Token to unlock uploads, downloads, and rollbacks.";
    }

    const repos = state.hub?.repos || [];
    if (!repos.length) {
      $("vault-repo-list").innerHTML = `<div class="muted-sm" style="padding:14px 6px;">Vault requires the central Python server.</div>`;
      $("vault-files-tbody").innerHTML = `<tr><td colspan="7" class="empty-cell">Shared Vault is unavailable in static demo mode.</td></tr>`;
      return;
    }

    if (!repos.find((r) => r.name === state.selectedRepo)) {
      state.selectedRepo = repos[0].name;
    }
    const activeRepo = repos.find((r) => r.name === state.selectedRepo) || repos[0];

    $("vault-repo-list").innerHTML = repos
      .map(
        (r) => `
      <button class="repo-btn ${r.name === activeRepo.name ? "active" : ""}" data-repo="${esc(r.name)}">
        <div class="repo-btn-top">
          <strong>${esc(r.name)}</strong>
          <span class="subtab-count">${r.files.length}</span>
        </div>
        <small>${esc(r.description || "Shared project repository")}</small>
      </button>`
      )
      .join("");
    $("vault-repo-list").querySelectorAll("[data-repo]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedRepo = btn.getAttribute("data-repo");
        localStorage.setItem("aegis_selected_repo", state.selectedRepo);
        renderVault();
      });
    });

    $("vault-repo-title").textContent = activeRepo.name;
    $("vault-repo-desc").textContent = activeRepo.description || "Protected shared repository";

    const files = activeRepo.files || [];
    const quarantined = state.hub.quarantined || [];
    const events = state.hub.events || [];
    $("vtab-count-files").textContent = String(files.length);
    $("vtab-count-quarantine").textContent = String(quarantined.length);
    $("vtab-count-audit").textContent = String(events.length);

    $("vault-files-tbody").innerHTML = files.length
      ? files
          .map(
            (f) => `
          <tr>
            <td><strong>${esc(f.filename)}</strong><div class="muted-sm">${esc(f.commit_message)}</div></td>
            <td><span class="pill pill-info">v${esc(f.latest_version)}</span></td>
            <td class="mono-sm">${esc(f.size_human)}</td>
            <td class="mono-sm">${esc(f.sha_short)}</td>
            <td>${esc(f.uploaded_by)}<div class="muted-sm">${esc(f.uploaded_at)}</div></td>
            <td><span class="pill ${f.scan_status === "CLEAN" ? "pill-ok" : "pill-warn"}">${esc(f.scan_status)}</span></td>
            <td class="ta-right" style="white-space:nowrap;">
              <button class="btn btn-xs btn-secondary" data-v-dl="${esc(f.filename)}">Pull</button>
              <button class="btn btn-xs btn-ghost" data-v-hist="${esc(f.filename)}">History</button>
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="7" class="empty-cell">This repository is empty. Click <strong>Push File</strong> to upload the first file.</td></tr>`;

    $("vault-files-tbody").querySelectorAll("[data-v-dl]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fname = btn.getAttribute("data-v-dl");
        if (!state.creds.deviceId || !state.creds.token) {
          pushToast("Clearance Needed", "Enter your Device ID and Token above first.", "warning");
          return;
        }
        const url = apiUrl(
          `/api/hub/download?device_id=${encodeURIComponent(state.creds.deviceId)}&token=${encodeURIComponent(
            state.creds.token
          )}&repo=${encodeURIComponent(activeRepo.name)}&file=${encodeURIComponent(fname)}`
        );
        window.open(url, "_blank");
      });
    });

    $("vault-files-tbody").querySelectorAll("[data-v-hist]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fname = btn.getAttribute("data-v-hist");
        const meta = files.find((x) => x.filename === fname);
        if (meta) openVersionsModal(activeRepo.name, meta);
      });
    });

    $("vault-quarantine-tbody").innerHTML = quarantined.length
      ? quarantined
          .map(
            (q) => `
          <tr>
            <td class="mono-sm">${esc(q.time)}</td>
            <td class="mono-sm">${esc(q.repo)}</td>
            <td><strong>${esc(q.filename)}</strong> <span class="mono-sm">(${esc(q.size_human)})</span></td>
            <td>${esc(q.device)}</td>
            <td><span class="pill pill-crit">${esc(q.reason)}</span></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No files quarantined.</td></tr>`;

    $("vault-audit-tbody").innerHTML = events.length
      ? events
          .slice(0, 30)
          .map((e) => {
            const sev = sevFromString(e.severity || e.outcome);
            return `
            <tr>
              <td class="mono-sm">${esc(e.time)}</td>
              <td>${esc(e.device)}</td>
              <td class="mono-sm">${esc(e.repo)} / ${esc(e.file)}</td>
              <td>${esc(e.action)}</td>
              <td><span class="pill ${sev === "critical" ? "pill-crit" : sev === "success" ? "pill-ok" : "pill-slate"}">${esc(e.outcome)}</span></td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No vault audit events recorded.</td></tr>`;
  }

  function openVersionsModal(repoName, fileMeta) {
    $("versions-title").textContent = `${fileMeta.filename} — Version History`;
    $("versions-sub").textContent = `Repository: ${repoName} · Latest v${fileMeta.latest_version}`;
    const versions = fileMeta.versions || [];
    $("versions-body").innerHTML = `
      <table class="data-table">
        <thead><tr><th>Ver</th><th>Size</th><th>By</th><th>Message</th><th class="ta-right">Action</th></tr></thead>
        <tbody>
          ${versions
            .map(
              (v) => `
            <tr>
              <td><span class="pill ${v.version === fileMeta.latest_version ? "pill-info" : "pill-slate"}">v${v.version}</span></td>
              <td class="mono-sm">${esc(v.size_human)}</td>
              <td>${esc(v.uploaded_by)}<div class="muted-sm">${esc(v.uploaded_at)}</div></td>
              <td>${esc(v.commit_message)}</td>
              <td class="ta-right">
                ${
                  v.version === fileMeta.latest_version
                    ? `<span class="muted-sm">Current</span>`
                    : `<button class="btn btn-xs btn-secondary" data-rb-ver="${v.version}">Rollback</button>`
                }
              </td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
    $("versions-body").querySelectorAll("[data-rb-ver]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ver = Number(btn.getAttribute("data-rb-ver"));
        try {
          const resp = await apiPost("/api/hub/rollback", {
            device_id: state.creds.deviceId,
            token: state.creds.token,
            repo: repoName,
            filename: fileMeta.filename,
            version: ver,
          });
          if (resp.state) state.hub = resp.state;
          closeModal("modal-versions");
          renderVault();
          pushToast("Version Restored", `Rolled back ${fileMeta.filename} to v${ver}.`, "success");
        } catch (err) {
          pushToast("Rollback Denied", err.message, "critical");
        }
      });
    });
    openModal("modal-versions");
  }

  function collectUnifiedActivity() {
    const out = [];
    (state.sim?.events || []).forEach((e) => {
      out.push({
        time: e.time || "",
        source: "lab",
        sourceLabel: "Threat Lab",
        actor: e.node_id || "SYSTEM",
        severity: sevFromString(e.severity),
        message: e.message || "",
      });
    });
    (state.sim?.file_transfers || []).forEach((t) => {
      out.push({
        time: t.time || "",
        source: "transfer",
        sourceLabel: "Hub Transfer",
        actor: t.device || "Hub",
        severity: sevFromString(t.outcome),
        message: `${t.action} ${t.file} (${t.size}) → ${t.outcome}`,
      });
    });
    (state.real?.events || []).forEach((e) => {
      out.push({
        time: e.time || "",
        source: "fleet",
        sourceLabel: "Live Fleet",
        actor: e.device_id || "Agent",
        severity: sevFromString(e.severity),
        message: e.message || "",
      });
    });
    (state.hub?.events || []).forEach((e) => {
      out.push({
        time: e.time || "",
        source: "vault",
        sourceLabel: "Shared Vault",
        actor: e.device || e.device_id || "Vault",
        severity: sevFromString(e.severity || e.outcome),
        message: `${e.action} ${e.repo}/${e.file} → ${e.outcome}`,
      });
    });
    return out;
  }

  function renderActivityView() {
    const q = ($("activity-search").value || "").trim().toLowerCase();
    const src = $("activity-source-filter").value;
    const sev = $("activity-sev-filter").value;

    const rows = collectUnifiedActivity().filter((e) => {
      if (src !== "all" && e.source !== src) return false;
      if (sev !== "all" && e.severity !== sev) return false;
      if (q && !`${e.message} ${e.actor} ${e.sourceLabel}`.toLowerCase().includes(q)) return false;
      return true;
    });

    $("activity-tbody").innerHTML = rows.length
      ? rows
          .slice(0, 120)
          .map(
            (e) => `
          <tr>
            <td class="mono-sm">${esc(e.time)}</td>
            <td><span class="pill pill-slate">${esc(e.sourceLabel)}</span></td>
            <td class="mono-sm">${esc(e.actor)}</td>
            <td><span class="pill ${e.severity === "critical" ? "pill-crit" : e.severity === "warning" ? "pill-warn" : e.severity === "success" ? "pill-ok" : "pill-info"}">${esc(e.severity.toUpperCase())}</span></td>
            <td>${esc(e.message)}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No activity entries match your filters.</td></tr>`;
  }

  function renderReportsView() {
    const mount = $("report-sheet-mount");
    if (state.reportMode === "vault") {
      const rep = state.hub?.report;
      if (!rep) {
        mount.innerHTML = `<div class="muted-sm">Vault report requires the central Python server.</div>`;
        return;
      }
      mount.innerHTML = `
        <div class="report-head">
          <div>
            <span class="eyebrow-tiny">Zero-Trust Storage Compliance</span>
            <h2>Shared Vault Integrity Report</h2>
            <p class="card-sub">Generated ${esc(rep.generated_at)}</p>
          </div>
          <span class="pill pill-ok">${esc(rep.vault_status)}</span>
        </div>
        <div class="report-grid-3">
          <div class="report-box"><span>Repositories</span><strong>${esc(rep.total_repos)} Active Repos</strong></div>
          <div class="report-box"><span>Tracked Files</span><strong>${esc(rep.total_files)} Versioned Files</strong></div>
          <div class="report-box"><span>Quarantined Uploads</span><strong>${esc(rep.quarantined_uploads)} Blocked</strong></div>
        </div>
        <div class="split-2">
          <div>
            <h4 style="margin-bottom:8px;">Cleared Online Hosts (${rep.safe_devices_count})</h4>
            ${rep.safe_devices?.length ? rep.safe_devices.map((d) => `<div class="compare-row"><span>${esc(d.label)} (${esc(d.ip)})</span><strong class="mono-sm">Risk ${d.risk}</strong></div>`).join("") : `<div class="muted-sm">No cleared online hosts right now.</div>`}
          </div>
          <div>
            <h4 style="margin-bottom:8px;">Blocked / Flagged Hosts (${rep.blocked_devices_count})</h4>
            ${rep.blocked_devices?.length ? rep.blocked_devices.map((d) => `<div class="compare-row"><span>${esc(d.label)} (${esc(d.status)})</span><strong class="mono-sm">Risk ${d.risk}</strong></div>`).join("") : `<div class="muted-sm">No hosts currently blocked.</div>`}
          </div>
        </div>`;
      return;
    }

    const rep = state.sim?.report;
    if (!rep) {
      mount.innerHTML = `<div class="muted-sm">Loading report…</div>`;
      return;
    }
    const comp = rep.comparison || { with_doomsday: {}, without_defense: {} };
    mount.innerHTML = `
      <div class="report-head">
        <div>
          <span class="eyebrow-tiny">Kucing Hub · Executive Security Containment</span>
          <h2>Incident &amp; Containment Report</h2>
          <p class="card-sub">Generated ${esc(rep.generated_at)} · Scenario: ${esc(String(rep.attack_type || "").toUpperCase())}</p>
        </div>
        <span class="pill ${rep.compromised_device?.isolated ? "pill-iso" : rep.compromised_device?.compromised ? "pill-crit" : "pill-ok"}">${esc(rep.containment_status)}</span>
      </div>

      <div class="report-grid-3">
        <div class="report-box"><span>Hacker / C2 Access</span><strong>${esc(rep.hacker_access_status)}</strong></div>
        <div class="report-box"><span>Project File Hub (${esc(rep.hub_ip)})</span><strong>${esc(rep.hub_status)}</strong></div>
        <div class="report-box"><span>Peer Devices (1–3)</span><strong>${rep.peer_devices_safe ? "All Verified Safe" : "Check Peer Status"}</strong></div>
      </div>

      <div>
        <h3 style="margin-bottom:10px;font-size:15px;">Inspected Endpoint Summary</h3>
        <div class="report-box">
          <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;">
            <strong>${esc(rep.compromised_device.label)} (${esc(rep.compromised_device.ip)})</strong>
            <span class="mono-sm">Risk Score: ${esc(rep.compromised_device.risk_score)}/100</span>
          </div>
          <ul class="reason-list" style="margin-top:10px;">
            ${(rep.compromised_device.reasons?.length ? rep.compromised_device.reasons : ["No active compromise indicators recorded."]).map((x) => `<li>${esc(x)}</li>`).join("")}
          </ul>
        </div>
      </div>

      <div>
        <h3 style="margin-bottom:10px;font-size:15px;">Outcome Comparison</h3>
        <div class="compare-grid">
          <div class="compare-card good">
            <h4>With Kucing Hub AI Defense</h4>
            <div class="compare-row"><span>Hub Compromised</span><strong>${comp.with_doomsday.hub_compromised ? "Yes" : "No"}</strong></div>
            <div class="compare-row"><span>Peers Infected</span><strong>${esc(comp.with_doomsday.peers_infected)}</strong></div>
            <div class="compare-row"><span>Files Exfiltrated</span><strong>${esc(comp.with_doomsday.files_exfiltrated)}</strong></div>
            <div class="compare-row"><span>Detection Time</span><strong class="mono-sm">${esc(comp.with_doomsday.detection_time_ms)} ms</strong></div>
          </div>
          <div class="compare-card bad">
            <h4>Without Automated Containment</h4>
            <div class="compare-row"><span>Hub Compromised</span><strong>${comp.without_defense.hub_compromised ? "Yes" : "No"}</strong></div>
            <div class="compare-row"><span>Peers Infected</span><strong>${esc(comp.without_defense.peers_infected)}</strong></div>
            <div class="compare-row"><span>Files Exfiltrated</span><strong>${esc(comp.without_defense.files_exfiltrated)}</strong></div>
            <div class="compare-row"><span>Detection Time</span><strong>${esc(comp.without_defense.detection_time_ms)}</strong></div>
          </div>
        </div>
      </div>

      <div>
        <h3 style="margin-bottom:10px;font-size:15px;">Peer Workstation Verification</h3>
        <table class="data-table">
          <thead><tr><th>Workstation</th><th>IP Address</th><th>Status</th><th>Risk Score</th></tr></thead>
          <tbody>
            ${(rep.peer_devices || []).map((p) => `<tr><td><strong>${esc(p.label)}</strong></td><td class="mono-sm">${esc(p.ip)}</td><td><span class="pill ${p.status === "safe" ? "pill-ok" : "pill-crit"}">${esc(String(p.status).toUpperCase())}</span></td><td class="mono-sm">${esc(p.risk_score)}/100</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`;
  }

  function renderAll() {
    renderChrome();
    renderArchDiagrams();
    renderOverview();
    renderLab();
    renderFleet();
    renderVault();
    if (state.activeView === "activity") renderActivityView();
    if (state.activeView === "reports") renderReportsView();
  }

  // ---------------------------------------------------------------------------
  // Modals & Forms
  // ---------------------------------------------------------------------------
  function openEnrollModal() {
    $("enroll-result").classList.add("hidden");
    $("form-enroll").reset();
    $("enroll-auto-iso").checked = true;
    openModal("modal-enroll");
  }

  function openPushModal() {
    state.pendingPushFile = null;
    $("push-file-label").textContent = "Click or drop a file to upload";
    $("push-feedback").classList.add("hidden");
    $("push-target-sub").textContent = `Target repository: ${state.selectedRepo || "—"}`;
    openModal("modal-push");
  }

  // ---------------------------------------------------------------------------
  // Data Polling Loop
  // ---------------------------------------------------------------------------
  function applySimState(simData) {
    state.sim = simData;
    ingestSimNotifications(simData?.notifications || []);
  }

  async function pollOnce() {
    if (state.staticMode) {
      state.clientSim.tick();
      applySimState(state.clientSim.getState());
    } else {
      try {
        const sim = await apiGet("/api/state");
        applySimState(sim);
      } catch (err) {
        if (window.ClientNetworkSimulator && !state.clientSim) {
          state.staticMode = true;
          state.clientSim = new window.ClientNetworkSimulator();
          applySimState(state.clientSim.getState());
          pushToast("Standalone Demo Active", "Backend API unreachable — running in-browser Isolation Forest simulation.", "info");
        }
      }
    }

    // Best-effort poll for Real Fleet & Shared Vault
    try {
      const [real, hub] = await Promise.all([apiGet("/api/real/state"), apiGet("/api/hub/state")]);
      state.real = real;
      state.hub = hub;
      ingestRealNotifications(real?.notifications || []);
    } catch (_) {
      // Quietly ignore if static hosting without a configured backend server URL
    }

    renderAll();
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  function wireEvents() {
    // Sidebar nav
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    $("btn-sidebar-open").addEventListener("click", openMobileSidebar);
    $("btn-sidebar-close").addEventListener("click", closeMobileSidebar);
    $("sidebar-backdrop").addEventListener("click", closeMobileSidebar);

    // Theme toggle
    $("btn-theme-toggle").addEventListener("click", () => {
      applyTheme(isDark() ? "light" : "dark");
    });

    // Header
    $("topbar-cta").addEventListener("click", handleTopbarCta);
    $("btn-alerts").addEventListener("click", () => {
      state.unreadAlerts = 0;
      renderAlertBadgeAndDrawer();
      setDrawer("alerts-drawer", "alerts-backdrop", true);
    });
    $("btn-alerts-close").addEventListener("click", () => setDrawer("alerts-drawer", "alerts-backdrop", false));
    $("alerts-backdrop").addEventListener("click", () => setDrawer("alerts-drawer", "alerts-backdrop", false));
    $("btn-alerts-clear").addEventListener("click", () => {
      state.unreadAlerts = 0;
      state.alerts = [];
      renderAlertBadgeAndDrawer();
    });

    $("btn-device-close").addEventListener("click", () => setDrawer("device-drawer", "device-backdrop", false));
    $("device-backdrop").addEventListener("click", () => setDrawer("device-drawer", "device-backdrop", false));

    // Close modals
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.getAttribute("data-close-modal")));
    });
    document.querySelectorAll(".modal-backdrop").forEach((bd) => {
      bd.addEventListener("click", (e) => {
        if (e.target === bd && bd.id !== "modal-playbook") closeModal(bd.id);
      });
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        const gm = $("modal-fleet-guide");
        if (gm && !gm.classList.contains("hidden")) closeModal("modal-fleet-guide");
        const vgm = $("modal-vault-guide");
        if (vgm && !vgm.classList.contains("hidden")) closeModal("modal-vault-guide");
      }
    });

    // Live Fleet Setup Guide controls
    const btnOpenGuide = $("btn-open-fleet-guide");
    if (btnOpenGuide) btnOpenGuide.addEventListener("click", () => openFleetGuide(0));
    document.querySelectorAll("[data-guide-step]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.fleetGuideStep = Number(btn.dataset.guideStep) || 0;
        renderFleetGuide();
      });
    });
    const btnGuidePrev = $("btn-guide-prev");
    if (btnGuidePrev) {
      btnGuidePrev.addEventListener("click", () => {
        if (state.fleetGuideStep > 0) {
          state.fleetGuideStep -= 1;
          renderFleetGuide();
        }
      });
    }
    const btnGuideNext = $("btn-guide-next");
    if (btnGuideNext) {
      btnGuideNext.addEventListener("click", () => {
        if (state.fleetGuideStep < FLEET_GUIDE_STEPS.length - 1) {
          state.fleetGuideStep += 1;
          renderFleetGuide();
        } else {
          closeModal("modal-fleet-guide");
        }
      });
    }

    // Shared Vault Setup Guide controls
    const btnOpenVaultGuide = $("btn-open-vault-guide");
    if (btnOpenVaultGuide) btnOpenVaultGuide.addEventListener("click", () => openVaultGuide(0));
    document.querySelectorAll("[data-vault-guide-step]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.vaultGuideStep = Number(btn.dataset.vaultGuideStep) || 0;
        renderVaultGuide();
      });
    });
    const btnVaultGuidePrev = $("btn-vault-guide-prev");
    if (btnVaultGuidePrev) {
      btnVaultGuidePrev.addEventListener("click", () => {
        if (state.vaultGuideStep > 0) {
          state.vaultGuideStep -= 1;
          renderVaultGuide();
        }
      });
    }
    const btnVaultGuideNext = $("btn-vault-guide-next");
    if (btnVaultGuideNext) {
      btnVaultGuideNext.addEventListener("click", () => {
        if (state.vaultGuideStep < VAULT_GUIDE_STEPS.length - 1) {
          state.vaultGuideStep += 1;
          renderVaultGuide();
        } else {
          closeModal("modal-vault-guide");
        }
      });
    }

    // Copy buttons
    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tgt = $(btn.getAttribute("data-copy-target"));
        if (tgt) copyText(tgt.textContent, btn);
      });
    });

    // Overview actions
    $("ov-btn-simulate").addEventListener("click", async () => {
      await doAttack("exfiltration");
      switchView("lab");
    });
    $("ov-btn-open-lab").addEventListener("click", () => switchView("lab"));
    $("ov-btn-enroll").addEventListener("click", () => {
      switchView("fleet", { skipGuide: true });
      openEnrollModal();
    });
    $("ov-btn-report").addEventListener("click", () => switchView("reports"));
    $("ov-btn-all-activity").addEventListener("click", () => switchView("activity"));
    $("ov-btn-open-vault").addEventListener("click", () => switchView("vault"));
    $("ov-arch-expand").addEventListener("click", () => switchView("lab"));
    $("ov-arch-isolate").addEventListener("click", () => {
      const t = targetNode(state.sim);
      if (t) doIsolate(t.id);
    });
    $("ov-arch-resolve").addEventListener("click", () => {
      const t = targetNode(state.sim);
      if (t) doResolveWithPlaybook(t.id);
    });

    // Lab controls
    $("btn-lab-attack").addEventListener("click", () => doAttack($("lab-scenario-select").value));
    $("btn-lab-random").addEventListener("click", doRandomAttack);
    $("btn-lab-demo").addEventListener("click", runGuidedDemo);
    $("btn-lab-reset").addEventListener("click", doReset);
    $("toggle-auto-isolate").addEventListener("change", async (e) => {
      const next = await apiPost("/api/auto-isolate", { enabled: e.target.checked });
      applySimState(next);
      renderAll();
    });
    $("lab-banner-isolate").addEventListener("click", () => {
      const t = targetNode(state.sim);
      if (t) doIsolate(t.id);
    });
    $("lab-banner-resolve").addEventListener("click", () => {
      const t = targetNode(state.sim);
      if (t) doResolveWithPlaybook(t.id);
    });
    $("lab-banner-report").addEventListener("click", () => {
      state.reportMode = "sim";
      switchView("reports");
    });

    // Inspector actions
    $("insp-btn-isolate").addEventListener("click", () => {
      const node = nodeMap(state.sim)[state.selectedNodeId] || targetNode(state.sim);
      if (!node) return;
      if (node.isolated) doRestore(node.id);
      else doIsolate(node.id);
    });
    $("insp-btn-resolve").addEventListener("click", () => {
      const node = nodeMap(state.sim)[state.selectedNodeId] || targetNode(state.sim);
      if (node) doResolveWithPlaybook(node.id);
    });
    $("insp-btn-report").addEventListener("click", () => {
      state.reportMode = "sim";
      switchView("reports");
    });

    // Lens toggle (Architecture Flow vs 3-pane 133-Node Network Map)
    document.querySelectorAll("[data-lens]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.lens = btn.dataset.lens;
        document.querySelectorAll("[data-lens]").forEach((b) => b.classList.toggle("active", b === btn));
        const isMatrix = state.lens === "matrix";
        $("lab-arch-mount").classList.toggle("hidden", isMatrix);
        $("lab-matrix-wrap").classList.toggle("hidden", !isMatrix);
        $("matrix-tools").hidden = !isMatrix;
        $("lab-devices-pane").classList.toggle("hidden", !isMatrix);
        $("lab-layout").classList.toggle("lab-layout-3pane", isMatrix);
        const stTitle = $("stage-head-title");
        const stSub = $("stage-head-sub");
        if (stTitle) stTitle.textContent = isMatrix ? "Network Map" : "Project File Hub — Architecture Flow";
        if (stSub) stSub.textContent = isMatrix ? "Click any device or hub card to explore its connections" : "Click any workstation or hub card to inspect traffic metrics and AI attribution.";
        if (isMatrix) {
          requestAnimationFrame(() => {
            renderDevicesPane();
            fitClusterMatrix();
            renderClusterMatrix();
          });
        }
      });
    });

    // Copy IP in right Device Details inspector
    const copyIpBtn = $("insp-copy-ip");
    if (copyIpBtn) {
      copyIpBtn.addEventListener("click", () => {
        const node = nodeMap(state.sim)[state.selectedNodeId] || targetNode(state.sim);
        if (node && node.ip) copyText(node.ip, copyIpBtn);
      });
    }

    // Analyse Path toggle (both right inspector & map toolbar)
    const togglePath = () => {
      state.matrix.pathMode = !state.matrix.pathMode;
      if (state.lens !== "matrix") {
        $("lens-btn-matrix").click();
      } else {
        if (state.matrix.pathMode && state.selectedNodeId) centerOnNode(state.selectedNodeId, 0.92);
        renderInspector();
        renderClusterMatrix();
      }
    };
    const inspAnalyse = $("insp-btn-analyse-path");
    if (inspAnalyse) inspAnalyse.addEventListener("click", togglePath);
    const btnMatrixPath = $("btn-matrix-path");
    if (btnMatrixPath) btnMatrixPath.addEventListener("click", togglePath);

    // Left Devices pane filter pills
    document.querySelectorAll("[data-dev-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.matrix.deviceFilter = btn.dataset.devFilter || "all";
        document.querySelectorAll("[data-dev-filter]").forEach((b) => b.classList.toggle("active", b === btn));
        renderDevicesPane();
        renderClusterMatrix();
      });
    });

    $("matrix-search").addEventListener("input", (e) => {
      state.matrix.search = e.target.value;
      renderDevicesPane();
      renderClusterMatrix();
    });
    $("matrix-risk-filter").addEventListener("change", (e) => {
      state.matrix.riskFilter = e.target.value;
      renderDevicesPane();
      renderClusterMatrix();
    });
    $("btn-matrix-reset-view").addEventListener("click", () => {
      state.matrix.pathMode = false;
      renderInspector();
      fitClusterMatrix();
      renderClusterMatrix();
    });

    // Cluster Canvas pan/zoom/pick
    const c = $("cluster-canvas");
    c.addEventListener("mousedown", (e) => {
      state.matrix.dragging = true;
      state.matrix.dragMoved = false;
      state.matrix.dragStartX = e.clientX - state.matrix.panX;
      state.matrix.dragStartY = e.clientY - state.matrix.panY;
    });
    window.addEventListener("mousemove", (e) => {
      if (state.matrix.dragging) {
        const nx = e.clientX - state.matrix.dragStartX;
        const ny = e.clientY - state.matrix.dragStartY;
        if (Math.hypot(nx - state.matrix.panX, ny - state.matrix.panY) > 3) {
          state.matrix.dragMoved = true;
        }
        state.matrix.panX = nx;
        state.matrix.panY = ny;
        renderClusterMatrix();
        return;
      }
      if (state.activeView === "lab" && state.lens === "matrix") {
        const rect = c.getBoundingClientRect();
        if (e.clientX >= rect.left && e.clientX <= rect.right && e.clientY >= rect.top && e.clientY <= rect.bottom) {
          const hit = pickMatrixNode(e.clientX, e.clientY);
          const tip = $("matrix-tooltip");
          if (hit) {
            tip.classList.remove("hidden");
            tip.style.left = `${Math.min(rect.width - 190, e.clientX - rect.left + 12)}px`;
            tip.style.top = `${Math.max(8, e.clientY - rect.top - 52)}px`;
            tip.innerHTML = `<strong>${esc(hit.label)}</strong><span>${esc(hit.ip)} · Risk ${hit.risk_score}/100</span>`;
          } else {
            tip.classList.add("hidden");
          }
        }
      }
    });
    window.addEventListener("mouseup", (e) => {
      if (!state.matrix.dragging) return;
      state.matrix.dragging = false;
      if (!state.matrix.dragMoved) {
        const hit = pickMatrixNode(e.clientX, e.clientY);
        if (hit) {
          state.selectedNodeId = hit.id;
          renderInspector();
          renderDevicesPane();
          renderClusterMatrix();
        }
      }
    });
    c.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.1 : 0.9;
        const rect = c.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;
        const nextZoom = Math.min(2.6, Math.max(0.5, state.matrix.zoom * factor));
        state.matrix.panX = mx - (mx - state.matrix.panX) * (nextZoom / state.matrix.zoom);
        state.matrix.panY = my - (my - state.matrix.panY) * (nextZoom / state.matrix.zoom);
        state.matrix.zoom = nextZoom;
        renderClusterMatrix();
      },
      { passive: false }
    );

    // Live Fleet
    $("btn-open-enroll").addEventListener("click", openEnrollModal);
    $("toggle-auto-defend").addEventListener("change", async (e) => {
      try {
        state.real = await apiPost("/api/real/auto-defend", { enabled: e.target.checked });
        renderFleet();
      } catch (err) {
        pushToast("Toggle Failed", err.message, "critical");
      }
    });
    $("btn-apply-server-url").addEventListener("click", () => {
      state.serverBase = ($("fleet-server-url").value || "").trim().replace(/\/+$/, "");
      localStorage.setItem("aegis_server_base", state.serverBase);
      pollOnce();
    });
    $("form-enroll").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPost("/api/real/enroll", {
          name: $("enroll-name").value,
          role: $("enroll-role").value,
          auto_isolate: $("enroll-auto-iso").checked,
          server_url: state.serverBase || window.location.origin,
        });
        if (res.state) state.real = res.state;
        $("cred-device-id").textContent = res.device_id;
        $("cred-token").textContent = res.token;
        $("cmd-std").textContent = res.install_command;
        $("cmd-test").textContent = res.test_anomaly_command;
        $("cmd-fw").textContent = res.enforce_command;
        $("enroll-result").classList.remove("hidden");
        renderAll();
      } catch (err) {
        pushToast("Enrollment Error", err.message, "critical");
      }
    });

    // Hydrate persisted text inputs once (never overwrite during polling)
    $("fleet-server-url").value = state.serverBase;
    $("vault-cred-id").value = state.creds.deviceId;
    $("vault-cred-token").value = state.creds.token;

    // Shared Vault
    $("vault-cred-id").addEventListener("input", (e) => {
      state.creds.deviceId = e.target.value.trim();
      state.creds.cleared = null;
    });
    $("vault-cred-token").addEventListener("input", (e) => {
      state.creds.token = e.target.value.trim();
      state.creds.cleared = null;
    });
    $("form-clearance").addEventListener("submit", async (e) => {
      e.preventDefault();
      const deviceId = $("vault-cred-id").value.trim();
      const token = $("vault-cred-token").value.trim();
      state.creds.deviceId = deviceId;
      state.creds.token = token;
      sessionStorage.setItem("aegis_cred_id", deviceId);
      sessionStorage.setItem("aegis_cred_token", token);
      try {
        const res = await apiPost("/api/hub/clearance", { device_id: deviceId, token });
        state.creds.cleared = true;
        state.creds.message = res.message || `Cleared (${res.device_label || deviceId})`;
        pushToast("Clearance Verified", state.creds.message, "success");
      } catch (err) {
        state.creds.cleared = false;
        state.creds.message = err.message || "Clearance denied";
        pushToast("Access Denied", state.creds.message, "warning");
      }
      renderVault();
    });

    document.querySelectorAll("[data-vtab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.vaultTab = btn.dataset.vtab;
        document.querySelectorAll("[data-vtab]").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".vtab-panel").forEach((p) => p.classList.toggle("active", p.id === `vtab-${state.vaultTab}`));
      });
    });

    $("btn-new-repo").addEventListener("click", () => openModal("modal-repo"));
    $("form-repo").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPost("/api/hub/repos", {
          name: $("repo-name").value,
          description: $("repo-desc").value,
        });
        state.hub = res.repos ? res : res.state || state.hub;
        state.selectedRepo = $("repo-name").value.trim().toLowerCase().replace(/\s+/g, "-");
        closeModal("modal-repo");
        $("form-repo").reset();
        renderVault();
        pushToast("Repository Created", `Created '${state.selectedRepo}'.`, "success");
      } catch (err) {
        pushToast("Repo Creation Error", err.message, "critical");
      }
    });

    $("btn-open-push").addEventListener("click", openPushModal);
    $("btn-vault-report").addEventListener("click", () => {
      state.reportMode = "vault";
      document.querySelectorAll("[data-report-mode]").forEach((b) => b.classList.toggle("active", b.dataset.reportMode === "vault"));
      switchView("reports");
    });
    $("btn-vault-bulk-test").addEventListener("click", async () => {
      const devId = state.creds.deviceId || state.real?.devices?.[0]?.device_id || "real-dev-1";
      try {
        state.hub = await apiPost("/api/hub/test-bulk-pull", { device_id: devId, repo: state.selectedRepo });
        renderAll();
        pushToast("Bulk-Pull Anomaly Triggered", `Tested abnormal bulk archive pull on ${devId}.`, "warning");
      } catch (err) {
        pushToast("Bulk Test Failed", err.message, "critical");
      }
    });

    const dz = $("push-dropzone");
    $("push-file-input").addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (f) {
        state.pendingPushFile = f;
        $("push-file-label").textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
      }
    });
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      const f = e.dataTransfer?.files?.[0];
      if (f) {
        state.pendingPushFile = f;
        $("push-file-label").textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
      }
    });

    $("form-push").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fb = $("push-feedback");
      if (!state.pendingPushFile) {
        fb.className = "alert-inline";
        fb.textContent = "Choose a file first.";
        fb.classList.remove("hidden");
        return;
      }
      try {
        const content_b64 = await fileToBase64(state.pendingPushFile);
        const res = await apiPost("/api/hub/push", {
          device_id: state.creds.deviceId,
          token: state.creds.token,
          repo: state.selectedRepo,
          filename: state.pendingPushFile.name,
          commit_message: $("push-commit-msg").value,
          content_b64,
        });
        if (res.state) state.hub = res.state;
        closeModal("modal-push");
        renderAll();
        pushToast("File Pushed", `${state.pendingPushFile.name} passed malware scan and saved.`, "success");
      } catch (err) {
        fb.className = "alert-inline";
        fb.textContent = err.message || "Upload blocked";
        fb.classList.remove("hidden");
        if (err.data?.state) state.hub = err.data.state;
        renderAll();
      }
    });

    // Activity filters
    $("activity-search").addEventListener("input", renderActivityView);
    $("activity-source-filter").addEventListener("change", renderActivityView);
    $("activity-sev-filter").addEventListener("change", renderActivityView);

    // Reports
    document.querySelectorAll("[data-report-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.reportMode = btn.dataset.reportMode;
        document.querySelectorAll("[data-report-mode]").forEach((b) => b.classList.toggle("active", b === btn));
        renderReportsView();
      });
    });
    $("btn-print-report").addEventListener("click", () => window.print());
    $("btn-export-report-json").addEventListener("click", () => {
      const payload = state.reportMode === "vault" ? state.hub?.report : state.sim?.report;
      if (!payload) return;
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `kucing-${state.reportMode}-report.json`;
      a.click();
    });

    // Resize redraw
    window.addEventListener("resize", () => {
      if (state.activeView === "lab") {
        renderTelemetryChart();
        if (state.lens === "matrix") {
          fitClusterMatrix();
          renderClusterMatrix();
        }
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Init
  // ---------------------------------------------------------------------------
  wireEvents();
  pollOnce();
  state.polling = setInterval(pollOnce, 1800);
})();
