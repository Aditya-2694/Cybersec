/**
 * Client-side Isolation Forest ML & 133-Node Network Simulator (Vercel static parity).
 * Mirrors ml_engine.py & network_sim.py: live validation benchmark, feature contributions,
 * 4 selectable threat scenarios, and Project File Hub transfer log.
 */

(function (global) {
  const PROJECT_FILES = [
    ["design_specs.pdf", "4.2 MB"],
    ["auth_keys.env", "18 KB"],
    ["model_weights.bin", "128 MB"],
    ["api_secrets.json", "42 KB"],
    ["sprint_roadmap.xlsx", "1.6 MB"],
    ["topology_v2.cad", "24.8 MB"],
  ];

  const FEATURE_LABELS = {
    file_req_per_min: "File Req/min",
    outbound_mbps: "Outbound MB/s",
    failed_logins: "Failed Logins",
    external_connections: "External C2",
  };

  function seededRandom(seed) {
    let s = seed % 2147483647;
    if (s <= 0) s += 2147483646;
    return function () {
      s = (s * 16807) % 2147483647;
      return (s - 1) / 2147483646;
    };
  }

  function cFactor(n) {
    if (n <= 1) return 0;
    if (n === 2) return 1;
    return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
  }

  class ClientIsolationForest {
    constructor(nTrees = 45, sampleSize = 64, seed = 42) {
      this.nTrees = nTrees;
      this.sampleSize = sampleSize;
      this.rng = seededRandom(seed);
      this.heightLimit = Math.ceil(Math.log2(Math.max(sampleSize, 2)));
      this.featureNames = [
        "file_req_per_min",
        "outbound_mbps",
        "failed_logins",
        "external_connections",
      ];
      this.means = [12, 1.6, 0.3, 0.4];
      this.stds = [4, 0.6, 0.5, 0.5];
      this.trees = [];
      this._fitBaseline();
      this.validationMetrics = this.evaluateValidationSet();
    }

    _gauss(mu, sigma) {
      const u1 = Math.max(1e-7, this.rng());
      const u2 = this.rng();
      const z = Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
      return mu + z * sigma;
    }

    _fitBaseline() {
      const data = [];
      for (let i = 0; i < 256; i++) {
        data.push([
          Math.max(1, this._gauss(12, 4)),
          Math.max(0.2, this._gauss(1.6, 0.6)),
          Math.max(0, Math.floor(-Math.log(Math.max(1e-6, this.rng())) / 2.5)),
          Math.max(0, Math.floor(this._gauss(0.4, 0.5))),
        ]);
      }

      for (let f = 0; f < 4; f++) {
        const vals = data.map((r) => r[f]);
        const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
        const variance = vals.reduce((a, b) => a + (b - mean) ** 2, 0) / vals.length;
        this.means[f] = mean;
        this.stds[f] = Math.max(Math.sqrt(variance), 0.1);
      }

      this.trees = [];
      for (let t = 0; t < this.nTrees; t++) {
        const sample = [];
        for (let k = 0; k < this.sampleSize; k++) {
          sample.push(data[Math.floor(this.rng() * data.length)]);
        }
        this.trees.push(this._buildTree(sample, 0));
      }
    }

    _buildTree(rows, depth) {
      if (depth >= this.heightLimit || rows.length <= 1) {
        return { splitAttr: -1, splitVal: 0, left: null, right: null, size: rows.length };
      }
      const attr = Math.floor(this.rng() * 4);
      let lo = Infinity;
      let hi = -Infinity;
      for (const r of rows) {
        if (r[attr] < lo) lo = r[attr];
        if (r[attr] > hi) hi = r[attr];
      }
      if (lo === hi) {
        return { splitAttr: -1, splitVal: 0, left: null, right: null, size: rows.length };
      }
      const splitVal = lo + this.rng() * (hi - lo);
      const leftRows = rows.filter((r) => r[attr] < splitVal);
      const rightRows = rows.filter((r) => r[attr] >= splitVal);
      if (!leftRows.length || !rightRows.length) {
        return { splitAttr: -1, splitVal: 0, left: null, right: null, size: rows.length };
      }
      return {
        splitAttr: attr,
        splitVal,
        left: this._buildTree(leftRows, depth + 1),
        right: this._buildTree(rightRows, depth + 1),
        size: rows.length,
      };
    }

    _pathLength(vec, node, depth) {
      if (!node.left || !node.right || node.splitAttr === -1) {
        return depth + cFactor(node.size);
      }
      if (vec[node.splitAttr] < node.splitVal) {
        return this._pathLength(vec, node.left, depth + 1);
      }
      return this._pathLength(vec, node.right, depth + 1);
    }

    scoreTelemetry(tel) {
      const vec = this.featureNames.map((n) => Number(tel[n] || 0));
      const avgPath =
        this.trees.reduce((sum, t) => sum + this._pathLength(vec, t, 0), 0) / this.trees.length;
      const cn = cFactor(this.sampleSize);
      const ifRaw = cn > 0 ? Math.pow(2, -avgPath / cn) : 0.5;
      const zScores = vec.map((v, i) => Math.max(0, (v - this.means[i]) / this.stds[i]));
      const maxZ = Math.max(...zScores);

      const ifNorm = Math.max(0, Math.min(1, (ifRaw - 0.35) / 0.45));
      const zNorm = Math.max(0, Math.min(1, maxZ / 12));
      const riskScore = Math.round(Math.max(2, Math.min(99, (0.55 * ifNorm + 0.45 * zNorm) * 100)));

      const totalZ = zScores.reduce((a, b) => a + b, 0);
      const contributions = this.featureNames.map((name, i) => ({
        feature: name,
        label: FEATURE_LABELS[name],
        pct: totalZ > 0.25 ? Math.round((zScores[i] / totalZ) * 100) : 0,
        z_score: Number(zScores[i].toFixed(2)),
        value: Number(vec[i].toFixed(1)),
      }));
      contributions.sort((a, b) => b.pct - a.pct);

      const reasons = [];
      if ((tel.file_req_per_min || 0) > 45) {
        reasons.push(
          `Abnormal project file demand: ${Math.round(tel.file_req_per_min)} req/min (baseline ~${Math.round(this.means[0])} req/min)`
        );
      }
      if ((tel.outbound_mbps || 0) > 10) {
        const pct = Math.round((tel.outbound_mbps / Math.max(this.means[1], 0.1) - 1) * 100);
        reasons.push(`High traffic surge: ${Number(tel.outbound_mbps).toFixed(1)} MB/s outbound (+${pct}% vs baseline)`);
      }
      if ((tel.external_connections || 0) >= 1 && tel.external_threat) {
        reasons.push("Unauthorized external Internet/Hacker C2 tunnel detected");
      }
      if ((tel.failed_logins || 0) >= 3) {
        reasons.push(`Repeated authentication probes: ${Math.round(tel.failed_logins)} failed attempts`);
      }

      const cls = riskScore >= 75 ? "compromised" : riskScore >= 45 ? "suspicious" : "safe";
      return { riskScore, cls, reasons, contributions };
    }

    evaluateValidationSet() {
      const t0 = performance.now();
      const vr = seededRandom(777);
      const gauss = (m, s) => {
        const u1 = Math.max(1e-7, vr());
        const u2 = vr();
        return m + Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2) * s;
      };

      const samples = [];
      for (let i = 0; i < 80; i++) {
        samples.push([
          {
            file_req_per_min: Math.max(1, gauss(12, 3.8)),
            outbound_mbps: Math.max(0.2, gauss(1.5, 0.55)),
            failed_logins: Math.max(0, Math.floor(-Math.log(Math.max(1e-6, vr())) / 3.0)),
            external_connections: 0,
            external_threat: 0,
          },
          false,
        ]);
      }

      for (let i = 0; i < 60; i++) {
        const kind = i % 4;
        let tel;
        if (kind === 0) {
          tel = { file_req_per_min: 280 + vr() * 240, outbound_mbps: 55 + vr() * 40, failed_logins: 4 + Math.floor(vr() * 10), external_connections: 1, external_threat: 1 };
        } else if (kind === 1) {
          tel = { file_req_per_min: 140 + vr() * 120, outbound_mbps: 30 + vr() * 32, failed_logins: 8 + Math.floor(vr() * 14), external_connections: 1, external_threat: 1 };
        } else if (kind === 2) {
          tel = { file_req_per_min: 18 + vr() * 22, outbound_mbps: 4 + vr() * 10, failed_logins: 35 + Math.floor(vr() * 60), external_connections: 2, external_threat: 1 };
        } else {
          tel = { file_req_per_min: 350 + vr() * 350, outbound_mbps: 80 + vr() * 65, failed_logins: Math.floor(vr() * 4), external_connections: 2 + Math.floor(vr() * 4), external_threat: 1 };
        }
        samples.push([tel, true]);
      }

      let tp = 0, fp = 0, tn = 0, fn = 0;
      for (const [tel, isAttack] of samples) {
        const res = this.scoreTelemetry(tel);
        const pred = res.riskScore >= 45;
        if (pred && isAttack) tp++;
        else if (pred && !isAttack) fp++;
        else if (!pred && !isAttack) tn++;
        else fn++;
      }

      const elapsed = performance.now() - t0;
      const total = samples.length;
      const accuracy = ((tp + tn) / total) * 100;
      const precision = tp + fp ? (tp / (tp + fp)) * 100 : 0;
      const recall = tp + fn ? (tp / (tp + fn)) * 100 : 0;
      const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;

      return {
        accuracy: Number(accuracy.toFixed(1)),
        precision: Number(precision.toFixed(1)),
        recall: Number(recall.toFixed(1)),
        f1_score: Number(f1.toFixed(1)),
        samples_tested: total,
        avg_inference_ms: Number((elapsed / total).toFixed(2)),
      };
    }
  }

  class ClientNetworkSimulator {
    constructor() {
      this.ml = new ClientIsolationForest();
      this.rng = seededRandom(101);
      this.nodes = {};
      this.edges = [];
      this.events = [];
      this.fileTransfers = [];
      this.notifications = [];
      this.telemetryHistory = [];
      this.autoIsolate = true;
      this.scenarioStage = "normal";
      this.activeAttackType = "exfiltration";
      this.activeTargetId = "device-4";
      this.attackStartedAt = null;
      this.threatsIsolatedCount = 0;
      this.filesProtectedCount = 0;
      this.detectionTimeMs = 140.0;
      this.notifSeq = 0;

      this._buildTopology();
      this._seedHistory();
      this._seedTransfers();
      this._addEvent("SYSTEM", "Project Doomsday AI Defense Engine initialized (Isolation Forest validated)", "info");
    }

    _timeStr(tsMs = Date.now()) {
      return new Date(tsMs).toTimeString().slice(0, 8);
    }

    _addNode(id, label, x, y, nodeType = "external", nodeClass = "address", hostType = "workstation", cluster = "core", isProjectCore = false, ip = null) {
      const idx = Object.keys(this.nodes).length + 1;
      const tel = {
        file_req_per_min: Number((8 + this.rng() * 8).toFixed(1)),
        outbound_mbps: Number((0.8 + this.rng() * 1.4).toFixed(2)),
        inbound_mbps: Number((0.5 + this.rng() * 1.3).toFixed(2)),
        failed_logins: 0,
        external_connections: 0,
        external_threat: 0,
        latency_ms: Number((8 + this.rng() * 14).toFixed(1)),
      };
      const res = this.ml.scoreTelemetry(tel);
      this.nodes[id] = {
        id,
        label,
        x: Math.round(x * 10) / 10,
        y: Math.round(y * 10) / 10,
        node_type: nodeType,
        node_class: nodeClass,
        host_type: hostType,
        cluster,
        is_project_core: isProjectCore,
        ip: ip || `10.24.${Math.floor(idx / 40)}.${(idx % 40) + 10}`,
        status: res.cls,
        risk_score: res.riskScore,
        reasons: res.reasons,
        contributions: res.contributions,
        isolated: false,
        compromised: false,
        telemetry: tel,
      };
    }

    _addEdge(id, source, target, kind = "normal", status = "active") {
      this.edges.push({ id, source, target, kind, status });
    }

    _buildTopology() {
      const hubAx = 405, hubAy = 275;
      const hubBx = 655, hubBy = 560;
      const hubCx = 955, hubCy = 240;

      this._addNode("core-hub-a", "Core Hub Alpha", hubAx, hubAy, "managed", "network", "router", "fan-a", false, "10.24.0.1");
      this._addNode("core-hub-b", "Core Hub Beta", hubBx, hubBy, "managed", "network", "router", "fan-b", false, "10.24.0.2");
      this._addNode("core-hub-c", "Edge Gateway C", hubCx, hubCy, "managed", "subnet", "firewall", "fan-c", false, "10.24.0.3");

      const hostCycle = ["workstation", "fileserver", "database", "dns", "workstation", "router"];
      const fanARings = [[88, 10, 115, 295], [132, 16, 108, 302], [176, 20, 102, 310]];
      let nIdx = 1;
      for (const [radius, count, degStart, degEnd] of fanARings) {
        for (let i = 0; i < count; i++) {
          const ang = ((degStart + (degEnd - degStart) * (i / Math.max(count - 1, 1))) * Math.PI) / 180;
          const nid = `net-a-${nIdx}`;
          this._addNode(nid, `Node A-${String(nIdx).padStart(2, "0")}`, hubAx + radius * Math.cos(ang), hubAy + radius * Math.sin(ang), nIdx % 3 !== 0 ? "external" : "cloud", "address", hostCycle[nIdx % hostCycle.length], "fan-a");
          this._addEdge(`e-a-${nIdx}`, "core-hub-a", nid, "normal");
          nIdx++;
        }
      }

      let bBridgeIdx = 1;
      for (let row = 0; row < 3; row++) {
        for (let col = 0; col < 8; col++) {
          const t = (col + 0.5) / 8.0;
          const off = (row - 1) * 28.0;
          const bx = 445 + t * 185 + off * 0.65;
          const by = 485 - t * 155 + off * 0.72;
          const nid = `bridge-${bBridgeIdx}`;
          this._addNode(nid, `Relay-${String(bBridgeIdx).padStart(2, "0")}`, bx, by, bBridgeIdx % 2 === 0 ? "external" : "managed", "address", bBridgeIdx % 4 === 0 ? "fileserver" : "workstation", "bridge");
          this._addEdge(`e-ba-${bBridgeIdx}`, "core-hub-a", nid, "bridge");
          this._addEdge(`e-bb-${bBridgeIdx}`, nid, "core-hub-b", "bridge");
          bBridgeIdx++;
        }
      }

      const fanBRings = [[92, 10, -45, 165], [136, 14, -50, 175], [178, 12, -35, 165]];
      let bIdx = 1;
      for (const [radius, count, degStart, degEnd] of fanBRings) {
        for (let i = 0; i < count; i++) {
          const ang = ((degStart + (degEnd - degStart) * (i / Math.max(count - 1, 1))) * Math.PI) / 180;
          const nid = `net-b-${bIdx}`;
          this._addNode(nid, `Node B-${String(bIdx).padStart(2, "0")}`, hubBx + radius * Math.cos(ang), hubBy + radius * Math.sin(ang), bIdx % 4 !== 0 ? "external" : "cloud", "address", hostCycle[bIdx % hostCycle.length], "fan-b");
          this._addEdge(`e-b-${bIdx}`, "core-hub-b", nid, "normal");
          bIdx++;
        }
      }

      for (let i = 0; i < 14; i++) {
        const ang = ((-145 + (110 * i) / 13) * Math.PI) / 180;
        const rad = i % 2 === 0 ? 95 : 128;
        const nid = `cloud-c-${i + 1}`;
        this._addNode(nid, `Cloud Node ${i + 1}`, hubCx + rad * Math.cos(ang), hubCy + rad * Math.sin(ang), "cloud", "address", "database", "fan-c");
        this._addEdge(`e-c-${i + 1}`, "core-hub-c", nid, "infra");
      }

      this._addNode("dev-nat", "Dev NAT", 745, 295, "managed", "subnet", "router", "infra", false, "10.24.10.1");
      this._addNode("dev-vpc", "Development VPC", 1075, 495, "managed", "network", "router", "infra", false, "172.16.0.1");
      this._addNode("dev-internet-a", "Dev Internet A", 1075, 385, "managed", "subnet", "dns", "infra", false, "198.51.100.12");
      this._addNode("dev-internet-b", "Dev Internet B", 1195, 520, "managed", "subnet", "dns", "infra", false, "198.51.100.24");

      this._addNode("project-hub", "Project File Hub", 910, 435, "managed", "network", "fileserver", "project-core", true, "10.24.50.100");
      const devPositions = [
        ["device-1", "Device 1 (WS-01)", 835, 355, "10.24.50.11"],
        ["device-2", "Device 2 (WS-02)", 815, 465, "10.24.50.12"],
        ["device-3", "Device 3 (WS-03)", 895, 550, "10.24.50.13"],
        ["device-4", "Device 4 (WS-04)", 1015, 465, "10.24.50.14"],
      ];
      for (const [did, label, dx, dy, dip] of devPositions) {
        this._addNode(did, label, dx, dy, "external", "subnet", "workstation", "project-core", true, dip);
        this._addEdge(`e-hub-${did}`, "project-hub", did, "project", "active");
      }

      this._addNode("hacker-c2", "Hacker C2 (Internet)", 1265, 355, "unmanaged", "subnet", "hacker", "project-core", true, "185.220.101.42");

      const infraLinks = [
        ["core-hub-a", "dev-nat"],
        ["core-hub-b", "dev-nat"],
        ["dev-nat", "core-hub-c"],
        ["dev-nat", "project-hub"],
        ["core-hub-b", "project-hub"],
        ["core-hub-c", "dev-internet-a"],
        ["dev-internet-a", "dev-vpc"],
        ["dev-vpc", "dev-internet-b"],
        ["project-hub", "dev-vpc"],
        ["device-4", "dev-internet-a"],
      ];
      infraLinks.forEach(([s, t], idx) => this._addEdge(`e-infra-${idx + 1}`, s, t, "infra", "active"));

      this._addEdge("e-hacker-device4", "hacker-c2", "device-4", "attack", "dormant");
      this._addEdge("e-hacker-internet", "hacker-c2", "dev-internet-a", "attack", "dormant");
      this._addEdge("e-worm-d4-d1", "device-4", "device-1", "attack", "dormant");
      this._addEdge("e-worm-d4-d2", "device-4", "device-2", "attack", "dormant");
      this._addEdge("e-worm-d4-d3", "device-4", "device-3", "attack", "dormant");
      this._addEdge("e-brute-inet-hub", "dev-internet-a", "project-hub", "attack", "dormant");
      this._addEdge("e-ddos-huba", "hacker-c2", "core-hub-a", "attack", "dormant");
      this._addEdge("e-ddos-hubb", "hacker-c2", "core-hub-b", "attack", "dormant");
    }

    _seedHistory() {
      const now = Date.now();
      for (let i = 0; i < 24; i++) {
        this.telemetryHistory.push({
          ts: now - (24 - i) * 2000,
          label: this._timeStr(now - (24 - i) * 2000),
          total_mbps: Number((18 + this.rng() * 10).toFixed(1)),
          device4_req: Number((10 + this.rng() * 5).toFixed(1)),
          max_risk: 12 + Math.floor(this.rng() * 10),
        });
      }
    }

    _seedTransfers() {
      ["device-1", "device-2", "device-3", "device-4"].forEach((did, i) => {
        const [fname, fsize] = PROJECT_FILES[i % PROJECT_FILES.length];
        this._addTransfer(this.nodes[did].label, fname, fsize, "GET", "ALLOWED (200 OK)");
      });
    }

    _addTransfer(device, file, size, action, outcome) {
      this.fileTransfers.unshift({
        time: this._timeStr(),
        device,
        file,
        size,
        action,
        outcome,
      });
      this.fileTransfers = this.fileTransfers.slice(0, 18);
    }

    _addEvent(nodeId, message, severity = "info") {
      this.events.unshift({
        id: `evt-${Date.now()}-${Math.floor(this.rng() * 900 + 100)}`,
        time: this._timeStr(),
        node_id: nodeId,
        message,
        severity,
      });
      this.events = this.events.slice(0, 50);
    }

    _pushNotification(title, message, severity = "critical", nodeId = null, action = null) {
      this.notifSeq += 1;
      this.notifications.push({
        seq: this.notifSeq,
        time: this._timeStr(),
        title,
        message,
        severity,
        node_id: nodeId,
        action,
      });
      if (this.notifications.length > 30) {
        this.notifications = this.notifications.slice(-30);
      }
    }

    tick() {
      const now = Date.now();
      if (
        this.autoIsolate &&
        this.scenarioStage === "attack_detected" &&
        this.attackStartedAt !== null
      ) {
        this._isolateInternal(this.activeTargetId, true);
      }

      let totalMbps = 0;
      let maxRisk = 0;
      for (const [nid, node] of Object.entries(this.nodes)) {
        const tel = node.telemetry;
        if (node.isolated) {
          tel.file_req_per_min = 0;
          tel.outbound_mbps = 0;
          tel.inbound_mbps = 0;
          tel.latency_ms = 0;
          node.status = "isolated";
          node.risk_score = node.compromised ? 92 : 25;
        } else if (node.compromised) {
          if (this.activeAttackType === "bruteforce" && nid === "dev-internet-a") {
            tel.file_req_per_min = Number((24 + this.rng() * 18).toFixed(1));
            tel.outbound_mbps = Number((8 + this.rng() * 6).toFixed(2));
            tel.failed_logins = 65 + Math.floor(this.rng() * 34);
          } else if (this.activeAttackType === "ddos" && (nid === "core-hub-a" || nid === "core-hub-b")) {
            tel.file_req_per_min = Number((520 + this.rng() * 160).toFixed(1));
            tel.outbound_mbps = Number((105 + this.rng() * 35).toFixed(2));
            tel.failed_logins = 1 + Math.floor(this.rng() * 3);
          } else if (this.activeAttackType === "worm" && nid === "device-4") {
            tel.file_req_per_min = Number((210 + this.rng() * 80).toFixed(1));
            tel.outbound_mbps = Number((44 + this.rng() * 21).toFixed(2));
            tel.failed_logins = 14 + Math.floor(this.rng() * 10);
          } else {
            tel.file_req_per_min = Number((430 + this.rng() * 90).toFixed(1));
            tel.outbound_mbps = Number((76 + this.rng() * 19).toFixed(2));
            tel.failed_logins = 7 + Math.floor(this.rng() * 8);
          }

          tel.inbound_mbps = Number((42 + this.rng() * 30).toFixed(2));
          tel.external_connections = 1;
          tel.external_threat = 1;
          tel.latency_ms = Number((95 + this.rng() * 50).toFixed(1));

          const res = this.ml.scoreTelemetry(tel);
          node.risk_score = Math.max(res.riskScore, 89);
          node.status = "compromised";
          node.reasons = res.reasons;
          node.contributions = res.contributions;
        } else if (nid === "hacker-c2") {
          if (this.scenarioStage === "attack_detected" || this.scenarioStage === "isolated") {
            node.status = "compromised";
            node.risk_score = 99;
            node.reasons = ["External Threat Actor C2 Node (185.220.101.42)"];
          } else {
            node.status = "safe";
            node.risk_score = 10;
            node.reasons = [];
          }
        } else {
          const baseReq = node.is_project_core ? 14 : 9;
          tel.file_req_per_min = Number(Math.max(1, baseReq + (this.rng() * 8 - 3.5)).toFixed(1));
          tel.outbound_mbps = Number(Math.max(0.2, 1.4 + (this.rng() * 1.4 - 0.5)).toFixed(2));
          tel.inbound_mbps = Number(Math.max(0.2, 1.2 + (this.rng() * 1.2 - 0.4)).toFixed(2));
          tel.failed_logins = 0;
          tel.external_connections = 0;
          tel.external_threat = 0;
          tel.latency_ms = Number((8 + this.rng() * 13).toFixed(1));

          const res = this.ml.scoreTelemetry(tel);
          node.risk_score = res.riskScore;
          node.status = res.cls;
          node.reasons = res.reasons;
          node.contributions = res.contributions;
        }

        totalMbps += tel.outbound_mbps;
        if (!node.isolated) maxRisk = Math.max(maxRisk, node.risk_score);
      }

      const peerIds = ["device-1", "device-2", "device-3"];
      const peer = this.nodes[peerIds[Math.floor(this.rng() * peerIds.length)]];
      const [fn, fs] = PROJECT_FILES[Math.floor(this.rng() * PROJECT_FILES.length)];
      this._addTransfer(peer.label, fn, fs, "SYNC", "ALLOWED (200 OK)");

      const d4 = this.nodes["device-4"];
      if (d4.isolated) {
        const [bf, bs] = PROJECT_FILES[Math.floor(this.rng() * PROJECT_FILES.length)];
        this._addTransfer("Device 4 (WS-04)", bf, bs, "BULK GET", "DENIED (403 Firewall Drop)");
      } else if (d4.compromised) {
        const [ef, es] = PROJECT_FILES[Math.floor(this.rng() * PROJECT_FILES.length)];
        this._addTransfer("Device 4 (WS-04)", ef, es, "BULK EXFIL", "FLAGGED (High Demand)");
      }

      const activeNode = this.nodes[this.activeTargetId] || d4;
      this.telemetryHistory.push({
        ts: now,
        label: this._timeStr(now),
        total_mbps: Number((totalMbps * 0.14).toFixed(1)),
        device4_req: activeNode.telemetry.file_req_per_min,
        max_risk: maxRisk,
      });
      this.telemetryHistory = this.telemetryHistory.slice(-36);
      return this.getState();
    }

    triggerAttack(scenario = "exfiltration") {
      for (const n of Object.values(this.nodes)) {
        n.compromised = false;
        n.isolated = false;
        n.status = "safe";
        n.reasons = [];
      }
      for (const e of this.edges) {
        e.status = e.kind === "attack" ? "dormant" : "active";
      }

      const aliases = { lateral_worm: "worm", brute_force: "bruteforce", ddos_flood: "ddos" };
      scenario = aliases[scenario] || scenario;
      const valid = ["exfiltration", "worm", "bruteforce", "ddos"];
      scenario = valid.includes(scenario) ? scenario : "exfiltration";
      this.activeAttackType = scenario;
      this.attackStartedAt = Date.now();
      this.scenarioStage = "attack_detected";
      this.detectionTimeMs = Number((92 + this.rng() * 66).toFixed(1));

      this.nodes["hacker-c2"].status = "compromised";
      this.nodes["hacker-c2"].risk_score = 99;

      let targetId = "device-4";
      let telPatch, edgeIds, title, msg, extraReason;

      if (scenario === "exfiltration") {
        telPatch = { file_req_per_min: 486, outbound_mbps: 88.4, inbound_mbps: 64.2, failed_logins: 11, external_connections: 1, external_threat: 1, latency_ms: 124 };
        edgeIds = new Set(["e-hacker-device4", "e-hacker-internet", "e-hub-device-4"]);
        title = "CRITICAL THREAT: Device 4 File Exfiltration";
        msg = "External Hacker C2 (185.220.101.42) hijacked Device 4 and is demanding abnormally high file traffic (486 req/min, 88.4 MB/s) from Project File Hub.";
        extraReason = "Attempting high-volume project file exfiltration from Project File Hub";
        this._addTransfer("Device 4 (WS-04)", "auth_keys.env", "18 KB", "BULK EXFIL", "FLAGGED (High Demand)");
      } else if (scenario === "worm") {
        telPatch = { file_req_per_min: 255, outbound_mbps: 56.8, inbound_mbps: 44.0, failed_logins: 18, external_connections: 1, external_threat: 1, latency_ms: 112 };
        edgeIds = new Set(["e-hacker-device4", "e-worm-d4-d1", "e-worm-d4-d2", "e-worm-d4-d3"]);
        title = "WORM ALERT: Lateral Spread from Device 4";
        msg = "Device 4 is probing SMB/SSH shares on Devices 1–3 to propagate payload laterally across the Project File Hub cluster.";
        extraReason = "Lateral worm propagation probes targeting Devices 1, 2, and 3";
      } else if (scenario === "bruteforce") {
        targetId = "dev-internet-a";
        telPatch = { file_req_per_min: 34, outbound_mbps: 11.4, inbound_mbps: 9.8, failed_logins: 88, external_connections: 2, external_threat: 1, latency_ms: 98 };
        edgeIds = new Set(["e-hacker-internet", "e-brute-inet-hub"]);
        title = "BRUTE-FORCE ALERT: Credential Stuffing";
        msg = "Dev Internet A (198.51.100.12) is hammering Project File Hub with 88 failed login attempts/min from external Hacker C2.";
        extraReason = "Credential stuffing attack against Project File Hub authentication";
      } else {
        targetId = "core-hub-a";
        telPatch = { file_req_per_min: 640, outbound_mbps: 132.5, inbound_mbps: 128.0, failed_logins: 3, external_connections: 4, external_threat: 1, latency_ms: 145 };
        edgeIds = new Set(["e-ddos-huba", "e-ddos-hubb"]);
        title = "DDoS FLOOD: Core Hub Alpha Overloaded";
        msg = "Massive volumetric flood (640 req/min, 132.5 MB/s) hitting Core Hub Alpha from external botnet C2 (185.220.101.42).";
        extraReason = "Volumetric DDoS packet flood saturating Core Hub Alpha";
      }

      this.activeTargetId = targetId;
      const target = this.nodes[targetId];
      target.isolated = false;
      target.compromised = true;
      Object.assign(target.telemetry, telPatch);
      const res = this.ml.scoreTelemetry(target.telemetry);
      target.risk_score = Math.max(res.riskScore, 91);
      target.status = "compromised";
      target.reasons = [...res.reasons, extraReason];
      target.contributions = res.contributions;

      for (const e of this.edges) {
        if (edgeIds.has(e.id)) e.status = "attack";
      }

      this._addEvent(targetId, `AI/ML ALERT [${scenario.toUpperCase()}]: ${msg}`, "critical");
      if (this.autoIsolate && targetId !== "project-hub" && targetId !== "hacker-c2") {
        this._isolateInternal(targetId, true, false);
        const shortSummary = {
          exfiltration: `${target.label} hit 486 req/min (88.4 MB/s). AI simultaneously isolated it — Hub egress & C2 tunnel cut.`,
          worm: `${target.label} probed SMB/SSH on Devices 1–3. AI simultaneously isolated it — lateral spread blocked.`,
          bruteforce: `${target.label} sent 88 failed logins/min. AI simultaneously isolated it — Hub login protected.`,
          ddos: `${target.label} hit by 640 req/min (132.5 MB/s) flood. AI simultaneously isolated it — flood sinkholed at edge.`,
        }[scenario] || `${target.label} flagged critical and simultaneously isolated by AI Defense.`;
        this._pushNotification(`${title} — Auto-Isolated`, shortSummary, "critical", targetId, "view_report");
      } else {
        this._pushNotification(title, msg, "critical", targetId, "isolate_prompt");
      }
      return this.getState();
    }

    // Scenario-aware notification copy so isolation/resolve messages always
    // describe the attack that is actually running (exfiltration / worm /
    // bruteforce / ddos), never another scenario's assets or victims.
    _scenarioCopy(node, modeTxt = "") {
      const generic = {
        title: `${node.label} Isolated — Segment Secured`,
        toastMsg: `${node.label} has been quarantined. All traffic to and from it is dropped and the segment is cut off from the network. View Security Report.`,
        eventMsg: `${node.label} ${modeTxt}. All traffic to/from the node dropped; segment cut from the network.`,
        resEvent: `RESOLVED: Anomalous traffic cleared on ${node.label}, normal routing restored.`,
        resToastMsg: `Malicious session killed and credentials rotated on ${node.label}. AI Risk Score dropped to ${node.risk_score}/100. Safely reconnected.`,
      };
      if (node.id !== this.activeTargetId || this.attackStartedAt === null || this.scenarioStage === "normal") {
        return generic;
      }
      const copyByScenario = {
        exfiltration: {
          title: `${node.label} Isolated — Exfiltration Stopped`,
          toastMsg: `${node.label} has been quarantined. Bulk pulls from Project File Hub are denied at the firewall and the C2 tunnel is cut — no project files can leave. View Security Report.`,
          eventMsg: `${node.label} ${modeTxt}. Project File Hub egress cut; bulk transfers denied by firewall.`,
          resEvent: `RESOLVED: C2 tunnel terminated, exfiltration blocked, safe Project File Hub link restored on ${node.label}.`,
          resToastMsg: `Malicious session killed and bulk-transfer rules restored on ${node.label}. AI Risk Score dropped to ${node.risk_score}/100. Safely reconnected.`,
        },
        worm: {
          title: `${node.label} Isolated — Lateral Spread Contained`,
          toastMsg: `${node.label} has been quarantined. SMB/SSH probes toward Devices 1–3 are cut off — the worm cannot pivot inside the cluster. View Security Report.`,
          eventMsg: `${node.label} ${modeTxt}. Lateral spread to Devices 1–3 blocked; cluster locked down.`,
          resEvent: `RESOLVED: Worm payload purged on ${node.label}, Devices 1–3 confirmed clean, cluster traffic restored.`,
          resToastMsg: `Worm payload purged and lateral shares locked on ${node.label}. AI Risk Score dropped to ${node.risk_score}/100. Safely reconnected.`,
        },
        bruteforce: {
          title: `${node.label} Isolated — Brute-Force Stopped`,
          toastMsg: `${node.label} has been quarantined. Credential-stuffing attempts against Project File Hub authentication now fail at the perimeter. View Security Report.`,
          eventMsg: `${node.label} ${modeTxt}. Credential-stuffing path to Project File Hub cut at the perimeter.`,
          resEvent: `RESOLVED: Credential stuffing stopped, tokens rotated on ${node.label}, Project File Hub login restored.`,
          resToastMsg: `Failed-login burst stopped and access tokens rotated on ${node.label}. AI Risk Score dropped to ${node.risk_score}/100. Safely reconnected.`,
        },
        ddos: {
          title: `${node.label} Isolated — Flood Dropped`,
          toastMsg: `${node.label} has been quarantined and the hacker can no longer reach it — the botnet flood is sinkholed at the edge and core network services stay online. View Security Report.`,
          eventMsg: `${node.label} ${modeTxt}. Attack traffic sinkholed at the edge; core network services remain online.`,
          resEvent: `RESOLVED: Flood drained from ${node.label}, packet loss normalized, core network services restored.`,
          resToastMsg: `Botnet flood drained and rate-limits applied on ${node.label}. AI Risk Score dropped to ${node.risk_score}/100. Safely reconnected.`,
        },
      };
      return copyByScenario[this.activeAttackType] || generic;
    }

    _isolateInternal(nodeId, automatic = false, notify = true) {
      const node = this.nodes[nodeId];
      if (!node || nodeId === "project-hub" || nodeId === "hacker-c2") return;
      if (!node.isolated) this.threatsIsolatedCount += 1;
      node.isolated = true;
      node.status = "isolated";
      node.telemetry.file_req_per_min = 0;
      node.telemetry.outbound_mbps = 0;
      node.telemetry.inbound_mbps = 0;

      for (const edge of this.edges) {
        if (edge.source === nodeId || edge.target === nodeId) {
          if (edge.kind !== "attack" || edge.id.startsWith("e-worm-") || edge.id.startsWith("e-brute-")) {
            edge.status = "blocked";
          }
        }
      }

      if (nodeId === this.activeTargetId) {
        this.scenarioStage = "isolated";
        this.filesProtectedCount += 1284;
      }
      if (nodeId === "device-4") {
        this._addTransfer("Device 4 (WS-04)", "model_weights.bin", "128 MB", "BULK GET", "DENIED (403 Firewall Drop)");
      }

      const modeTxt = automatic ? "AUTO-ISOLATED by AI Defense" : "ISOLATED by Operator";
      const isoCopy = this._scenarioCopy(node, modeTxt);
      this._addEvent(nodeId, isoCopy.eventMsg, "warning");
      if (notify) {
        this._pushNotification(isoCopy.title, isoCopy.toastMsg, "warning", nodeId, "view_report");
      }
    }

    isolateNode(nodeId) {
      this._isolateInternal(nodeId, false);
      return this.getState();
    }

    restoreNode(nodeId) {
      const node = this.nodes[nodeId];
      if (!node) return this.getState();
      node.isolated = false;
      for (const edge of this.edges) {
        if ((edge.source === nodeId || edge.target === nodeId) && edge.kind !== "attack") {
          edge.status = "active";
        }
      }
      this._addEvent(nodeId, `Connection restored for ${node.label}.`, "info");
      return this.getState();
    }

    resolveNode(nodeId) {
      const node = this.nodes[nodeId];
      if (!node) return this.getState();
      node.compromised = false;
      node.isolated = false;
      Object.assign(node.telemetry, {
        file_req_per_min: 11.4,
        outbound_mbps: 1.35,
        inbound_mbps: 1.12,
        failed_logins: 0,
        external_connections: 0,
        external_threat: 0,
        latency_ms: 12,
      });
      const res = this.ml.scoreTelemetry(node.telemetry);
      node.risk_score = res.riskScore;
      node.status = res.cls;
      node.reasons = res.reasons;
      node.contributions = res.contributions;

      if (nodeId === this.activeTargetId) {
        this.nodes["hacker-c2"].status = "safe";
        this.nodes["hacker-c2"].risk_score = 10;
        this.nodes["hacker-c2"].reasons = [];
        for (const edge of this.edges) {
          if (edge.kind === "attack") edge.status = "dormant";
          else if (edge.source === nodeId || edge.target === nodeId) edge.status = "active";
        }
        this.scenarioStage = "resolved";
      } else {
        for (const edge of this.edges) {
          if ((edge.source === nodeId || edge.target === nodeId) && edge.kind !== "attack") {
            edge.status = "active";
          }
        }
      }

      const resCopy = this._scenarioCopy(node);
      this._addEvent(nodeId, resCopy.resEvent, "success");
      this._pushNotification(
        `Issue Resolved: ${node.label} Clean`,
        resCopy.resToastMsg,
        "success",
        nodeId,
        "resolved"
      );
      return this.getState();
    }

    triggerRandomAttack() {
      const candidates = Object.values(this.nodes).filter(
        (n) => !n.is_project_core && n.node_type !== "managed" && !n.compromised
      );
      if (!candidates.length) return this.getState();
      const target = candidates[Math.floor(this.rng() * candidates.length)];
      target.compromised = true;
      target.isolated = false;
      Object.assign(target.telemetry, { file_req_per_min: 310, outbound_mbps: 54, failed_logins: 8, external_connections: 2, external_threat: 1 });
      const res = this.ml.scoreTelemetry(target.telemetry);
      target.risk_score = Math.max(res.riskScore, 86);
      target.status = "compromised";
      target.reasons = res.reasons;
      target.contributions = res.contributions;

      this._addEvent(target.id, `AI/ML ALERT: Unusual outbound surge detected on ${target.label} (Risk ${target.risk_score}/100).`, "critical");
      if (this.autoIsolate) {
        this._isolateInternal(target.id, true, false);
        this._pushNotification(
          `Anomaly Detected & Auto-Isolated: ${target.label}`,
          `ML Isolation Forest flagged ${target.label} (${target.ip}) with risk ${target.risk_score}/100 and simultaneously quarantined it.`,
          "critical",
          target.id,
          "view_report"
        );
      } else {
        this._pushNotification(
          `Anomaly Detected: ${target.label}`,
          `ML Isolation Forest flagged ${target.label} (${target.ip}) with risk ${target.risk_score}/100.`,
          "critical",
          target.id,
          "isolate_prompt"
        );
      }
      return this.getState();
    }

    resetSimulation() {
      for (const node of Object.values(this.nodes)) {
        node.compromised = false;
        node.isolated = false;
        Object.assign(node.telemetry, { file_req_per_min: 12, outbound_mbps: 1.3, inbound_mbps: 1.1, failed_logins: 0, external_connections: 0, external_threat: 0, latency_ms: 14 });
        const res = this.ml.scoreTelemetry(node.telemetry);
        node.risk_score = res.riskScore;
        node.status = res.cls;
        node.reasons = res.reasons;
        node.contributions = res.contributions;
      }
      for (const edge of this.edges) {
        edge.status = edge.kind === "attack" ? "dormant" : "active";
      }
      this.scenarioStage = "normal";
      this.activeAttackType = "exfiltration";
      this.activeTargetId = "device-4";
      this.attackStartedAt = null;
      this._addEvent("SYSTEM", "Simulation reset to healthy baseline state.", "info");
      return this.getState();
    }

    setAutoIsolate(enabled) {
      this.autoIsolate = !!enabled;
      this._addEvent("SYSTEM", `Automated AI Isolation ${this.autoIsolate ? "ENABLED" : "DISABLED"}.`, "info");
      if (this.autoIsolate) {
        for (const [nid, node] of Object.entries(this.nodes)) {
          if (node.compromised && !node.isolated && nid !== "project-hub" && nid !== "hacker-c2") {
            this._isolateInternal(nid, true);
          }
        }
      }
      return this.getState();
    }

    getSecurityReport() {
      const target = this.nodes[this.activeTargetId] || this.nodes["device-4"];
      const hub = this.nodes["project-hub"];
      const peers = [this.nodes["device-1"], this.nodes["device-2"], this.nodes["device-3"]];
      const peersSafe = peers.every((p) => p.status === "safe" && !p.compromised);

      let containment = "HEALTHY — No Active Breaches";
      let hackerAccess = "NONE — Perimeter Secure";
      let hubStatus = "100% PROTECTED & OPERATIONAL";

      if (target.isolated) {
        containment = `CONTAINED — ${target.label} Isolated`;
        hackerAccess = "BLOCKED (0% Hub Access, 0% Lateral Movement)";
      } else if (target.compromised) {
        containment = `ACTIVE THREAT (${this.activeAttackType.toUpperCase()}) — Isolation Required`;
        hackerAccess = `EXPOSED — Active attack via ${target.label}`;
        hubStatus = "UNDER ELEVATED SECURITY LOAD";
      } else if (this.scenarioStage === "resolved") {
        containment = `RESOLVED — ${target.label} Remediated & Restored`;
        hackerAccess = "TERMINATED (External C2 Tunnel Purged)";
      }

      return {
        generated_at: new Date().toISOString().replace("T", " ").slice(0, 19),
        scenario_stage: this.scenarioStage,
        attack_type: this.activeAttackType,
        containment_status: containment,
        hacker_access_status: hackerAccess,
        hub_status: hubStatus,
        hub_ip: hub.ip,
        compromised_device: {
          id: target.id,
          label: target.label,
          ip: target.ip,
          risk_score: target.risk_score,
          isolated: target.isolated,
          compromised: target.compromised,
          reasons: target.reasons,
        },
        peer_devices_safe: peersSafe,
        peer_devices: peers.map((p) => ({ label: p.label, ip: p.ip, status: p.status, risk_score: p.risk_score })),
        comparison: {
          with_doomsday: { hub_compromised: false, peers_infected: 0, files_exfiltrated: "0 MB (Blocked at Hub)", detection_time_ms: this.detectionTimeMs },
          without_defense: { hub_compromised: true, peers_infected: 4, files_exfiltrated: "1,420 MB (All Project Repos)", detection_time_ms: "Undetected" },
        },
      };
    }

    getState() {
      const nodesList = Object.values(this.nodes);
      const total = nodesList.length;
      const suspicious = nodesList.filter((n) => n.status === "suspicious").length;
      const compromised = nodesList.filter((n) => n.status === "compromised").length;
      const isolated = nodesList.filter((n) => n.isolated).length;
      const safe = total - suspicious - compromised - isolated;

      return {
        timestamp: this._timeStr(),
        scenario_stage: this.scenarioStage,
        active_attack_type: this.activeAttackType,
        active_target_id: this.activeTargetId,
        auto_isolate: this.autoIsolate,
        stats: {
          total_nodes: total,
          safe_nodes: safe,
          suspicious_nodes: suspicious,
          compromised_nodes: compromised,
          isolated_nodes: isolated,
          threats_isolated_total: this.threatsIsolatedCount,
          files_protected: this.filesProtectedCount,
          detection_accuracy: this.ml.validationMetrics.accuracy,
          avg_detection_ms: this.detectionTimeMs,
          model_metrics: this.ml.validationMetrics,
        },
        nodes: nodesList,
        edges: this.edges,
        events: this.events,
        file_transfers: this.fileTransfers,
        notifications: this.notifications,
        telemetry_history: this.telemetryHistory,
        report: this.getSecurityReport(),
      };
    }

    handlePost(url, payload = {}) {
      if (url === "/api/simulate/attack") return this.triggerAttack(payload.scenario || "exfiltration");
      if (url === "/api/simulate/random-attack") return this.triggerRandomAttack();
      if (url === "/api/isolate") return this.isolateNode(payload.node_id || this.activeTargetId);
      if (url === "/api/restore") return this.restoreNode(payload.node_id || this.activeTargetId);
      if (url === "/api/resolve") return this.resolveNode(payload.node_id || this.activeTargetId);
      if (url === "/api/reset") return this.resetSimulation();
      if (url === "/api/auto-isolate") return this.setAutoIsolate(payload.enabled !== false);
      return this.getState();
    }
  }

  global.ClientNetworkSimulator = ClientNetworkSimulator;
})(window);
