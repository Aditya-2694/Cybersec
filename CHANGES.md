# All Changes — Project Doomsday

Two work packages:

- **Part 1 — Bug fix:** scenario-aware popup/event/banner messages
  (files: `sim_client.js`, `app.js`) ← the DDoS popup fix
- **Part 2 — UI refresh:** "Midnight Glass" redesign
  (files: `styles.css` fully rewritten, `index.html` 3 lines)

---

# PART 1 — Bug fix: scenario-aware popups

The isolation/resolve popups, event-feed lines, and stage-banner text had
hardcoded exfiltration/worm copy ("Hacker cannot access Project File Hub or
pivot to Devices 1–3") that showed up even during a DDoS attack. All message
copy is now selected from the attack actually running (`this.activeAttackType`).

## Change 1/4 — `sim_client.js`: add the `_scenarioCopy()` helper

**Where:** inside the simulator class, directly **above** `_isolateInternal(nodeId, automatic = false) {`

```js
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
```

## Change 2/4 — `sim_client.js`: isolation popup inside `_isolateInternal()`

**REPLACE this** (the hardcoded block near the end of `_isolateInternal`):

```js
      const modeTxt = automatic ? "AUTO-ISOLATED by AI Defense" : "ISOLATED by Operator";
      this._addEvent(nodeId, `${node.label} ${modeTxt}. Project File Hub & cluster locked from lateral access.`, "warning");
      this._pushNotification(
        `${node.label} Isolated — Hub Secured`,
        `${node.label} has been quarantined. Hacker cannot access Project File Hub or pivot to Devices 1–3. View Security Report.`,
        "warning",
        nodeId,
        "view_report"
      );
```

**WITH this:**

```js
      const modeTxt = automatic ? "AUTO-ISOLATED by AI Defense" : "ISOLATED by Operator";
      const isoCopy = this._scenarioCopy(node, modeTxt);
      this._addEvent(nodeId, isoCopy.eventMsg, "warning");
      this._pushNotification(isoCopy.title, isoCopy.toastMsg, "warning", nodeId, "view_report");
```

## Change 3/4 — `sim_client.js`: resolve popup inside `resolveNode()`

**REPLACE this:**

```js
      this._addEvent(nodeId, `RESOLVED: Hacker C2 tunnel terminated, payload purged on ${node.label}, safe link restored.`, "success");
      this._pushNotification(
        `Issue Resolved: ${node.label} Clean`,
        `Malicious session killed and credentials rotated on ${node.label}. AI Risk Score dropped to ${node.risk_score}/100. Safely reconnected.`,
        "success",
        nodeId,
        "resolved"
      );
```

**WITH this:**

```js
      const resCopy = this._scenarioCopy(node);
      this._addEvent(nodeId, resCopy.resEvent, "success");
      this._pushNotification(
        `Issue Resolved: ${node.label} Clean`,
        resCopy.resToastMsg,
        "success",
        nodeId,
        "resolved"
      );
```

## Change 4/4 — `app.js`: `updateScenarioBanner()` stage descriptions

**REPLACE the whole `updateScenarioBanner` function with:**

```js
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
```

## Resulting DDoS popup (verified in headless browser)

> **Core Hub Alpha Isolated — Flood Dropped**
> Core Hub Alpha has been quarantined and the hacker can no longer reach it —
> the botnet flood is sinkholed at the edge and core network services stay
> online. View Security Report.

Per-scenario copy actually rendered (auto-test asserted each one, and asserted
that DDoS/worm/brute-force/exfiltration never mention another scenario's assets):

| Scenario | Popup title |
|---|---|
| ddos | `… Isolated — Flood Dropped` |
| worm | `… Isolated — Lateral Spread Contained` |
| bruteforce | `… Isolated — Brute-Force Stopped` |
| exfiltration | `… Isolated — Exfiltration Stopped` |
| manual/random (no attack) | `… Isolated — Segment Secured` |

---

# PART 2 — UI refresh ("Midnight Glass")

## `index.html` — 3 lines added in `<head>`

```html
  <meta name="color-scheme" content="dark" />
  <meta name="theme-color" content="#05070f" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0' stop-color='%231d4ed8'/%3E%3Cstop offset='1' stop-color='%232dd4bf'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath fill='url(%23g)' d='M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z'/%3E%3Ccircle cx='12' cy='12' r='3' fill='%2305070f'/%3E%3C/svg%3E" />
```

(placed right after `<meta name="viewport" …>` and before `<title>`)

## `styles.css` — fully rewritten

The entire stylesheet was replaced (frosted-glass panels, glow accents, mono
numerals, custom scrollbars, focus rings, reduced-motion + print support).
Copy the whole file — it is in the workspace at:

```
/home/user/cybersec-ui/styles.css        (≈37 KB, complete replacement)
```

`app.js` and `sim_client.js` are also complete files there if you prefer to
copy them instead of applying the 4 edits above.

---

# How to deploy (Vercel)

```bash
# copy the changed files into your repo, then:
git add sim_client.js app.js index.html styles.css
git commit -m "Fix: scenario-aware popup copy + Midnight Glass UI refresh"
git push
```

Vercel redeploys automatically. After deploy, hard-refresh the browser
(Ctrl/Cmd+Shift+R) so the old cached `sim_client.js` is not reused.

# Verification done before handoff

- `node --check` on both JS files ✓
- Headless-browser test of all 4 attack scenarios: each popup contains its own
  terms and never mentions another scenario's assets; banner + event feed checked;
  resolve flow checked; zero page errors ✓
- Old hardcoded strings confirmed absent from files served over HTTP ✓
