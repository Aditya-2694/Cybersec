# Project Doomsday — AI-Powered Network Defense Command Center

A dual-mode cybersecurity command center featuring:
1. **Simulated Data Section** — 133-node radial topology, 4 selectable cyberattack scenarios (`File Exfiltration`, `Lateral Worm Spread`, `Brute-Force`, `DDoS Flood`), Project Hub file transfer audit log, Isolation Forest feature contributions, 3-step auto-healing playbook, and exportable Security Containment Reports.
2. **Real Devices Section (Live Agents)** — Lightweight zero-dependency Python host monitoring & defense agent (`agent/doomsday_agent.py`) for authorized computers.

## How Real Devices Mode Works (6-Step Pipeline)
1. **Authorize & Install Agent:** Enroll a new computer in the **Real Devices** tab to generate a Bearer token + HMAC-SHA256 signing secret and install/run `agent/doomsday_agent.py`.
2. **Collect Security Data:** The agent collects real CPU/RAM, network byte rates (`outbound_mbps` / `inbound_mbps`), established external sockets, connection churn, and readable failed logon attempts.
3. **Securely Send to Central Server:** Every payload is timestamped and HMAC-SHA256 signed before posting to `/api/real/telemetry`.
4. **AI Analysis:** The central **Isolation Forest** (`ml_engine.py`) evaluates incoming telemetry and assigns a `0–100` risk score with explainable feature contributions.
5. **Live Dashboard & Alerts:** Suspicious and compromised real devices are highlighted on the live Real-Host Mesh, table, and pop-up toast notifications.
6. **Autonomous Defense:** When enabled, the central AI queues signed `ISOLATE` / `RESOLVE` commands back to the agent, which enters local quarantine (and optionally applies OS firewall block rules via `--enforce-firewall`) and sends signed execution ACKs.

## Run Locally (Simulated + Real Devices Central Server)
```bash
python server.py
```
Open `http://127.0.0.1:8050`.

To test the Real Devices pipeline on an authorized computer:
```bash
python agent/doomsday_agent.py --server http://127.0.0.1:8050 --device-id <ID> --token <TOKEN> --secret <SECRET>
# Optional authorized anomaly test: add --test-anomaly
# Optional real OS firewall block on ISOLATE (requires admin/root): add --enforce-firewall
```

## Deploy to Vercel via GitHub
Push to GitHub and deploy with `vercel.json` (`outputDirectory: "static"`). On Vercel static hosting, **Simulated Data** runs natively via `static/sim_client.js`, while **Real Devices** can point to your running Central Python Server URL.
