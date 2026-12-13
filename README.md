# Project Doomsday — AI-Powered Network Defense Command Center

A live cybersecurity command-center prototype featuring a **133-node radial network topology**, **Isolation Forest ML anomaly detection**, **automated/manual node isolation**, **pop-up threat notifications**, **security containment reporting**, and **issue remediation** — built around a 4-device **Project File Hub** collaboration scenario.

## Features
- **Live Network Monitoring:** Real-time telemetry across 133 nodes (`file_req_per_min`, `outbound_mbps`, `failed_logins`, `latency_ms`).
- **AI/ML Anomaly Detection:** Pure Isolation Forest + behavioral Z-score scoring (`0–100` risk score) with explainable threat reasons.
- **4-Device Hub Compromise Scenario:**
  1. Devices 1–4 share project files normally via `Project File Hub`.
  2. External `Hacker C2` compromises `Device 4`, triggering an abnormal spike in file requests (`486 req/min`).
  3. AI flags `Device 4`, fires a pop-up alert, and isolates `Device 4` from `Project File Hub`.
  4. **Security Containment Report** verifies `0%` Hacker Hub access and `100%` safety for Devices 1–3.
  5. **Resolve Issue (Device 4)** kills the Hacker tunnel, cleans the node, and safely restores its Hub link.

## Run Locally (Python Backend)
```bash
python server.py
```
Open `http://127.0.0.1:8050`.

## Deploy to Vercel via GitHub
1. Push this repository (`D:\VM\cs`) to GitHub.
2. Go to [Vercel](https://vercel.com/new) and import the GitHub repository.
3. Keep the defaults (`vercel.json` automatically sets `framework: null`, `buildCommand: null`, `outputDirectory: "static"`).
4. Click **Deploy** — when hosted statically on Vercel, the dashboard automatically runs the built-in client-side Isolation Forest & Network Simulator (`static/sim_client.js`) with zero backend cold starts or state loss.
