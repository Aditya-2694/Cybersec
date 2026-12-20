"""
Central Server Manager for Real Authorized Devices (Project Doomsday).
Handles:
1. Device enrollment & Bearer token + HMAC-SHA256 secret issuance
2. Authenticated & signed telemetry ingestion from lightweight host agents
3. AI/ML Isolation Forest risk scoring & anomaly explainability
4. Autonomous defense action queuing (ISOLATE / BLOCK_IP / RESOLVE / RESTORE)
5. Agent action acknowledgment & security audit feed
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from ml_engine import IsolationForestModel


class RealDeviceManager:
    def __init__(self, ml_model: Optional[IsolationForestModel] = None, data_dir: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self.ml = ml_model or IsolationForestModel(n_trees=45, sample_size=64, seed=42, profile="real_host")
        self.data_dir = data_dir
        self.store_path = os.path.join(data_dir, "real_devices.json") if data_dir else None

        self.devices: Dict[str, Dict[str, Any]] = {}
        self.tokens: Dict[str, str] = {}  # token -> device_id
        self.events: List[Dict[str, Any]] = []
        self.notifications: List[Dict[str, Any]] = []
        self.hub_demand_windows: Dict[str, List[float]] = {}
        self.auto_defend: bool = True
        self._notif_seq: int = 0
        self._dev_seq: int = 0

        self._load_store()
        self._add_event(
            "SYSTEM",
            "Real Device Central Ingestion Engine ready. Enroll an authorized computer to begin live monitoring.",
            "info",
        )

    def _load_store(self) -> None:
        if not self.store_path or not os.path.isfile(self.store_path):
            return
        try:
            with open(self.store_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            self._dev_seq = int(raw.get("dev_seq", 0))
            for rec in raw.get("devices", []):
                did = rec["device_id"]
                tok = rec["token"]
                self.devices[did] = {
                    "device_id": did,
                    "label": rec.get("label", did),
                    "role": rec.get("role", "Workstation"),
                    "token": tok,
                    "secret": rec["secret"],
                    "authorized": True,
                    "auto_isolate": bool(rec.get("auto_isolate", True)),
                    "online": False,
                    "status": "pending",
                    "isolated": False,
                    "enforcement_state": "AWAITING_AGENT",
                    "hostname": rec.get("hostname", "Not connected yet"),
                    "os": rec.get("os", "Unknown"),
                    "ip": rec.get("ip", "Pending"),
                    "agent_version": "-",
                    "risk_score": 0,
                    "reasons": [],
                    "contributions": [],
                    "cpu_pct": 0.0,
                    "ram_pct": 0.0,
                    "remote_ips": [],
                    "telemetry": {
                        "file_req_per_min": 0.0,
                        "outbound_mbps": 0.0,
                        "inbound_mbps": 0.0,
                        "failed_logins": 0,
                        "external_connections": 0,
                        "external_threat": 0,
                        "latency_ms": 0.0,
                    },
                    "history": [],
                    "command_queue": [],
                    "last_seen": None,
                    "enrolled_at": rec.get("enrolled_at", time.strftime("%Y-%m-%d %H:%M:%S")),
                }
                self.tokens[tok] = did
        except Exception:
            pass

    def _save_store(self) -> None:
        if not self.store_path:
            return
        try:
            os.makedirs(os.path.dirname(self.store_path), exist_ok=True)
            records = [
                {
                    "device_id": d["device_id"],
                    "label": d["label"],
                    "role": d["role"],
                    "token": d["token"],
                    "secret": d["secret"],
                    "auto_isolate": d["auto_isolate"],
                    "hostname": d["hostname"],
                    "os": d["os"],
                    "ip": d["ip"],
                    "enrolled_at": d["enrolled_at"],
                }
                for d in self.devices.values()
            ]
            with open(self.store_path, "w", encoding="utf-8") as f:
                json.dump({"dev_seq": self._dev_seq, "devices": records}, f, indent=2)
        except Exception:
            pass

    def _add_event(self, device_id: str, message: str, severity: str = "info") -> None:
        self.events.insert(
            0,
            {
                "id": f"revt-{int(time.time() * 1000)}-{secrets.token_hex(2)}",
                "time": time.strftime("%H:%M:%S"),
                "device_id": device_id,
                "message": message,
                "severity": severity,
            },
        )
        self.events = self.events[:60]

    def _push_notification(
        self,
        title: str,
        message: str,
        severity: str = "critical",
        device_id: Optional[str] = None,
        action: Optional[str] = None,
    ) -> None:
        self._notif_seq += 1
        self.notifications.append(
            {
                "seq": self._notif_seq,
                "time": time.strftime("%H:%M:%S"),
                "title": title,
                "message": message,
                "severity": severity,
                "device_id": device_id,
                "action": action,
            }
        )
        self.notifications = self.notifications[-30:]

    def _sign_payload(self, secret: str, body_bytes: bytes, ts: str) -> str:
        msg = f"{ts}.".encode("utf-8") + body_bytes
        return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def enroll_device(
        self,
        name: str,
        role: str = "Workstation",
        auto_isolate: bool = True,
        server_url: str = "http://127.0.0.1:8050",
    ) -> Dict[str, Any]:
        with self._lock:
            self._dev_seq += 1
            device_id = f"real-dev-{self._dev_seq}"
            token = f"dd_tok_{secrets.token_urlsafe(18)}"
            secret = secrets.token_hex(24)

            clean_name = (name or "").strip() or f"Authorized-PC-{self._dev_seq}"
            clean_role = (role or "").strip() or "Workstation"

            self.devices[device_id] = {
                "device_id": device_id,
                "label": clean_name,
                "role": clean_role,
                "token": token,
                "secret": secret,
                "authorized": True,
                "auto_isolate": bool(auto_isolate),
                "online": False,
                "status": "pending",  # pending | safe | suspicious | compromised | isolated
                "isolated": False,
                "enforcement_state": "AWAITING_AGENT",
                "hostname": "Not connected yet",
                "os": "Unknown",
                "ip": "Pending",
                "agent_version": "-",
                "risk_score": 0,
                "reasons": [],
                "contributions": [],
                "cpu_pct": 0.0,
                "ram_pct": 0.0,
                "remote_ips": [],
                "telemetry": {
                    "file_req_per_min": 0.0,
                    "outbound_mbps": 0.0,
                    "inbound_mbps": 0.0,
                    "failed_logins": 0,
                    "external_connections": 0,
                    "external_threat": 0,
                    "latency_ms": 0.0,
                },
                "history": [],
                "command_queue": [],
                "last_seen": None,
                "enrolled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            self.tokens[token] = device_id
            self._save_store()

            install_cmd = (
                f'python doomsday_agent.py --server "{server_url.rstrip("/")}" '
                f'--device-id {device_id} --token "{token}" --secret "{secret}"'
            )

            self._add_event(
                device_id,
                f"Authorized new real computer '{clean_name}' ({device_id}). Enrollment token issued.",
                "info",
            )
            return {
                "device_id": device_id,
                "label": clean_name,
                "role": clean_role,
                "token": token,
                "secret": secret,
                "install_command": install_cmd,
                "test_anomaly_command": f"{install_cmd} --test-anomaly",
                "enforce_command": f"{install_cmd} --enforce-firewall",
                "state": self.get_state(),
            }

    def revoke_device(self, device_id: str) -> Dict[str, Any]:
        with self._lock:
            dev = self.devices.pop(device_id, None)
            if dev:
                self.tokens.pop(dev["token"], None)
                self._save_store()
                self._add_event(device_id, f"Revoked authorization & removed '{dev['label']}'.", "warning")
            return self.get_state()

    def set_auto_defend(self, enabled: bool) -> Dict[str, Any]:
        with self._lock:
            self.auto_defend = bool(enabled)
            self._add_event(
                "SYSTEM",
                f"Real Devices Autonomous AI Defense {'ENABLED' if self.auto_defend else 'DISABLED'}.",
                "info",
            )
            return self.get_state()

    def verify_agent_request(
        self,
        auth_header: str,
        sig_header: str,
        ts_header: str,
        raw_body: bytes,
    ) -> tuple[Optional[Dict[str, Any]], str]:
        """Validate Bearer token, timestamp window, and HMAC-SHA256 payload signature."""
        if not auth_header.startswith("Bearer "):
            return None, "Missing Bearer authorization token"
        token = auth_header[7:].strip()

        with self._lock:
            device_id = self.tokens.get(token)
            if not device_id or device_id not in self.devices:
                return None, "Invalid or revoked agent token"
            dev = self.devices[device_id]

        # Timestamp replay check (allow 180s skew)
        try:
            ts_val = float(ts_header)
            if abs(time.time() - ts_val) > 180.0:
                return None, "Stale request timestamp (possible replay)"
        except Exception:
            return None, "Missing or invalid X-Doomsday-Timestamp"

        expected = self._sign_payload(dev["secret"], raw_body, ts_header)
        provided = (sig_header or "").replace("sha256=", "").strip()
        if not hmac.compare_digest(expected, provided):
            return None, "HMAC signature mismatch"

        return dev, ""

    def ingest_telemetry(
        self,
        dev: Dict[str, Any],
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        with self._lock:
            device_id = dev["device_id"]
            was_online = dev["online"]
            prev_status = dev["status"]

            host = payload.get("host", {})
            tel_in = payload.get("telemetry", {})

            dev["online"] = True
            dev["last_seen"] = time.time()
            dev["hostname"] = str(host.get("hostname", dev["hostname"]))
            dev["os"] = str(host.get("os", dev["os"]))
            dev["ip"] = str(host.get("ip", dev["ip"]))
            dev["agent_version"] = str(host.get("agent_version", "1.0.0"))
            dev["cpu_pct"] = round(float(host.get("cpu_pct", 0.0)), 1)
            dev["ram_pct"] = round(float(host.get("ram_pct", 0.0)), 1)
            dev["remote_ips"] = list(host.get("remote_ips", []))[:12]

            if not was_online:
                self._add_event(
                    device_id,
                    f"Agent connected from {dev['label']} ({dev['hostname']} · {dev['ip']} · {dev['os']}).",
                    "success",
                )

            tel = {
                "file_req_per_min": round(float(tel_in.get("file_req_per_min", 0.0)), 1),
                "outbound_mbps": round(float(tel_in.get("outbound_mbps", 0.0)), 2),
                "inbound_mbps": round(float(tel_in.get("inbound_mbps", 0.0)), 2),
                "failed_logins": int(tel_in.get("failed_logins", 0)),
                "external_connections": int(tel_in.get("external_connections", 0)),
                "external_threat": int(tel_in.get("external_threat", 0)),
                "latency_ms": round(float(tel_in.get("latency_ms", 10.0)), 1),
            }
            dev["telemetry"] = tel

            # Run AI Isolation Forest analysis on the incoming host telemetry
            score, cls, reasons, contributions = self.ml.score_telemetry(tel)

            # Explicit high external connection count boost only if real host opens an extreme socket flood
            if tel["external_connections"] >= 85 and score < 55:
                score = max(score, 62)
                cls = "suspicious"
                reasons.append(f"Elevated external socket connections ({tel['external_connections']} active)")

            dev["contributions"] = contributions

            if dev["isolated"]:
                dev["status"] = "isolated"
                dev["risk_score"] = max(score, 85) if cls != "safe" else 25
                dev["reasons"] = reasons
            else:
                dev["risk_score"] = score
                dev["status"] = cls
                dev["reasons"] = reasons

                if cls == "compromised" and prev_status != "compromised":
                    self._add_event(
                        device_id,
                        f"AI ALERT: Real host {dev['label']} ({dev['ip']}) flagged COMPROMISED (Risk {score}/100)!",
                        "critical",
                    )
                    # Autonomous AI Defense action happens simultaneously with alert!
                    auto_now = bool(self.auto_defend and dev["auto_isolate"])
                    if auto_now:
                        self._queue_defense_action(
                            dev,
                            action="ISOLATE",
                            reason="Autonomous AI Defense triggered on critical anomaly score",
                            target_ips=dev["remote_ips"],
                            automatic=True,
                            notify=False,
                        )
                    self._push_notification(
                        title=(
                            f"REAL DEVICE THREAT & AUTO-ISOLATED: {dev['label']}"
                            if auto_now
                            else f"REAL DEVICE THREAT: {dev['label']}"
                        ),
                        message=(
                            f"Host {dev['hostname']} ({dev['ip']}) scored {score}/100 by Isolation Forest. "
                            + (reasons[0] if reasons else "Abnormal outbound/socket activity detected.")
                            + (
                                " AI Defense simultaneously queued host ISOLATE & outbound block."
                                if auto_now
                                else ""
                            )
                        ),
                        severity="critical",
                        device_id=device_id,
                        action="auto_defended" if auto_now else "isolate_real",
                    )

                elif cls == "suspicious" and prev_status == "safe":
                    self._add_event(
                        device_id,
                        f"AI WARNING: Suspicious behavior on {dev['label']} ({dev['ip']}) — Risk {score}/100.",
                        "warning",
                    )
                    self._push_notification(
                        title=f"Suspicious Real Host: {dev['label']}",
                        message=f"Isolation Forest flagged unusual telemetry on {dev['hostname']} (Risk {score}/100).",
                        severity="warning",
                        device_id=device_id,
                        action="isolate_real",
                    )

            dev["history"].append(
                {
                    "label": time.strftime("%H:%M:%S"),
                    "outbound_mbps": tel["outbound_mbps"],
                    "file_req": tel["file_req_per_min"],
                    "risk_score": dev["risk_score"],
                }
            )
            dev["history"] = dev["history"][-30:]

            # Deliver queued signed commands back to the agent immediately
            commands = list(dev["command_queue"])
            dev["command_queue"] = []

            ts_now = str(time.time())
            cmd_bytes = json.dumps(commands, sort_keys=True).encode("utf-8")
            cmd_sig = self._sign_payload(dev["secret"], cmd_bytes, ts_now)

            return {
                "ok": True,
                "device_id": device_id,
                "risk_score": dev["risk_score"],
                "status": dev["status"],
                "isolated": dev["isolated"],
                "commands": commands,
                "command_timestamp": ts_now,
                "command_signature": f"sha256={cmd_sig}",
            }

    def _queue_defense_action(
        self,
        dev: Dict[str, Any],
        action: str,
        reason: str,
        target_ips: Optional[List[str]] = None,
        automatic: bool = False,
        notify: bool = True,
    ) -> None:
        cmd_id = f"cmd-{int(time.time() * 1000)}-{secrets.token_hex(2)}"
        cmd = {
            "command_id": cmd_id,
            "action": action,  # ISOLATE | RESOLVE | RESTORE
            "reason": reason,
            "target_ips": target_ips or [],
            "issued_at": time.strftime("%H:%M:%S"),
        }
        dev["command_queue"].append(cmd)

        if action == "ISOLATE":
            dev["isolated"] = True
            dev["status"] = "isolated"
            dev["enforcement_state"] = "ISOLATE_QUEUED"
            who = "AUTO-DEFENSE" if automatic else "OPERATOR"
            self._add_event(
                dev["device_id"],
                f"{who}: Queued ISOLATE command for {dev['label']} ({reason}).",
                "warning",
            )
            if automatic and notify:
                self._push_notification(
                    title=f"Autonomous Defense: {dev['label']} Quarantined",
                    message=(
                        f"AI Defense issued ISOLATE directive to agent on {dev['hostname']} ({dev['ip']}). "
                        "Host quarantine & outbound block activated."
                    ),
                    severity="warning",
                    device_id=dev["device_id"],
                    action="resolve_real",
                )
        elif action in ("RESOLVE", "RESTORE"):
            dev["isolated"] = False
            dev["status"] = "safe"
            dev["risk_score"] = 6
            dev["reasons"] = []
            dev["enforcement_state"] = f"{action}_QUEUED"
            self._add_event(
                dev["device_id"],
                f"Issued {action} command to agent on {dev['label']}.",
                "success",
            )

    def trigger_manual_action(self, device_id: str, action: str) -> Dict[str, Any]:
        with self._lock:
            dev = self.devices.get(device_id)
            if not dev:
                return self.get_state()
            action = action.upper()
            if action not in ("ISOLATE", "RESOLVE", "RESTORE"):
                return self.get_state()
            self._queue_defense_action(
                dev,
                action=action,
                reason=f"Operator triggered {action} from Command Center",
                target_ips=dev.get("remote_ips", []),
                automatic=False,
            )
            return self.get_state()

    def record_ack(self, dev: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            action = str(payload.get("action", "UNKNOWN"))
            result = str(payload.get("result", "APPLIED"))
            detail = str(payload.get("detail", ""))
            dev["enforcement_state"] = f"{action}:{result}"
            self._add_event(
                dev["device_id"],
                f"AGENT ACK [{dev['label']}]: {action} -> {result}. {detail}",
                "success" if action in ("RESOLVE", "RESTORE") else "warning",
            )
            if action == "RESOLVE":
                self._push_notification(
                    title=f"Real Host Remediated: {dev['label']}",
                    message=f"Agent confirmed {result}: {detail}",
                    severity="success",
                    device_id=dev["device_id"],
                    action="done",
                )
            return {"ok": True, "enforcement_state": dev["enforcement_state"]}

    def check_hub_clearance(self, device_id: str, token: str) -> Tuple[bool, Optional[Dict[str, Any]], str, str]:
        """
        Zero-Trust Security Gate for Project Hub file push/pull operations.
        Returns (allowed, device_dict_or_none, code, detail_message).
        """
        with self._lock:
            dev = self.devices.get((device_id or "").strip())
            if not dev or not hmac.compare_digest(dev["token"], (token or "").strip()):
                return False, None, "UNAUTHORIZED", "Invalid Device ID or Agent Token."

            now = time.time()
            is_online = dev["last_seen"] is not None and (now - dev["last_seen"]) <= 15.0
            dev["online"] = is_online

            if dev["isolated"]:
                return False, dev, "QUARANTINED", f"{dev['label']} is ISOLATED by AI Defense — Project Hub access blocked."
            if dev["status"] == "compromised":
                return False, dev, "COMPROMISED", f"{dev['label']} is flagged COMPROMISED (Risk {dev['risk_score']}/100) — Hub access denied."
            if dev["status"] == "suspicious":
                return False, dev, "SUSPICIOUS", f"{dev['label']} is flagged SUSPICIOUS (Risk {dev['risk_score']}/100) — Hub access paused."
            if not is_online:
                return False, dev, "AGENT_OFFLINE", f"Agent on {dev['label']} is offline. Keep doomsday_agent.py running to verify device health."

            return True, dev, "CLEARED", f"{dev['label']} verified ONLINE & SAFE (Risk {dev['risk_score']}/100)."

    def record_hub_demand(
        self,
        device_id: str,
        action: str = "PULL",
        bytes_count: int = 0,
        force_spike: bool = False,
    ) -> Dict[str, Any]:
        """Track Project Hub file demand rate per real device; isolate if abnormal exfiltration spike occurs."""
        with self._lock:
            dev = self.devices.get(device_id)
            if not dev:
                return {"triggered": False}

            now = time.time()
            win = [ts for ts in self.hub_demand_windows.get(device_id, []) if (now - ts) <= 15.0]
            win.append(now)
            self.hub_demand_windows[device_id] = win

            # >= 6 Hub pulls in 15s OR explicit bulk-pull anomaly test triggers Isolation Forest spike
            if force_spike or (action == "PULL" and len(win) >= 6):
                tel = dict(dev["telemetry"])
                tel["file_req_per_min"] = 490.0
                tel["outbound_mbps"] = max(float(tel.get("outbound_mbps", 0.0)), 84.5)
                tel["external_threat"] = 1
                dev["telemetry"] = tel

                score, _, reasons, contributions = self.ml.score_telemetry(tel)
                dev["risk_score"] = max(score, 93)
                dev["status"] = "compromised"
                dev["reasons"] = reasons + [
                    f"Abnormal Project Hub bulk file demand ({len(win)} requests in 15s)"
                ]
                dev["contributions"] = contributions

                self._add_event(
                    device_id,
                    f"HUB SECURITY ALERT: {dev['label']} demanded excessive project files ({len(win)} pulls/15s) — Risk {dev['risk_score']}/100!",
                    "critical",
                )
                auto_now = bool(self.auto_defend and dev["auto_isolate"])
                if auto_now:
                    self._queue_defense_action(
                        dev,
                        action="ISOLATE",
                        reason="Abnormal Project Hub bulk file demand / suspected exfiltration",
                        target_ips=dev.get("remote_ips", []),
                        automatic=True,
                        notify=False,
                    )
                self._push_notification(
                    title=(
                        f"PROJECT HUB LOCK & AUTO-ISOLATED: {dev['label']}"
                        if auto_now
                        else f"PROJECT HUB LOCK: {dev['label']} Flagged"
                    ),
                    message=(
                        f"{dev['label']} triggered abnormal Project Hub file demand ({dev['risk_score']}/100). "
                        + (
                            "AI Defense simultaneously blocked Hub access and queued host ISOLATE."
                            if auto_now
                            else "Device access to shared project files is being blocked."
                        )
                    ),
                    severity="critical",
                    device_id=device_id,
                    action="auto_defended" if auto_now else "isolate_real",
                )
                return {"triggered": True, "risk_score": dev["risk_score"], "isolated": dev["isolated"]}
            return {"triggered": False}

    def flag_malicious_upload(self, device_id: str, filename: str, reason: str) -> None:
        with self._lock:
            dev = self.devices.get(device_id)
            if not dev:
                return
            dev["risk_score"] = max(dev["risk_score"], 78)
            dev["status"] = "suspicious" if not dev["isolated"] else "isolated"
            if reason not in dev["reasons"]:
                dev["reasons"].append(f"Unsafe upload blocked ({filename}): {reason}")
            self._add_event(
                device_id,
                f"UPLOAD QUARANTINED [{dev['label']}]: '{filename}' blocked ({reason}).",
                "critical",
            )
            self._push_notification(
                title=f"Unsafe File Blocked from {dev['label']}",
                message=f"Upload '{filename}' was quarantined before teammates could pull it: {reason}",
                severity="critical",
                device_id=device_id,
                action="isolate_real",
            )

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            device_list: List[Dict[str, Any]] = []
            for dev in self.devices.values():
                # Mark offline if no heartbeat in last 15s
                is_online = dev["last_seen"] is not None and (now - dev["last_seen"]) <= 15.0
                dev["online"] = is_online
                # Omit private signing secret from UI state payload
                safe_view = {k: v for k, v in dev.items() if k not in ("secret", "token")}
                safe_view["token_hint"] = f"{dev['token'][:11]}..."
                device_list.append(safe_view)

            total = len(device_list)
            online = sum(1 for d in device_list if d["online"])
            suspicious = sum(1 for d in device_list if d["status"] == "suspicious")
            compromised = sum(1 for d in device_list if d["status"] == "compromised")
            isolated = sum(1 for d in device_list if d["isolated"])

            return {
                "timestamp": time.strftime("%H:%M:%S"),
                "auto_defend": self.auto_defend,
                "stats": {
                    "enrolled": total,
                    "online": online,
                    "suspicious": suspicious,
                    "compromised": compromised,
                    "isolated": isolated,
                    "model_metrics": self.ml.validation_metrics,
                },
                "devices": device_list,
                "events": self.events,
                "notifications": self.notifications,
            }
