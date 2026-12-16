"""
Project Doomsday Web Server (Python standard library ThreadingHTTPServer).
Serves:
- Section 1: Simulated Network Defense API (/api/*)
- Section 2: Real Authorized Devices Ingestion & Autonomous Defense API (/api/real/*)
- Section 3: Zero-Trust GitHub-Style Project Hub API (/api/hub/*)
- Dashboard Static Frontend (static/)
"""

import base64
import json
import mimetypes
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ml_engine import IsolationForestModel
from network_sim import NetworkSimulator
from project_hub import ProjectHubManager
from real_monitor import RealDeviceManager

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
AGENT_PATH = os.path.join(BASE_DIR, "agent", "doomsday_agent.py")
DATA_DIR = os.path.join(BASE_DIR, "data")

SIM = NetworkSimulator()
REAL_MGR = RealDeviceManager(
    ml_model=IsolationForestModel(n_trees=45, sample_size=64, seed=42, profile="real_host"),
    data_dir=DATA_DIR,
)
HUB = ProjectHubManager(REAL_MGR, data_dir=DATA_DIR)


def _sim_loop() -> None:
    while True:
        time.sleep(1.0)
        try:
            SIM.tick()
        except Exception:
            pass


class DoomsdayHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Doomsday-Timestamp, X-Doomsday-Signature",
        )
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_raw_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "index.html"
        rel_path = rel_path.lstrip("/")
        full_path = os.path.normpath(os.path.join(STATIC_DIR, rel_path))
        if not full_path.startswith(os.path.normpath(STATIC_DIR)) or not os.path.isfile(full_path):
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return

        ctype, _ = mimetypes.guess_type(full_path)
        if full_path.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif full_path.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif full_path.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif full_path.endswith(".py"):
            ctype = "text/x-python; charset=utf-8"

        with open(full_path, "rb") as f:
            data = f.read()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/state":
            self._send_json(SIM.get_state())
        elif path == "/api/report":
            self._send_json(SIM.get_security_report())
        elif path == "/api/real/state":
            self._send_json(REAL_MGR.get_state())
        elif path == "/api/hub/state":
            self._send_json(HUB.get_state())
        elif path == "/api/hub/download":
            device_id = (qs.get("device_id") or [""])[0]
            token = (qs.get("token") or [""])[0]
            repo = (qs.get("repo") or ["project-alpha"])[0]
            filename = (qs.get("file") or [""])[0]
            ver_str = (qs.get("version") or [""])[0]
            version = int(ver_str) if ver_str.isdigit() else None

            code, meta, data = HUB.pull_file(device_id, token, repo, filename, version)
            if code != 200 or data is None:
                self._send_json(meta, status=code)
                return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{meta["filename"]}"')
            self.send_header("X-Doomsday-SHA256", meta["sha256"])
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(data)
        elif path == "/api/real/download-agent":
            if not os.path.isfile(AGENT_PATH):
                self.send_error(HTTPStatus.NOT_FOUND, "Agent file not found")
                return
            with open(AGENT_PATH, "rb") as f:
                data = f.read()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/x-python; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="doomsday_agent.py"')
            self.send_header("Content-Length", str(len(data)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(data)
        else:
            self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        raw_body = self._read_raw_body()
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            body = {}

        # Simulated Network routes
        if path == "/api/simulate/attack":
            self._send_json(SIM.trigger_attack(body.get("scenario", "exfiltration")))
        elif path == "/api/simulate/random-attack":
            self._send_json(SIM.trigger_random_attack())
        elif path == "/api/isolate":
            self._send_json(SIM.isolate_node(body.get("node_id", "device-4")))
        elif path == "/api/restore":
            self._send_json(SIM.restore_node(body.get("node_id", "device-4")))
        elif path == "/api/resolve":
            self._send_json(SIM.resolve_node(body.get("node_id", "device-4")))
        elif path == "/api/reset":
            self._send_json(SIM.reset_simulation())
        elif path == "/api/auto-isolate":
            self._send_json(SIM.set_auto_isolate(body.get("enabled", True)))

        # Real Authorized Devices routes
        elif path == "/api/real/enroll":
            host_header = self.headers.get("Host", "127.0.0.1:8050")
            default_srv = f"http://{host_header}"
            res = REAL_MGR.enroll_device(
                name=body.get("name", ""),
                role=body.get("role", "Workstation"),
                auto_isolate=body.get("auto_isolate", True),
                server_url=body.get("server_url", default_srv),
            )
            self._send_json(res)
        elif path == "/api/real/revoke":
            self._send_json(REAL_MGR.revoke_device(body.get("device_id", "")))
        elif path == "/api/real/auto-defend":
            self._send_json(REAL_MGR.set_auto_defend(body.get("enabled", True)))
        elif path == "/api/real/action":
            self._send_json(
                REAL_MGR.trigger_manual_action(
                    body.get("device_id", ""),
                    body.get("action", "ISOLATE"),
                )
            )
        elif path == "/api/real/telemetry":
            dev, err = REAL_MGR.verify_agent_request(
                self.headers.get("Authorization", ""),
                self.headers.get("X-Doomsday-Signature", ""),
                self.headers.get("X-Doomsday-Timestamp", ""),
                raw_body,
            )
            if not dev:
                self._send_json({"ok": False, "error": err}, status=401)
                return
            self._send_json(REAL_MGR.ingest_telemetry(dev, body))
        elif path == "/api/real/ack":
            dev, err = REAL_MGR.verify_agent_request(
                self.headers.get("Authorization", ""),
                self.headers.get("X-Doomsday-Signature", ""),
                self.headers.get("X-Doomsday-Timestamp", ""),
                raw_body,
            )
            if not dev:
                self._send_json({"ok": False, "error": err}, status=401)
                return
            self._send_json(REAL_MGR.record_ack(dev, body))

        # Project Hub (GitHub-style Zero-Trust Vault) routes
        elif path == "/api/hub/clearance":
            allowed, dev, code, msg = REAL_MGR.check_hub_clearance(
                body.get("device_id", ""),
                body.get("token", ""),
            )
            self._send_json(
                {
                    "ok": allowed,
                    "code": code,
                    "message": msg,
                    "device_label": dev["label"] if dev else None,
                    "risk_score": dev["risk_score"] if dev else None,
                    "status": dev["status"] if dev else None,
                },
                status=200 if allowed else (401 if code == "UNAUTHORIZED" else 403),
            )
        elif path == "/api/hub/repos":
            self._send_json(HUB.create_repo(body.get("name", ""), body.get("description", "")))
        elif path == "/api/hub/push":
            try:
                raw_bytes = base64.b64decode(body.get("content_b64", ""), validate=True)
            except Exception:
                self._send_json({"ok": False, "error": "Invalid base64 file content"}, status=400)
                return
            status_code, resp = HUB.push_file(
                device_id=body.get("device_id", ""),
                token=body.get("token", ""),
                repo=body.get("repo", "project-alpha"),
                filename=body.get("filename", ""),
                raw_bytes=raw_bytes,
                commit_message=body.get("commit_message", "Push from Project Hub"),
            )
            self._send_json(resp, status=status_code)
        elif path == "/api/hub/pull":
            status_code, meta, data = HUB.pull_file(
                device_id=body.get("device_id", ""),
                token=body.get("token", ""),
                repo=body.get("repo", "project-alpha"),
                filename=body.get("filename", ""),
                version=body.get("version"),
            )
            if status_code != 200 or data is None:
                self._send_json(meta, status=status_code)
                return
            meta["content_b64"] = base64.b64encode(data).decode("ascii")
            self._send_json(meta, status=200)
        elif path == "/api/hub/rollback":
            status_code, resp = HUB.rollback_file(
                device_id=body.get("device_id", ""),
                token=body.get("token", ""),
                repo=body.get("repo", "project-alpha"),
                filename=body.get("filename", ""),
                target_version=int(body.get("version", 1)),
            )
            self._send_json(resp, status=status_code)
        elif path == "/api/hub/test-bulk-pull":
            self._send_json(
                HUB.test_bulk_pull_anomaly(
                    device_id=body.get("device_id", ""),
                    repo=body.get("repo", "project-alpha"),
                )
            )
        else:
            self._send_json({"error": "Unknown endpoint"}, status=404)


def run(host: str = "0.0.0.0", port: int = 8050) -> None:
    port = int(os.environ.get("PORT", port))
    t = threading.Thread(target=_sim_loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer((host, port), DoomsdayHandler)
    print(f"Project Doomsday running at http://127.0.0.1:{port} (listening on {host}:{port})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
