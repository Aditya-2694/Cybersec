"""
Project Doomsday Web Server (Python standard library ThreadingHTTPServer).
Serves the live dashboard UI and REST API for network simulation, AI detection,
node isolation, security containment reporting, and device remediation.
"""

import json
import mimetypes
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from network_sim import NetworkSimulator

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

SIM = NetworkSimulator()


def _sim_loop() -> None:
    while True:
        time.sleep(1.0)
        try:
            SIM.tick()
        except Exception:
            pass


class DoomsdayHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        # Keep console clean except errors
        pass

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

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

        with open(full_path, "rb") as f:
            data = f.read()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/state":
            self._send_json(SIM.get_state())
        elif path == "/api/report":
            self._send_json(SIM.get_security_report())
        else:
            self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/simulate/attack":
            scenario = body.get("scenario", "exfiltration")
            self._send_json(SIM.trigger_attack(scenario))
        elif path == "/api/simulate/random-attack":
            self._send_json(SIM.trigger_random_attack())
        elif path == "/api/isolate":
            node_id = body.get("node_id", "device-4")
            self._send_json(SIM.isolate_node(node_id))
        elif path == "/api/restore":
            node_id = body.get("node_id", "device-4")
            self._send_json(SIM.restore_node(node_id))
        elif path == "/api/resolve":
            node_id = body.get("node_id", "device-4")
            self._send_json(SIM.resolve_node(node_id))
        elif path == "/api/reset":
            self._send_json(SIM.reset_simulation())
        elif path == "/api/auto-isolate":
            enabled = body.get("enabled", True)
            self._send_json(SIM.set_auto_isolate(enabled))
        else:
            self._send_json({"error": "Unknown endpoint"}, status=404)


def run(host: str = "127.0.0.1", port: int = 8050) -> None:
    t = threading.Thread(target=_sim_loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer((host, port), DoomsdayHandler)
    print(f"Project Doomsday running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
