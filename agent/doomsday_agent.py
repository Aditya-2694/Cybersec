#!/usr/bin/env python3
"""
Project Doomsday — Lightweight Authorized Host Monitoring & Defense Agent.
Zero external dependencies (Python 3 standard library only).

Workflow:
1. Run on an authorized computer with its issued device_id, Bearer token, and HMAC secret.
2. Collects real host security telemetry (CPU/RAM, network byte rates, established external
   sockets, active connection churn, and readable failed auth attempts).
3. Signs payloads with HMAC-SHA256 + timestamp and sends securely to the Central Server.
4. Receives signed AI Defense commands (ISOLATE / RESOLVE / RESTORE) from the server.
5. Enforces quarantine state (and optional OS firewall blocking with --enforce-firewall)
   and reports execution acknowledgments back to the Central Server.
"""

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


AGENT_VERSION = "1.2.0"
FIREWALL_RULE_PREFIX = "Doomsday_Block_"


def _is_private_or_loopback(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified
    except ValueError:
        return True


def _get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


def _run_cmd(args: List[str], timeout: float = 3.0) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except Exception as exc:
        return 1, str(exc)


class HostTelemetryCollector:
    """Collects cross-platform OS security and network telemetry without third-party packages."""

    def __init__(self, server_host: str) -> None:
        self.system = platform.system().lower()
        self.server_host = server_host
        self.prev_bytes: Optional[Tuple[int, int, float]] = None
        self.prev_conns: Optional[int] = None

    def _read_net_bytes(self) -> Tuple[int, int]:
        if "windows" in self.system:
            rc, out = _run_cmd(["netstat", "-e"], timeout=2.5)
            if rc == 0:
                for line in out.splitlines():
                    if line.strip().lower().startswith("bytes"):
                        nums = re.findall(r"\d+", line)
                        if len(nums) >= 2:
                            return int(nums[0]), int(nums[1])  # received, sent
        elif "linux" in self.system and os.path.isfile("/proc/net/dev"):
            rx_total = 0
            tx_total = 0
            with open("/proc/net/dev", "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[2:]:
                    if ":" not in line:
                        continue
                    iface, data = line.split(":", 1)
                    if iface.strip() == "lo":
                        continue
                    cols = data.split()
                    if len(cols) >= 9:
                        rx_total += int(cols[0])
                        tx_total += int(cols[8])
            return rx_total, tx_total
        elif "darwin" in self.system:
            rc, out = _run_cmd(["netstat", "-ib"], timeout=2.5)
            if rc == 0:
                rx_total = tx_total = 0
                for line in out.splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 10 and cols[0] != "lo0" and cols[6].isdigit() and cols[9].isdigit():
                        rx_total += int(cols[6])
                        tx_total += int(cols[9])
                return rx_total, tx_total
        return 0, 0

    def _read_connections(self) -> Tuple[int, List[str]]:
        remote_ips: List[str] = []
        established = 0
        rc, out = _run_cmd(["netstat", "-an"], timeout=3.0)
        if rc == 0:
            for line in out.splitlines():
                upper = line.upper()
                if "ESTABLISHED" not in upper:
                    continue
                established += 1
                parts = line.split()
                for token in parts:
                    # Match IPv4:port
                    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$", token)
                    if m:
                        ip = m.group(1)
                        # Skip local address (first ip token) vs remote address
                        if token == parts[1]:
                            continue
                        if not _is_private_or_loopback(ip) and ip != self.server_host:
                            if ip not in remote_ips:
                                remote_ips.append(ip)
        return established, remote_ips

    def _read_cpu_ram(self) -> Tuple[float, float]:
        cpu = 0.0
        ram = 0.0
        if "windows" in self.system:
            ps_cmd = (
                "$c=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average;"
                "$o=Get-CimInstance Win32_OperatingSystem;"
                "$r=[math]::Round((($o.TotalVisibleMemorySize-$o.FreePhysicalMemory)/$o.TotalVisibleMemorySize)*100,1);"
                "Write-Output \"$c,$r\""
            )
            rc, out = _run_cmd(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=4.0)
            if rc == 0 and "," in out:
                try:
                    c_s, r_s = out.strip().splitlines()[-1].split(",", 1)
                    cpu = float(c_s or 0.0)
                    ram = float(r_s or 0.0)
                except Exception:
                    pass
        elif "linux" in self.system:
            if os.path.isfile("/proc/loadavg"):
                try:
                    load1 = float(open("/proc/loadavg", encoding="utf-8").read().split()[0])
                    cpu = min(100.0, round(load1 * 25.0, 1))
                except Exception:
                    pass
            if os.path.isfile("/proc/meminfo"):
                try:
                    mem = {}
                    for line in open("/proc/meminfo", encoding="utf-8"):
                        k, v = line.split(":", 1)
                        mem[k.strip()] = int(v.strip().split()[0])
                    total = mem.get("MemTotal", 1)
                    avail = mem.get("MemAvailable", mem.get("MemFree", 0))
                    ram = round(((total - avail) / max(total, 1)) * 100.0, 1)
                except Exception:
                    pass
        return cpu, ram

    def _read_failed_logins(self) -> int:
        if "windows" in self.system:
            rc, out = _run_cmd(
                ["wevtutil", "qe", "Security", '/q:*[System[(EventID=4625)]]', "/c:5", "/f:text"],
                timeout=2.5,
            )
            if rc == 0:
                return out.count("Event ID:")
        elif "linux" in self.system and os.path.isfile("/var/log/auth.log"):
            try:
                with open("/var/log/auth.log", "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()[-100:]
                return sum(1 for ln in lines if "Failed password" in ln)
            except PermissionError:
                return 0
        return 0

    def sample(self, interval_sec: float) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        now = time.time()
        rx, tx = self._read_net_bytes()
        outbound_mbps = 0.2
        inbound_mbps = 0.2

        if self.prev_bytes is not None and (rx > 0 or tx > 0):
            prx, ptx, pts = self.prev_bytes
            dt = max(now - pts, 0.5)
            d_tx = max(0, tx - ptx)
            d_rx = max(0, rx - prx)
            outbound_mbps = round((d_tx / (1024 * 1024)) / dt, 2)
            inbound_mbps = round((d_rx / (1024 * 1024)) / dt, 2)

        self.prev_bytes = (rx, tx, now)
        established, remote_ips = self._read_connections()
        conn_delta = 0 if self.prev_conns is None else abs(established - self.prev_conns)
        self.prev_conns = established

        # Compute normal socket churn/activity rate per minute without first-sample spike
        est_req_min = round(
            max(4.0, min(45.0, 10.0 + conn_delta * (60.0 / max(interval_sec, 1.0)) * 0.25)),
            1,
        )
        cpu_pct, ram_pct = self._read_cpu_ram()
        failed_logins = self._read_failed_logins()

        host_info = {
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}",
            "ip": _get_local_ip(),
            "agent_version": AGENT_VERSION,
            "cpu_pct": cpu_pct,
            "ram_pct": ram_pct,
            "remote_ips": remote_ips,
        }
        telemetry = {
            "file_req_per_min": est_req_min,
            "outbound_mbps": outbound_mbps,
            "inbound_mbps": inbound_mbps,
            "failed_logins": failed_logins,
            "external_connections": len(remote_ips),
            "external_threat": 0,
            "latency_ms": 11.5,
        }
        return host_info, telemetry


class DefenseEnforcer:
    """Applies autonomous quarantine & optional OS firewall rules when directed by Central AI."""

    def __init__(self, device_id: str, enforce_firewall: bool = False) -> None:
        self.device_id = device_id
        self.enforce_firewall = enforce_firewall
        self.system = platform.system().lower()
        self.quarantined = False
        self.lock_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), f".quarantine_{device_id}.json")
        self.applied_rules: List[str] = []

    def execute(self, command: Dict[str, Any]) -> Tuple[str, str]:
        action = str(command.get("action", "")).upper()
        target_ips = [ip for ip in command.get("target_ips", []) if not _is_private_or_loopback(ip)]

        if action == "ISOLATE":
            self.quarantined = True
            with open(self.lock_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "device_id": self.device_id,
                        "quarantined": True,
                        "reason": command.get("reason", ""),
                        "blocked_ips": target_ips,
                        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    },
                    f,
                    indent=2,
                )

            if self.enforce_firewall and target_ips:
                blocked_count = 0
                for idx, ip in enumerate(target_ips[:8]):
                    rule_name = f"{FIREWALL_RULE_PREFIX}{self.device_id}_{idx}"
                    if "windows" in self.system:
                        rc, _ = _run_cmd(
                            [
                                "netsh", "advfirewall", "firewall", "add", "rule",
                                f"name={rule_name}", "dir=out", "action=block", f"remoteip={ip}",
                            ]
                        )
                        if rc == 0:
                            self.applied_rules.append(rule_name)
                            blocked_count += 1
                    elif "linux" in self.system:
                        rc, _ = _run_cmd(["iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"])
                        if rc == 0:
                            self.applied_rules.append(ip)
                            blocked_count += 1
                if blocked_count:
                    return "ENFORCED_FIREWALL", f"Quarantine lock created + {blocked_count} OS firewall outbound block rule(s) applied"
                return "QUARANTINED_SAFE_MODE", "Quarantine lock created (OS firewall modification requires elevated permissions)"

            return "QUARANTINED_SAFE_MODE", f"Host placed in local quarantine ({os.path.basename(self.lock_file)}); managed hub access suspended"

        if action in ("RESOLVE", "RESTORE"):
            self.quarantined = False
            if os.path.isfile(self.lock_file):
                try:
                    os.remove(self.lock_file)
                except OSError:
                    pass

            removed = 0
            if self.enforce_firewall and self.applied_rules:
                for rule in list(self.applied_rules):
                    if "windows" in self.system:
                        rc, _ = _run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"])
                        if rc == 0:
                            removed += 1
                    elif "linux" in self.system:
                        rc, _ = _run_cmd(["iptables", "-D", "OUTPUT", "-d", rule, "-j", "DROP"])
                        if rc == 0:
                            removed += 1
                self.applied_rules.clear()

            detail = "Quarantine cleared and host access restored"
            if removed:
                detail += f" ({removed} firewall rule(s) removed)"
            return "RESTORED", detail

        return "IGNORED", f"Unsupported action '{action}'"


def _sign_bytes(secret: str, raw: bytes, ts: str) -> str:
    msg = f"{ts}.".encode("utf-8") + raw
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _post_signed(url: str, token: str, secret: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    raw = json.dumps(payload).encode("utf-8")
    ts = str(time.time())
    sig = _sign_bytes(secret, raw, ts)
    req = urllib.request.Request(
        url,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"ProjectDoomsday-Agent/{AGENT_VERSION}",
            "ngrok-skip-browser-warning": "1",
            "Authorization": f"Bearer {token}",
            "X-Doomsday-Timestamp": ts,
            "X-Doomsday-Signature": f"sha256={sig}",
        },
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _sync_project_folder(
    server_base: str,
    device_id: str,
    token: str,
    repo: str,
    sync_dir: str,
    pushed_hashes: Dict[str, str],
) -> None:
    """Two-way Zero-Trust folder sync with the Project Hub when device is cleared & safe."""
    os.makedirs(sync_dir, exist_ok=True)
    req = urllib.request.Request(
        f"{server_base}/api/hub/state",
        headers={"User-Agent": f"ProjectDoomsday-Agent/{AGENT_VERSION}", "ngrok-skip-browser-warning": "1"},
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        hub_state = json.loads(resp.read().decode("utf-8"))

    repos = {r["name"]: r for r in hub_state.get("repos", [])}
    repo_obj = repos.get(repo)
    remote_files = {f["filename"]: f for f in (repo_obj.get("files", []) if repo_obj else [])}

    # 1. Push local new/updated files
    for fname in os.listdir(sync_dir):
        if fname.startswith("."):
            continue
        fpath = os.path.join(sync_dir, fname)
        if not os.path.isfile(fpath) or os.path.getsize(fpath) > 5 * 1024 * 1024:
            continue
        with open(fpath, "rb") as f:
            raw = f.read()
        sha = hashlib.sha256(raw).hexdigest()
        remote = remote_files.get(fname)
        if (not remote or remote["sha256"] != sha) and pushed_hashes.get(fname) != sha:
            payload = json.dumps(
                {
                    "device_id": device_id,
                    "token": token,
                    "repo": repo,
                    "filename": fname,
                    "commit_message": f"Agent sync from {socket.gethostname()}",
                    "content_b64": base64.b64encode(raw).decode("ascii"),
                }
            ).encode("utf-8")
            push_req = urllib.request.Request(
                f"{server_base}/api/hub/push",
                data=payload,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": f"ProjectDoomsday-Agent/{AGENT_VERSION}",
                    "ngrok-skip-browser-warning": "1",
                },
            )
            try:
                with urllib.request.urlopen(push_req, timeout=10) as pr:
                    pr_data = json.loads(pr.read().decode("utf-8"))
                    if pr_data.get("ok"):
                        pushed_hashes[fname] = sha
                        print(f"  [HUB SYNC] Pushed '{fname}' to {repo}", flush=True)
            except urllib.error.HTTPError as he:
                print(f"  [HUB SYNC BLOCKED] Push '{fname}' rejected ({he.code})", flush=True)

    # 2. Pull remote files that are missing or updated locally
    for fname, rmeta in remote_files.items():
        fpath = os.path.join(sync_dir, fname)
        local_sha = ""
        if os.path.isfile(fpath):
            with open(fpath, "rb") as f:
                local_sha = hashlib.sha256(f.read()).hexdigest()
        if local_sha != rmeta["sha256"] and pushed_hashes.get(fname) != rmeta["sha256"]:
            pull_payload = json.dumps(
                {"device_id": device_id, "token": token, "repo": repo, "filename": fname}
            ).encode("utf-8")
            pull_req = urllib.request.Request(
                f"{server_base}/api/hub/pull",
                data=pull_payload,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": f"ProjectDoomsday-Agent/{AGENT_VERSION}",
                    "ngrok-skip-browser-warning": "1",
                },
            )
            try:
                with urllib.request.urlopen(pull_req, timeout=10) as p_resp:
                    p_data = json.loads(p_resp.read().decode("utf-8"))
                    if p_data.get("ok") and "content_b64" in p_data:
                        raw_dl = base64.b64decode(p_data["content_b64"])
                        with open(fpath, "wb") as out_f:
                            out_f.write(raw_dl)
                        pushed_hashes[fname] = rmeta["sha256"]
                        print(f"  [HUB SYNC] Pulled '{fname}' v{p_data.get('version')} from {repo}", flush=True)
            except urllib.error.HTTPError as he:
                print(f"  [HUB SYNC BLOCKED] Pull '{fname}' rejected ({he.code})", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Project Doomsday Authorized Host Agent")
    parser.add_argument("--server", required=True, help="Central server URL, e.g. http://127.0.0.1:8050")
    parser.add_argument("--device-id", required=True, help="Enrolled device ID from dashboard")
    parser.add_argument("--token", required=True, help="Issued Bearer token")
    parser.add_argument("--secret", required=True, help="Issued HMAC-SHA256 signing secret")
    parser.add_argument("--interval", type=float, default=2.5, help="Telemetry interval in seconds (default 2.5)")
    parser.add_argument("--enforce-firewall", action="store_true", help="Apply real OS firewall blocks on ISOLATE (requires admin/root)")
    parser.add_argument("--test-anomaly", action="store_true", help="Authorized test mode: emit a simulated outbound/file-demand anomaly until resolved")
    parser.add_argument("--sync-dir", default="", help="Optional local project folder to sync with Project Hub when host is safe")
    parser.add_argument("--repo", default="project-alpha", help="Project Hub repository name (default: project-alpha)")
    args = parser.parse_args()

    server_base = args.server.rstrip("/")
    server_host = urllib.request.urlparse(server_base).hostname or "127.0.0.1"
    collector = HostTelemetryCollector(server_host=server_host)
    enforcer = DefenseEnforcer(device_id=args.device_id, enforce_firewall=args.enforce_firewall)

    anomaly_active = args.test_anomaly
    pushed_hashes: Dict[str, str] = {}
    print(f"[Project Doomsday Agent v{AGENT_VERSION}] Starting on {socket.gethostname()} ({_get_local_ip()})", flush=True)
    print(f"  -> Central Server : {server_base}", flush=True)
    print(f"  -> Device ID      : {args.device_id}", flush=True)
    print(f"  -> Defense Mode   : {'OS Firewall Enforcement' if args.enforce_firewall else 'Safe Host Quarantine'}", flush=True)
    if args.sync_dir:
        print(f"  -> Project Sync   : {os.path.abspath(args.sync_dir)} <-> repo '{args.repo}'", flush=True)
    if anomaly_active:
        print("  -> [TEST ANOMALY] : Enabled until server issues RESOLVE/RESTORE", flush=True)

    try:
        while True:
            host_info, telemetry = collector.sample(args.interval)

            if enforcer.quarantined:
                # Quarantined host drops managed file/outbound activity
                telemetry["file_req_per_min"] = 0.0
                telemetry["outbound_mbps"] = 0.0
                telemetry["inbound_mbps"] = 0.0
                telemetry["external_connections"] = 0
                telemetry["external_threat"] = 0
            elif anomaly_active:
                telemetry["file_req_per_min"] = 442.0
                telemetry["outbound_mbps"] = 78.6
                telemetry["failed_logins"] = 9
                telemetry["external_connections"] = max(telemetry["external_connections"], 3)
                telemetry["external_threat"] = 1
                if "185.220.101.42" not in host_info["remote_ips"]:
                    host_info["remote_ips"].append("185.220.101.42")

            try:
                res = _post_signed(
                    f"{server_base}/api/real/telemetry",
                    args.token,
                    args.secret,
                    {"host": host_info, "telemetry": telemetry},
                )
                print(
                    f"[{time.strftime('%H:%M:%S')}] Sent telemetry | "
                    f"CPU {host_info['cpu_pct']}% | Out {telemetry['outbound_mbps']} MB/s | "
                    f"ExtConns {telemetry['external_connections']} -> AI Risk {res.get('risk_score')}/100 ({res.get('status')})",
                    flush=True,
                )

                # Verify and execute signed defense commands returned by Central Server
                cmds = res.get("commands") or []
                if cmds:
                    cmd_ts = str(res.get("command_timestamp", ""))
                    cmd_sig = str(res.get("command_signature", "")).replace("sha256=", "")
                    expected = _sign_bytes(args.secret, json.dumps(cmds, sort_keys=True).encode("utf-8"), cmd_ts)
                    if not hmac.compare_digest(expected, cmd_sig):
                        print("  [SECURITY WARNING] Rejected unsigned/tampered command from server!")
                    else:
                        for cmd in cmds:
                            act = cmd.get("action")
                            print(f"  [DEFENSE DIRECTIVE] Executing {act}: {cmd.get('reason')}")
                            result, detail = enforcer.execute(cmd)
                            if act in ("RESOLVE", "RESTORE"):
                                anomaly_active = False
                            _post_signed(
                                f"{server_base}/api/real/ack",
                                args.token,
                                args.secret,
                                {
                                    "command_id": cmd.get("command_id"),
                                    "action": act,
                                    "result": result,
                                    "detail": detail,
                                },
                            )
                            print(f"  [ACK SENT] {act} -> {result} ({detail})", flush=True)

                if args.sync_dir and not enforcer.quarantined and res.get("status") == "safe":
                    try:
                        _sync_project_folder(server_base, args.device_id, args.token, args.repo, args.sync_dir, pushed_hashes)
                    except Exception as sync_exc:
                        print(f"  [HUB SYNC WARN] {sync_exc}", flush=True)
                elif args.sync_dir and enforcer.quarantined:
                    print("  [HUB SYNC PAUSED] Device quarantined — Project Hub sync locked", flush=True)

            except urllib.error.HTTPError as he:
                print(f"[{time.strftime('%H:%M:%S')}] Server rejected telemetry ({he.code}): {he.read().decode('utf-8', 'ignore')}")
            except Exception as exc:
                print(f"[{time.strftime('%H:%M:%S')}] Connection error: {exc}")

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[Project Doomsday Agent] Stopped by user.")


if __name__ == "__main__":
    main()
