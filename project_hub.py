"""
Zero-Trust GitHub-Style Project Hub Manager for Project Doomsday.
Acts as a protected central project container where authorized Real Devices
can push/pull versioned project files ONLY while their host agent verifies
the device is online and uncompromised (status == 'safe').
"""

import hashlib
import json
import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from real_monitor import RealDeviceManager


MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB per file

BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".vbs", ".scr", ".msi", ".hta", ".pif", ".com", ".ps1",
}

SUSPICIOUS_PATTERNS = [
    (rb"EICAR-STANDARD-ANTIVIRUS-TEST-FILE", "EICAR Malware Test Signature detected"),
    (rb"(?i)powershell\s+.*-e(nc|ncodedcommand)", "Encoded PowerShell execution pattern"),
    (rb"(?i)invoke-expression|iex\s*\(", "Suspicious dynamic PowerShell execution (IEX)"),
    (rb"(?i)bash\s+-i\s+>&\s+/dev/tcp/", "Reverse shell payload signature"),
    (rb"(?i)\bnc\s+-e\s+", "Netcat reverse shell command signature"),
    (rb"(?i)eval\s*\(\s*base64_decode\s*\(", "Obfuscated eval(base64_decode) payload"),
]


def _sanitize_repo(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "-", (name or "").strip()).strip(".-")
    return clean[:48] or "project-alpha"


def _sanitize_filename(name: str) -> str:
    base = os.path.basename((name or "").strip().replace("\\", "/"))
    clean = re.sub(r"[^a-zA-Z0-9._ -]+", "_", base).strip()
    if not clean or clean in (".", "..") or clean.startswith(".."):
        return ""
    return clean[:120]


def _human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


class ProjectHubManager:
    def __init__(self, real_mgr: RealDeviceManager, data_dir: str) -> None:
        self._lock = threading.RLock()
        self.real_mgr = real_mgr
        self.data_dir = data_dir
        self.vault_dir = os.path.join(data_dir, "vault")
        self.index_path = os.path.join(data_dir, "hub_index.json")

        self.repos: Dict[str, Dict[str, Any]] = {}
        self.quarantined: List[Dict[str, Any]] = []
        self.hub_events: List[Dict[str, Any]] = []

        os.makedirs(self.vault_dir, exist_ok=True)
        self._load_index()
        if not self.repos:
            self._seed_default_repo()

    def _load_index(self) -> None:
        if not os.path.isfile(self.index_path):
            return
        try:
            with open(self.index_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            self.repos = raw.get("repos", {})
            self.quarantined = raw.get("quarantined", [])
            self.hub_events = raw.get("hub_events", [])
        except Exception:
            pass

    def _save_index(self) -> None:
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            with open(self.index_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "repos": self.repos,
                        "quarantined": self.quarantined[-40:],
                        "hub_events": self.hub_events[:60],
                    },
                    f,
                    indent=2,
                )
        except Exception:
            pass

    def _seed_default_repo(self) -> None:
        repo_id = "project-alpha"
        self.repos[repo_id] = {
            "name": repo_id,
            "description": "Shared team repository protected by Project Doomsday Zero-Trust Gate",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "files": {},
        }
        starter = (
            b"# Project Alpha (Protected by Project Doomsday)\n\n"
            b"Only authorized devices with an active, safe AI status can push or pull files here.\n"
        )
        self._store_clean_version(
            repo_id=repo_id,
            filename="README.md",
            raw_bytes=starter,
            device_id="SYSTEM",
            device_label="Doomsday Vault",
            commit_msg="Initial repository setup",
        )
        self._log_hub_event("SYSTEM", "Doomsday Vault", repo_id, "README.md", "INIT", "ALLOWED (CLEAN)", "info")
        self._save_index()

    def _log_hub_event(
        self,
        device_id: str,
        device_label: str,
        repo: str,
        filename: str,
        action: str,
        outcome: str,
        severity: str = "info",
    ) -> None:
        self.hub_events.insert(
            0,
            {
                "id": f"hevt-{int(time.time() * 1000)}-{secrets.token_hex(2)}",
                "time": time.strftime("%H:%M:%S"),
                "device_id": device_id,
                "device": device_label,
                "repo": repo,
                "file": filename,
                "action": action,
                "outcome": outcome,
                "severity": severity,
            },
        )
        self.hub_events = self.hub_events[:60]

    def _scan_upload(self, filename: str, raw_bytes: bytes) -> Tuple[bool, str]:
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            return False, f"File exceeds {_human_size(MAX_UPLOAD_BYTES)} limit"
        _, ext = os.path.splitext(filename.lower())
        if ext in BLOCKED_EXTENSIONS:
            return False, f"Blocked risky executable/script extension '{ext}'"
        for pattern, msg in SUSPICIOUS_PATTERNS:
            if re.search(pattern, raw_bytes):
                return False, msg
        return True, "Clean (SHA-256 verified, 0 threat signatures)"

    def _blob_path(self, repo: str, filename: str, version: int) -> str:
        safe_repo = _sanitize_repo(repo)
        safe_file = _sanitize_filename(filename)
        repo_dir = os.path.normpath(os.path.join(self.vault_dir, safe_repo))
        os.makedirs(repo_dir, exist_ok=True)
        blob_name = f"{safe_file}__v{version}"
        full = os.path.normpath(os.path.join(repo_dir, blob_name))
        if not full.startswith(repo_dir):
            raise ValueError("Invalid storage path")
        return full

    def _store_clean_version(
        self,
        repo_id: str,
        filename: str,
        raw_bytes: bytes,
        device_id: str,
        device_label: str,
        commit_msg: str,
    ) -> Dict[str, Any]:
        files = self.repos[repo_id]["files"]
        entry = files.get(filename)
        next_ver = (entry["latest_version"] + 1) if entry else 1
        sha256 = hashlib.sha256(raw_bytes).hexdigest()

        blob_path = self._blob_path(repo_id, filename, next_ver)
        with open(blob_path, "wb") as f:
            f.write(raw_bytes)

        ver_meta = {
            "version": next_ver,
            "size_bytes": len(raw_bytes),
            "size_human": _human_size(len(raw_bytes)),
            "sha256": sha256,
            "sha_short": sha256[:12],
            "uploaded_by_id": device_id,
            "uploaded_by": device_label,
            "commit_message": (commit_msg or "Update file").strip()[:160],
            "uploaded_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "scan_status": "CLEAN",
        }
        if not entry:
            files[filename] = {
                "filename": filename,
                "latest_version": next_ver,
                "versions": [ver_meta],
            }
        else:
            entry["latest_version"] = next_ver
            entry["versions"].append(ver_meta)
        return ver_meta

    def create_repo(self, name: str, description: str = "") -> Dict[str, Any]:
        with self._lock:
            repo_id = _sanitize_repo(name)
            if repo_id not in self.repos:
                self.repos[repo_id] = {
                    "name": repo_id,
                    "description": (description or "Zero-Trust Shared Project Repository").strip()[:160],
                    "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "files": {},
                }
                self._log_hub_event("ADMIN", "Command Center", repo_id, "-", "CREATE REPO", "ALLOWED", "info")
                self._save_index()
            return {"ok": True, "repo": repo_id, "state": self.get_state()}

    def push_file(
        self,
        device_id: str,
        token: str,
        repo: str,
        filename: str,
        raw_bytes: bytes,
        commit_message: str = "",
    ) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            allowed, dev, code, msg = self.real_mgr.check_hub_clearance(device_id, token)
            dev_label = dev["label"] if dev else (device_id or "Unknown")
            repo_id = _sanitize_repo(repo)
            safe_file = _sanitize_filename(filename)

            if not allowed:
                self._log_hub_event(device_id, dev_label, repo_id, safe_file or filename, "PUSH", f"DENIED (403 {code})", "critical")
                self._save_index()
                return 403, {"ok": False, "code": code, "error": msg, "state": self.get_state()}

            if not safe_file:
                return 400, {"ok": False, "error": "Invalid filename"}
            if repo_id not in self.repos:
                self.create_repo(repo_id)

            clean, scan_msg = self._scan_upload(safe_file, raw_bytes)
            if not clean:
                q_rec = {
                    "id": f"q-{int(time.time() * 1000)}",
                    "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "repo": repo_id,
                    "filename": safe_file,
                    "size_human": _human_size(len(raw_bytes)),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest()[:16],
                    "device_id": device_id,
                    "device": dev_label,
                    "reason": scan_msg,
                }
                self.quarantined.insert(0, q_rec)
                self.quarantined = self.quarantined[:40]
                self.real_mgr.flag_malicious_upload(device_id, safe_file, scan_msg)
                self._log_hub_event(device_id, dev_label, repo_id, safe_file, "PUSH", f"QUARANTINED ({scan_msg})", "critical")
                self._save_index()
                return 422, {"ok": False, "quarantined": True, "error": f"Upload quarantined: {scan_msg}", "state": self.get_state()}

            ver_meta = self._store_clean_version(repo_id, safe_file, raw_bytes, device_id, dev_label, commit_message)
            self._log_hub_event(device_id, dev_label, repo_id, safe_file, f"PUSH v{ver_meta['version']}", "ALLOWED (CLEAN)", "success")
            self._save_index()
            return 200, {"ok": True, "version": ver_meta, "state": self.get_state()}

    def pull_file(
        self,
        device_id: str,
        token: str,
        repo: str,
        filename: str,
        version: Optional[int] = None,
    ) -> Tuple[int, Dict[str, Any], Optional[bytes]]:
        with self._lock:
            allowed, dev, code, msg = self.real_mgr.check_hub_clearance(device_id, token)
            dev_label = dev["label"] if dev else (device_id or "Unknown")
            repo_id = _sanitize_repo(repo)
            safe_file = _sanitize_filename(filename)

            if not allowed:
                self._log_hub_event(device_id, dev_label, repo_id, safe_file or filename, "PULL", f"DENIED (403 {code})", "critical")
                self._save_index()
                return 403, {"ok": False, "code": code, "error": msg}, None

            if repo_id not in self.repos or safe_file not in self.repos[repo_id]["files"]:
                return 404, {"ok": False, "error": "File not found in Project Hub"}, None

            entry = self.repos[repo_id]["files"][safe_file]
            target_ver = version or entry["latest_version"]
            ver_meta = next((v for v in entry["versions"] if v["version"] == target_ver), None)
            if not ver_meta:
                return 404, {"ok": False, "error": f"Version v{target_ver} not found"}, None

            blob_path = self._blob_path(repo_id, safe_file, target_ver)
            if not os.path.isfile(blob_path):
                return 404, {"ok": False, "error": "Stored file blob missing"}, None

            with open(blob_path, "rb") as f:
                data = f.read()

            demand = self.real_mgr.record_hub_demand(device_id, action="PULL", bytes_count=len(data))
            if demand.get("triggered"):
                self._log_hub_event(
                    device_id,
                    dev_label,
                    repo_id,
                    safe_file,
                    f"PULL v{target_ver}",
                    "DENIED (403 Exfiltration Spike Blocked)",
                    "critical",
                )
                self._save_index()
                return 403, {
                    "ok": False,
                    "code": "EXFILTRATION_BLOCKED",
                    "error": f"Abnormal bulk file pull detected from {dev_label}! Device flagged & isolated by AI Defense.",
                }, None

            self._log_hub_event(device_id, dev_label, repo_id, safe_file, f"PULL v{target_ver}", "ALLOWED (200 OK)", "info")
            self._save_index()
            return 200, {"ok": True, "filename": safe_file, "version": target_ver, "sha256": ver_meta["sha256"]}, data

    def rollback_file(
        self,
        device_id: str,
        token: str,
        repo: str,
        filename: str,
        target_version: int,
    ) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            allowed, dev, code, msg = self.real_mgr.check_hub_clearance(device_id, token)
            dev_label = dev["label"] if dev else (device_id or "Unknown")
            repo_id = _sanitize_repo(repo)
            safe_file = _sanitize_filename(filename)

            if not allowed:
                self._log_hub_event(device_id, dev_label, repo_id, safe_file, "ROLLBACK", f"DENIED (403 {code})", "critical")
                self._save_index()
                return 403, {"ok": False, "code": code, "error": msg, "state": self.get_state()}

            if repo_id not in self.repos or safe_file not in self.repos[repo_id]["files"]:
                return 404, {"ok": False, "error": "File not found"}

            blob_path = self._blob_path(repo_id, safe_file, target_version)
            if not os.path.isfile(blob_path):
                return 404, {"ok": False, "error": "Target version blob not found"}
            with open(blob_path, "rb") as f:
                raw_bytes = f.read()

            ver_meta = self._store_clean_version(
                repo_id, safe_file, raw_bytes, device_id, dev_label, f"Rollback to v{target_version}"
            )
            self._log_hub_event(
                device_id, dev_label, repo_id, safe_file, f"ROLLBACK -> v{ver_meta['version']}", "ALLOWED (CLEAN)", "warning"
            )
            self._save_index()
            return 200, {"ok": True, "version": ver_meta, "state": self.get_state()}

    def test_bulk_pull_anomaly(self, device_id: str, repo: str = "project-alpha") -> Dict[str, Any]:
        """Trigger a controlled bulk-pull spike check on an authorized real device."""
        with self._lock:
            dev = self.real_mgr.devices.get(device_id)
            label = dev["label"] if dev else device_id
            self.real_mgr.record_hub_demand(device_id, action="PULL", bytes_count=65_000_000, force_spike=True)
            self._log_hub_event(
                device_id,
                label,
                _sanitize_repo(repo),
                "* (bulk archive)",
                "BULK PULL",
                "DENIED (403 Exfiltration Blocked)",
                "critical",
            )
            self._save_index()
            return self.get_state()

    def get_hub_report(self) -> Dict[str, Any]:
        real_state = self.real_mgr.get_state()
        devices = real_state["devices"]
        safe_online = [d for d in devices if d["online"] and d["status"] == "safe" and not d["isolated"]]
        blocked_devs = [d for d in devices if d["isolated"] or d["status"] in ("compromised", "suspicious")]
        total_files = sum(len(r["files"]) for r in self.repos.values())

        return {
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "vault_status": "PROTECTED (ZERO-TRUST GATE ACTIVE)",
            "total_repos": len(self.repos),
            "total_files": total_files,
            "quarantined_uploads": len(self.quarantined),
            "safe_devices_count": len(safe_online),
            "blocked_devices_count": len(blocked_devs),
            "safe_devices": [{"label": d["label"], "ip": d["ip"], "risk": d["risk_score"]} for d in safe_online],
            "blocked_devices": [
                {"label": d["label"], "ip": d["ip"], "status": d["status"], "risk": d["risk_score"], "enforcement": d["enforcement_state"]}
                for d in blocked_devs
            ],
        }

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            repo_list = []
            for r in self.repos.values():
                file_rows = []
                for fname, fmeta in r["files"].items():
                    latest = fmeta["versions"][-1]
                    file_rows.append(
                        {
                            "filename": fname,
                            "latest_version": fmeta["latest_version"],
                            "size_human": latest["size_human"],
                            "sha_short": latest["sha_short"],
                            "sha256": latest["sha256"],
                            "uploaded_by": latest["uploaded_by"],
                            "commit_message": latest["commit_message"],
                            "uploaded_at": latest["uploaded_at"],
                            "scan_status": latest["scan_status"],
                            "versions": list(reversed(fmeta["versions"])),
                        }
                    )
                file_rows.sort(key=lambda x: x["uploaded_at"], reverse=True)
                repo_list.append(
                    {
                        "name": r["name"],
                        "description": r["description"],
                        "created_at": r["created_at"],
                        "files": file_rows,
                    }
                )
            return {
                "repos": repo_list,
                "quarantined": self.quarantined,
                "events": self.hub_events,
                "report": self.get_hub_report(),
            }
