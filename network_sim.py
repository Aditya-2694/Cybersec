"""
Network Simulator & Live Telemetry State Machine for Project Doomsday.
Supports 4 selectable attack scenarios (File Exfiltration, Lateral Worm Spread,
Brute-Force / Credential Stuffing, DDoS / Flood), live Project File Hub transfer logs,
Isolation Forest feature contributions, and full remediation workflows.
"""

import math
import random
import threading
import time
from typing import Any, Dict, List, Optional

from ml_engine import IsolationForestModel


PROJECT_FILES = [
    ("design_specs.pdf", "4.2 MB"),
    ("auth_keys.env", "18 KB"),
    ("model_weights.bin", "128 MB"),
    ("api_secrets.json", "42 KB"),
    ("sprint_roadmap.xlsx", "1.6 MB"),
    ("topology_v2.cad", "24.8 MB"),
]


class NetworkSimulator:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.ml = IsolationForestModel(n_trees=45, sample_size=64, seed=42)
        self.rng = random.Random(101)

        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self.events: List[Dict[str, Any]] = []
        self.notifications: List[Dict[str, Any]] = []
        self.telemetry_history: List[Dict[str, Any]] = []
        self.file_transfers: List[Dict[str, Any]] = []

        self.auto_isolate: bool = True
        self.scenario_stage: str = "normal"  # normal | attack_detected | isolated | resolved
        self.active_attack_type: str = "exfiltration"  # exfiltration | worm | bruteforce | ddos
        self.active_target_id: str = "device-4"
        self.attack_started_at: Optional[float] = None
        self.isolated_at: Optional[float] = None
        self.resolved_at: Optional[float] = None
        self.threats_isolated_count: int = 0
        self.files_protected_count: int = 0
        self.detection_time_ms: float = 140.0
        self._notif_seq: int = 0

        self._build_topology()
        self._seed_history()
        self._seed_transfers()
        self._add_event("SYSTEM", "Project Doomsday AI Defense Engine initialized (Isolation Forest validated)", "info")

    def _add_node(
        self,
        node_id: str,
        label: str,
        x: float,
        y: float,
        node_type: str = "external",
        node_class: str = "address",
        host_type: str = "workstation",
        cluster: str = "core",
        is_project_core: bool = False,
        ip: Optional[str] = None,
    ) -> None:
        idx = len(self.nodes) + 1
        tel = {
            "file_req_per_min": round(self.rng.uniform(8.0, 16.0), 1),
            "outbound_mbps": round(self.rng.uniform(0.8, 2.2), 2),
            "inbound_mbps": round(self.rng.uniform(0.5, 1.8), 2),
            "failed_logins": 0,
            "external_connections": 0,
            "external_threat": 0,
            "latency_ms": round(self.rng.uniform(8.0, 22.0), 1),
        }
        score, cls, reasons, contributions = self.ml.score_telemetry(tel)
        self.nodes[node_id] = {
            "id": node_id,
            "label": label,
            "x": round(x, 1),
            "y": round(y, 1),
            "node_type": node_type,
            "node_class": node_class,
            "host_type": host_type,
            "cluster": cluster,
            "is_project_core": is_project_core,
            "ip": ip or f"10.24.{idx // 40}.{(idx % 40) + 10}",
            "status": cls,
            "risk_score": score,
            "reasons": reasons,
            "contributions": contributions,
            "isolated": False,
            "compromised": False,
            "telemetry": tel,
        }

    def _add_edge(
        self,
        edge_id: str,
        source: str,
        target: str,
        kind: str = "normal",
        status: str = "active",
    ) -> None:
        self.edges.append(
            {
                "id": edge_id,
                "source": source,
                "target": target,
                "kind": kind,
                "status": status,
            }
        )

    def _build_topology(self) -> None:
        hub_a_x, hub_a_y = 405.0, 275.0
        hub_b_x, hub_b_y = 655.0, 560.0
        hub_c_x, hub_c_y = 955.0, 240.0

        self._add_node(
            "core-hub-a", "Core Hub Alpha", hub_a_x, hub_a_y,
            node_type="managed", node_class="network", host_type="router", cluster="fan-a",
            ip="10.24.0.1",
        )
        self._add_node(
            "core-hub-b", "Core Hub Beta", hub_b_x, hub_b_y,
            node_type="managed", node_class="network", host_type="router", cluster="fan-b",
            ip="10.24.0.2",
        )
        self._add_node(
            "core-hub-c", "Edge Gateway C", hub_c_x, hub_c_y,
            node_type="managed", node_class="subnet", host_type="firewall", cluster="fan-c",
            ip="10.24.0.3",
        )

        fan_a_rings = [(88, 10, 115, 295), (132, 16, 108, 302), (176, 20, 102, 310)]
        host_cycle = ["workstation", "fileserver", "database", "dns", "workstation", "router"]
        node_idx = 1
        for radius, count, deg_start, deg_end in fan_a_rings:
            for i in range(count):
                ang = math.radians(deg_start + (deg_end - deg_start) * (i / max(count - 1, 1)))
                nx = hub_a_x + radius * math.cos(ang)
                ny = hub_a_y + radius * math.sin(ang)
                nid = f"net-a-{node_idx}"
                ntype = "external" if node_idx % 3 != 0 else "cloud"
                self._add_node(
                    nid, f"Node A-{node_idx:02d}", nx, ny,
                    node_type=ntype, node_class="address",
                    host_type=host_cycle[node_idx % len(host_cycle)], cluster="fan-a",
                )
                self._add_edge(f"e-a-{node_idx}", "core-hub-a", nid, kind="normal")
                node_idx += 1

        bridge_idx = 1
        for row in range(3):
            for col in range(8):
                t = (col + 0.5) / 8.0
                offset_perp = (row - 1) * 28.0
                bx = 445.0 + t * 185.0 + offset_perp * 0.65
                by = 485.0 - t * 155.0 + offset_perp * 0.72
                nid = f"bridge-{bridge_idx}"
                self._add_node(
                    nid, f"Relay-{bridge_idx:02d}", bx, by,
                    node_type="external" if bridge_idx % 2 == 0 else "managed",
                    node_class="address",
                    host_type="fileserver" if bridge_idx % 4 == 0 else "workstation",
                    cluster="bridge",
                )
                self._add_edge(f"e-ba-{bridge_idx}", "core-hub-a", nid, kind="bridge")
                self._add_edge(f"e-bb-{bridge_idx}", nid, "core-hub-b", kind="bridge")
                bridge_idx += 1

        fan_b_rings = [(92, 10, -45, 165), (136, 14, -50, 175), (178, 12, -35, 165)]
        b_idx = 1
        for radius, count, deg_start, deg_end in fan_b_rings:
            for i in range(count):
                ang = math.radians(deg_start + (deg_end - deg_start) * (i / max(count - 1, 1)))
                nx = hub_b_x + radius * math.cos(ang)
                ny = hub_b_y + radius * math.sin(ang)
                nid = f"net-b-{b_idx}"
                self._add_node(
                    nid, f"Node B-{b_idx:02d}", nx, ny,
                    node_type="external" if b_idx % 4 != 0 else "cloud",
                    node_class="address",
                    host_type=host_cycle[b_idx % len(host_cycle)], cluster="fan-b",
                )
                self._add_edge(f"e-b-{b_idx}", "core-hub-b", nid, kind="normal")
                b_idx += 1

        for i in range(14):
            ang = math.radians(-145 + (110 * i / 13.0))
            rad = 95.0 if i % 2 == 0 else 128.0
            nx = hub_c_x + rad * math.cos(ang)
            ny = hub_c_y + rad * math.sin(ang)
            nid = f"cloud-c-{i + 1}"
            self._add_node(
                nid, f"Cloud Node {i + 1}", nx, ny,
                node_type="cloud", node_class="address", host_type="database", cluster="fan-c",
            )
            self._add_edge(f"e-c-{i + 1}", "core-hub-c", nid, kind="infra")

        self._add_node(
            "dev-nat", "Dev NAT", 745.0, 295.0,
            node_type="managed", node_class="subnet", host_type="router", cluster="infra", ip="10.24.10.1",
        )
        self._add_node(
            "dev-vpc", "Development VPC", 1075.0, 495.0,
            node_type="managed", node_class="network", host_type="router", cluster="infra", ip="172.16.0.1",
        )
        self._add_node(
            "dev-internet-a", "Dev Internet A", 1075.0, 385.0,
            node_type="managed", node_class="subnet", host_type="dns", cluster="infra", ip="198.51.100.12",
        )
        self._add_node(
            "dev-internet-b", "Dev Internet B", 1195.0, 520.0,
            node_type="managed", node_class="subnet", host_type="dns", cluster="infra", ip="198.51.100.24",
        )

        # Core Project File Hub + 4 Devices
        self._add_node(
            "project-hub", "Project File Hub", 910.0, 435.0,
            node_type="managed", node_class="network", host_type="fileserver",
            cluster="project-core", is_project_core=True, ip="10.24.50.100",
        )
        device_positions = [
            ("device-1", "Device 1 (WS-01)", 835.0, 355.0, "10.24.50.11"),
            ("device-2", "Device 2 (WS-02)", 815.0, 465.0, "10.24.50.12"),
            ("device-3", "Device 3 (WS-03)", 895.0, 550.0, "10.24.50.13"),
            ("device-4", "Device 4 (WS-04)", 1015.0, 465.0, "10.24.50.14"),
        ]
        for did, label, dx, dy, dip in device_positions:
            self._add_node(
                did, label, dx, dy,
                node_type="external", node_class="subnet", host_type="workstation",
                cluster="project-core", is_project_core=True, ip=dip,
            )
            self._add_edge(f"e-hub-{did}", "project-hub", did, kind="project", status="active")

        self._add_node(
            "hacker-c2", "Hacker C2 (Internet)", 1265.0, 355.0,
            node_type="unmanaged", node_class="subnet", host_type="hacker",
            cluster="project-core", is_project_core=True, ip="185.220.101.42",
        )

        infra_links = [
            ("core-hub-a", "dev-nat"),
            ("core-hub-b", "dev-nat"),
            ("dev-nat", "core-hub-c"),
            ("dev-nat", "project-hub"),
            ("core-hub-b", "project-hub"),
            ("core-hub-c", "dev-internet-a"),
            ("dev-internet-a", "dev-vpc"),
            ("dev-vpc", "dev-internet-b"),
            ("project-hub", "dev-vpc"),
            ("device-4", "dev-internet-a"),
        ]
        for idx, (s, t) in enumerate(infra_links, start=1):
            self._add_edge(f"e-infra-{idx}", s, t, kind="infra", status="active")

        # Dormant attack edges for each selectable threat scenario
        self._add_edge("e-hacker-device4", "hacker-c2", "device-4", kind="attack", status="dormant")
        self._add_edge("e-hacker-internet", "hacker-c2", "dev-internet-a", kind="attack", status="dormant")
        self._add_edge("e-worm-d4-d1", "device-4", "device-1", kind="attack", status="dormant")
        self._add_edge("e-worm-d4-d2", "device-4", "device-2", kind="attack", status="dormant")
        self._add_edge("e-worm-d4-d3", "device-4", "device-3", kind="attack", status="dormant")
        self._add_edge("e-brute-inet-hub", "dev-internet-a", "project-hub", kind="attack", status="dormant")
        self._add_edge("e-ddos-huba", "hacker-c2", "core-hub-a", kind="attack", status="dormant")
        self._add_edge("e-ddos-hubb", "hacker-c2", "core-hub-b", kind="attack", status="dormant")

    def _seed_history(self) -> None:
        now = time.time()
        for i in range(24):
            self.telemetry_history.append(
                {
                    "ts": now - (24 - i) * 2,
                    "label": time.strftime("%H:%M:%S", time.localtime(now - (24 - i) * 2)),
                    "total_mbps": round(self.rng.uniform(18.0, 28.0), 1),
                    "device4_req": round(self.rng.uniform(10.0, 15.0), 1),
                    "max_risk": self.rng.randint(12, 22),
                }
            )

    def _seed_transfers(self) -> None:
        for i, did in enumerate(["device-1", "device-2", "device-3", "device-4"]):
            fname, fsize = PROJECT_FILES[i % len(PROJECT_FILES)]
            self._add_transfer(self.nodes[did]["label"], fname, fsize, "GET", "ALLOWED (200 OK)")

    def _add_transfer(self, device: str, filename: str, size: str, action: str, outcome: str) -> None:
        self.file_transfers.insert(
            0,
            {
                "time": time.strftime("%H:%M:%S"),
                "device": device,
                "file": filename,
                "size": size,
                "action": action,
                "outcome": outcome,
            },
        )
        self.file_transfers = self.file_transfers[:18]

    def _add_event(self, node_id: str, message: str, severity: str = "info") -> None:
        self.events.insert(
            0,
            {
                "id": f"evt-{int(time.time() * 1000)}-{self.rng.randint(100, 999)}",
                "time": time.strftime("%H:%M:%S"),
                "node_id": node_id,
                "message": message,
                "severity": severity,
            },
        )
        self.events = self.events[:50]

    def _push_notification(
        self,
        title: str,
        message: str,
        severity: str = "critical",
        node_id: Optional[str] = None,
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
                "node_id": node_id,
                "action": action,
            }
        )
        if len(self.notifications) > 30:
            self.notifications = self.notifications[-30:]

    def tick(self) -> None:
        with self._lock:
            now = time.time()

            if (
                self.auto_isolate
                and self.scenario_stage == "attack_detected"
                and self.attack_started_at is not None
            ):
                self._isolate_internal(self.active_target_id, automatic=True)

            total_mbps = 0.0
            max_risk = 0

            for nid, node in self.nodes.items():
                tel = node["telemetry"]

                if node["isolated"]:
                    tel["file_req_per_min"] = 0.0
                    tel["outbound_mbps"] = 0.0
                    tel["inbound_mbps"] = 0.0
                    tel["latency_ms"] = 0.0
                    node["status"] = "isolated"
                    node["risk_score"] = 92 if node["compromised"] else 25
                elif node["compromised"]:
                    if self.active_attack_type == "bruteforce" and nid == "dev-internet-a":
                        tel["file_req_per_min"] = round(self.rng.uniform(24.0, 42.0), 1)
                        tel["outbound_mbps"] = round(self.rng.uniform(8.0, 14.0), 2)
                        tel["failed_logins"] = self.rng.randint(65, 98)
                    elif self.active_attack_type == "ddos" and nid in ("core-hub-a", "core-hub-b"):
                        tel["file_req_per_min"] = round(self.rng.uniform(520.0, 680.0), 1)
                        tel["outbound_mbps"] = round(self.rng.uniform(105.0, 140.0), 2)
                        tel["failed_logins"] = self.rng.randint(1, 4)
                    elif self.active_attack_type == "worm" and nid == "device-4":
                        tel["file_req_per_min"] = round(self.rng.uniform(210.0, 290.0), 1)
                        tel["outbound_mbps"] = round(self.rng.uniform(44.0, 65.0), 2)
                        tel["failed_logins"] = self.rng.randint(14, 24)
                    else:
                        tel["file_req_per_min"] = round(self.rng.uniform(430.0, 520.0), 1)
                        tel["outbound_mbps"] = round(self.rng.uniform(76.0, 95.0), 2)
                        tel["failed_logins"] = self.rng.randint(7, 14)

                    tel["inbound_mbps"] = round(self.rng.uniform(42.0, 72.0), 2)
                    tel["external_connections"] = 1
                    tel["external_threat"] = 1
                    tel["latency_ms"] = round(self.rng.uniform(95.0, 145.0), 1)

                    score, _, reasons, contributions = self.ml.score_telemetry(tel)
                    node["risk_score"] = max(score, 89)
                    node["status"] = "compromised"
                    node["reasons"] = reasons
                    node["contributions"] = contributions
                elif nid == "hacker-c2":
                    if self.scenario_stage in ("attack_detected", "isolated"):
                        node["status"] = "compromised"
                        node["risk_score"] = 99
                        node["reasons"] = ["External Threat Actor C2 Node (185.220.101.42)"]
                    else:
                        node["status"] = "safe"
                        node["risk_score"] = 10
                        node["reasons"] = []
                else:
                    base_req = 14.0 if node["is_project_core"] else 9.0
                    tel["file_req_per_min"] = round(max(1.0, base_req + self.rng.uniform(-3.5, 4.5)), 1)
                    tel["outbound_mbps"] = round(max(0.2, 1.4 + self.rng.uniform(-0.5, 0.9)), 2)
                    tel["inbound_mbps"] = round(max(0.2, 1.2 + self.rng.uniform(-0.4, 0.8)), 2)
                    tel["failed_logins"] = 0
                    tel["external_connections"] = 0
                    tel["external_threat"] = 0
                    tel["latency_ms"] = round(self.rng.uniform(8.0, 21.0), 1)

                    score, cls, reasons, contributions = self.ml.score_telemetry(tel)
                    node["risk_score"] = score
                    node["status"] = cls
                    node["reasons"] = reasons
                    node["contributions"] = contributions

                total_mbps += tel["outbound_mbps"]
                if not node["isolated"]:
                    max_risk = max(max_risk, node["risk_score"])

            # Emit realistic Project File Hub transfer log entries each tick
            peer_id = self.rng.choice(["device-1", "device-2", "device-3"])
            fname, fsize = self.rng.choice(PROJECT_FILES)
            self._add_transfer(self.nodes[peer_id]["label"], fname, fsize, "SYNC", "ALLOWED (200 OK)")

            d4 = self.nodes["device-4"]
            if d4["isolated"]:
                blocked_file, blocked_sz = self.rng.choice(PROJECT_FILES)
                self._add_transfer("Device 4 (WS-04)", blocked_file, blocked_sz, "BULK GET", "DENIED (403 Firewall Drop)")
            elif d4["compromised"]:
                exfil_file, exfil_sz = self.rng.choice(PROJECT_FILES)
                self._add_transfer("Device 4 (WS-04)", exfil_file, exfil_sz, "BULK EXFIL", "FLAGGED (High Demand)")

            target_node = self.nodes.get(self.active_target_id, d4)
            self.telemetry_history.append(
                {
                    "ts": now,
                    "label": time.strftime("%H:%M:%S"),
                    "total_mbps": round(total_mbps * 0.14, 1),
                    "device4_req": target_node["telemetry"]["file_req_per_min"],
                    "max_risk": max_risk,
                }
            )
            self.telemetry_history = self.telemetry_history[-36:]

    def trigger_attack(self, scenario: str = "exfiltration") -> Dict[str, Any]:
        """Trigger one of 4 selectable threat scenarios."""
        with self._lock:
            # Clean any prior attack state first
            self._clear_attack_flags_silently()

            aliases = {
                "lateral_worm": "worm",
                "brute_force": "bruteforce",
                "ddos_flood": "ddos",
            }
            scenario = aliases.get(scenario, scenario)
            scenario = scenario if scenario in ("exfiltration", "worm", "bruteforce", "ddos") else "exfiltration"
            self.active_attack_type = scenario
            self.attack_started_at = time.time()
            self.isolated_at = None
            self.resolved_at = None
            self.scenario_stage = "attack_detected"
            self.detection_time_ms = round(self.rng.uniform(92.0, 158.0), 1)

            self.nodes["hacker-c2"]["status"] = "compromised"
            self.nodes["hacker-c2"]["risk_score"] = 99

            if scenario == "exfiltration":
                target_id = "device-4"
                tel_patch = {
                    "file_req_per_min": 486.0,
                    "outbound_mbps": 88.4,
                    "inbound_mbps": 64.2,
                    "failed_logins": 11,
                    "external_connections": 1,
                    "external_threat": 1,
                    "latency_ms": 124.0,
                }
                edge_ids = {"e-hacker-device4", "e-hacker-internet", "e-hub-device-4"}
                title = "CRITICAL THREAT: Device 4 File Exfiltration"
                msg = (
                    "External Hacker C2 (185.220.101.42) hijacked Device 4 and is demanding "
                    "abnormally high file traffic (486 req/min, 88.4 MB/s) from Project File Hub."
                )
                extra_reason = "Attempting high-volume project file exfiltration from Project File Hub"
                self._add_transfer("Device 4 (WS-04)", "auth_keys.env", "18 KB", "BULK EXFIL", "FLAGGED (High Demand)")

            elif scenario == "worm":
                target_id = "device-4"
                tel_patch = {
                    "file_req_per_min": 255.0,
                    "outbound_mbps": 56.8,
                    "inbound_mbps": 44.0,
                    "failed_logins": 18,
                    "external_connections": 1,
                    "external_threat": 1,
                    "latency_ms": 112.0,
                }
                edge_ids = {"e-hacker-device4", "e-worm-d4-d1", "e-worm-d4-d2", "e-worm-d4-d3"}
                title = "WORM ALERT: Lateral Spread from Device 4"
                msg = (
                    "Device 4 is probing SMB/SSH shares on Devices 1–3 to propagate payload laterally "
                    "across the Project File Hub cluster."
                )
                extra_reason = "Lateral worm propagation probes targeting Devices 1, 2, and 3"

            elif scenario == "bruteforce":
                target_id = "dev-internet-a"
                tel_patch = {
                    "file_req_per_min": 34.0,
                    "outbound_mbps": 11.4,
                    "inbound_mbps": 9.8,
                    "failed_logins": 88,
                    "external_connections": 2,
                    "external_threat": 1,
                    "latency_ms": 98.0,
                }
                edge_ids = {"e-hacker-internet", "e-brute-inet-hub"}
                title = "BRUTE-FORCE ALERT: Credential Stuffing"
                msg = (
                    "Dev Internet A (198.51.100.12) is hammering Project File Hub with 88 failed login "
                    "attempts/min from external Hacker C2."
                )
                extra_reason = "Credential stuffing attack against Project File Hub authentication"

            else:  # ddos
                target_id = "core-hub-a"
                tel_patch = {
                    "file_req_per_min": 640.0,
                    "outbound_mbps": 132.5,
                    "inbound_mbps": 128.0,
                    "failed_logins": 3,
                    "external_connections": 4,
                    "external_threat": 1,
                    "latency_ms": 145.0,
                }
                edge_ids = {"e-ddos-huba", "e-ddos-hubb"}
                title = "DDoS FLOOD: Core Hub Alpha Overloaded"
                msg = (
                    "Massive volumetric flood (640 req/min, 132.5 MB/s) hitting Core Hub Alpha from "
                    "external botnet C2 (185.220.101.42)."
                )
                extra_reason = "Volumetric DDoS packet flood saturating Core Hub Alpha"

            self.active_target_id = target_id
            target = self.nodes[target_id]
            target["isolated"] = False
            target["compromised"] = True
            target["telemetry"].update(tel_patch)
            score, _, reasons, contributions = self.ml.score_telemetry(target["telemetry"])
            target["risk_score"] = max(score, 91)
            target["status"] = "compromised"
            target["reasons"] = reasons + [extra_reason]
            target["contributions"] = contributions

            for edge in self.edges:
                if edge["id"] in edge_ids:
                    edge["status"] = "attack"

            self._add_event(target_id, f"AI/ML ALERT [{scenario.upper()}]: {msg}", "critical")
            if self.auto_isolate and target_id not in ("project-hub", "hacker-c2"):
                self._isolate_internal(target_id, automatic=True, notify=False)
                short_summary = {
                    "exfiltration": f"{target['label']} hit 486 req/min (88.4 MB/s). AI simultaneously isolated it — Hub egress & C2 tunnel cut.",
                    "worm": f"{target['label']} probed SMB/SSH on Devices 1–3. AI simultaneously isolated it — lateral spread blocked.",
                    "bruteforce": f"{target['label']} sent 88 failed logins/min. AI simultaneously isolated it — Hub login protected.",
                    "ddos": f"{target['label']} hit by 640 req/min (132.5 MB/s) flood. AI simultaneously isolated it — flood sinkholed at edge.",
                }.get(scenario, f"{target['label']} flagged critical and simultaneously isolated by AI Defense.")
                self._push_notification(
                    title=f"{title} — Auto-Isolated",
                    message=short_summary,
                    severity="critical",
                    node_id=target_id,
                    action="view_report",
                )
            else:
                self._push_notification(
                    title=title,
                    message=msg,
                    severity="critical",
                    node_id=target_id,
                    action="isolate_prompt",
                )
            return self.get_state()

    def trigger_device4_attack(self) -> Dict[str, Any]:
        return self.trigger_attack("exfiltration")

    def _clear_attack_flags_silently(self) -> None:
        for node in self.nodes.values():
            node["compromised"] = False
            node["isolated"] = False
            node["status"] = "safe"
            node["reasons"] = []
        for edge in self.edges:
            edge["status"] = "dormant" if edge["kind"] == "attack" else "active"

    def _scenario_copy(self, node: Dict[str, Any], mode_txt: str = "") -> Dict[str, str]:
        """Scenario-aware notification/event copy so messages always match the active attack."""
        label = node["label"]
        risk = node["risk_score"]
        generic = {
            "title": f"{label} Isolated — Segment Secured",
            "toast_msg": f"{label} has been quarantined. All traffic to and from it is dropped and the segment is cut off from the network. View Security Report.",
            "event_msg": f"{label} {mode_txt}. All traffic to/from the node dropped; segment cut from the network.",
            "res_event": f"RESOLVED: Anomalous traffic cleared on {label}, normal routing restored.",
            "res_toast_msg": f"Malicious session killed and credentials rotated on {label}. AI Risk Score dropped to {risk}/100. Safely reconnected.",
        }
        if node["id"] != self.active_target_id or self.attack_started_at is None or self.scenario_stage == "normal":
            return generic

        copy_by_scenario = {
            "exfiltration": {
                "title": f"{label} Isolated — Exfiltration Stopped",
                "toast_msg": f"{label} has been quarantined. Bulk pulls from Project File Hub are denied at the firewall and the C2 tunnel is cut — no project files can leave. View Security Report.",
                "event_msg": f"{label} {mode_txt}. Project File Hub egress cut; bulk transfers denied by firewall.",
                "res_event": f"RESOLVED: C2 tunnel terminated, exfiltration blocked, safe Project File Hub link restored on {label}.",
                "res_toast_msg": f"Malicious session killed and bulk-transfer rules restored on {label}. AI Risk Score dropped to {risk}/100. Safely reconnected.",
            },
            "worm": {
                "title": f"{label} Isolated — Lateral Spread Contained",
                "toast_msg": f"{label} has been quarantined. SMB/SSH probes toward Devices 1–3 are cut off — the worm cannot pivot inside the cluster. View Security Report.",
                "event_msg": f"{label} {mode_txt}. Lateral spread to Devices 1–3 blocked; cluster locked down.",
                "res_event": f"RESOLVED: Worm payload purged on {label}, Devices 1–3 confirmed clean, cluster traffic restored.",
                "res_toast_msg": f"Worm payload purged and lateral shares locked on {label}. AI Risk Score dropped to {risk}/100. Safely reconnected.",
            },
            "bruteforce": {
                "title": f"{label} Isolated — Brute-Force Stopped",
                "toast_msg": f"{label} has been quarantined. Credential-stuffing attempts against Project File Hub authentication now fail at the perimeter. View Security Report.",
                "event_msg": f"{label} {mode_txt}. Credential-stuffing path to Project File Hub cut at the perimeter.",
                "res_event": f"RESOLVED: Credential stuffing stopped, tokens rotated on {label}, Project File Hub login restored.",
                "res_toast_msg": f"Failed-login burst stopped and access tokens rotated on {label}. AI Risk Score dropped to {risk}/100. Safely reconnected.",
            },
            "ddos": {
                "title": f"{label} Isolated — Flood Dropped",
                "toast_msg": f"{label} has been quarantined and the hacker can no longer reach it — the botnet flood is sinkholed at the edge and core network services stay online. View Security Report.",
                "event_msg": f"{label} {mode_txt}. Attack traffic sinkholed at the edge; core network services remain online.",
                "res_event": f"RESOLVED: Flood drained from {label}, packet loss normalized, core network services restored.",
                "res_toast_msg": f"Botnet flood drained and rate-limits applied on {label}. AI Risk Score dropped to {risk}/100. Safely reconnected.",
            },
        }
        return copy_by_scenario.get(self.active_attack_type, generic)

    def _isolate_internal(self, node_id: str, automatic: bool = False, notify: bool = True) -> None:
        node = self.nodes.get(node_id)
        if not node or node_id in ("project-hub", "hacker-c2"):
            return

        if not node["isolated"]:
            self.threats_isolated_count += 1
        node["isolated"] = True
        node["status"] = "isolated"
        node["telemetry"]["file_req_per_min"] = 0.0
        node["telemetry"]["outbound_mbps"] = 0.0
        node["telemetry"]["inbound_mbps"] = 0.0

        for edge in self.edges:
            if edge["source"] == node_id or edge["target"] == node_id:
                if edge["kind"] != "attack":
                    edge["status"] = "blocked"
                elif edge["id"].startswith("e-worm-") or edge["id"].startswith("e-brute-"):
                    edge["status"] = "blocked"

        if node_id == self.active_target_id:
            self.scenario_stage = "isolated"
            self.isolated_at = time.time()
            self.files_protected_count += 1284

        if node_id == "device-4":
            self._add_transfer("Device 4 (WS-04)", "model_weights.bin", "128 MB", "BULK GET", "DENIED (403 Firewall Drop)")

        mode_txt = "AUTO-ISOLATED by AI Defense" if automatic else "ISOLATED by Operator"
        iso_copy = self._scenario_copy(node, mode_txt)
        self._add_event(node_id, iso_copy["event_msg"], "warning")
        if notify:
            self._push_notification(
                title=iso_copy["title"],
                message=iso_copy["toast_msg"],
                severity="warning",
                node_id=node_id,
                action="view_report",
            )

    def isolate_node(self, node_id: str) -> Dict[str, Any]:
        with self._lock:
            self._isolate_internal(node_id, automatic=False)
            return self.get_state()

    def restore_node(self, node_id: str) -> Dict[str, Any]:
        with self._lock:
            node = self.nodes.get(node_id)
            if not node:
                return self.get_state()
            node["isolated"] = False
            for edge in self.edges:
                if edge["source"] == node_id or edge["target"] == node_id:
                    if edge["kind"] != "attack":
                        edge["status"] = "active"
            self._add_event(node_id, f"Connection restored for {node['label']}.", "info")
            return self.get_state()

    def resolve_node(self, node_id: str) -> Dict[str, Any]:
        with self._lock:
            node = self.nodes.get(node_id)
            if not node:
                return self.get_state()

            node["compromised"] = False
            node["isolated"] = False
            node["telemetry"].update(
                {
                    "file_req_per_min": 11.4,
                    "outbound_mbps": 1.35,
                    "inbound_mbps": 1.12,
                    "failed_logins": 0,
                    "external_connections": 0,
                    "external_threat": 0,
                    "latency_ms": 12.0,
                }
            )
            score, cls, reasons, contributions = self.ml.score_telemetry(node["telemetry"])
            node["risk_score"] = score
            node["status"] = cls
            node["reasons"] = reasons
            node["contributions"] = contributions

            if node_id == self.active_target_id:
                self.nodes["hacker-c2"]["status"] = "safe"
                self.nodes["hacker-c2"]["risk_score"] = 10
                self.nodes["hacker-c2"]["reasons"] = []
                for edge in self.edges:
                    if edge["kind"] == "attack":
                        edge["status"] = "dormant"
                    elif edge["source"] == node_id or edge["target"] == node_id:
                        edge["status"] = "active"
                self.scenario_stage = "resolved"
                self.resolved_at = time.time()
            else:
                for edge in self.edges:
                    if edge["source"] == node_id or edge["target"] == node_id:
                        if edge["kind"] != "attack":
                            edge["status"] = "active"

            res_copy = self._scenario_copy(node)
            self._add_event(node_id, res_copy["res_event"], "success")
            self._push_notification(
                title=f"Issue Resolved: {node['label']} Clean",
                message=res_copy["res_toast_msg"],
                severity="success",
                node_id=node_id,
                action="resolved",
            )
            return self.get_state()

    def trigger_random_attack(self) -> Dict[str, Any]:
        with self._lock:
            candidates = [
                nid for nid, n in self.nodes.items()
                if not n["is_project_core"] and n["node_type"] != "managed" and not n["compromised"]
            ]
            if not candidates:
                return self.get_state()
            target_id = self.rng.choice(candidates)
            node = self.nodes[target_id]
            node["compromised"] = True
            node["isolated"] = False
            node["telemetry"].update(
                {
                    "file_req_per_min": 310.0,
                    "outbound_mbps": 54.0,
                    "failed_logins": 8,
                    "external_connections": 2,
                    "external_threat": 1,
                }
            )
            score, _, reasons, contributions = self.ml.score_telemetry(node["telemetry"])
            node["risk_score"] = max(score, 86)
            node["status"] = "compromised"
            node["reasons"] = reasons
            node["contributions"] = contributions

            self._add_event(
                target_id,
                f"AI/ML ALERT: Unusual outbound surge detected on {node['label']} (Risk {node['risk_score']}/100).",
                "critical",
            )
            if self.auto_isolate:
                self._isolate_internal(target_id, automatic=True, notify=False)
                self._push_notification(
                    title=f"Anomaly Detected & Auto-Isolated: {node['label']}",
                    message=f"ML Isolation Forest flagged {node['label']} ({node['ip']}) with risk {node['risk_score']}/100 and simultaneously quarantined it.",
                    severity="critical",
                    node_id=target_id,
                    action="view_report",
                )
            else:
                self._push_notification(
                    title=f"Anomaly Detected: {node['label']}",
                    message=f"ML Isolation Forest flagged {node['label']} ({node['ip']}) with risk {node['risk_score']}/100.",
                    severity="critical",
                    node_id=target_id,
                    action="isolate_prompt",
                )
            return self.get_state()

    def reset_simulation(self) -> Dict[str, Any]:
        with self._lock:
            for nid, node in self.nodes.items():
                node["compromised"] = False
                node["isolated"] = False
                node["telemetry"].update(
                    {
                        "file_req_per_min": 12.0,
                        "outbound_mbps": 1.3,
                        "inbound_mbps": 1.1,
                        "failed_logins": 0,
                        "external_connections": 0,
                        "external_threat": 0,
                        "latency_ms": 14.0,
                    }
                )
                score, cls, reasons, contributions = self.ml.score_telemetry(node["telemetry"])
                node["risk_score"] = score
                node["status"] = cls
                node["reasons"] = reasons
                node["contributions"] = contributions
            for edge in self.edges:
                edge["status"] = "dormant" if edge["kind"] == "attack" else "active"
            self.scenario_stage = "normal"
            self.active_attack_type = "exfiltration"
            self.active_target_id = "device-4"
            self.attack_started_at = None
            self.isolated_at = None
            self.resolved_at = None
            self._add_event("SYSTEM", "Simulation reset to healthy baseline state.", "info")
            return self.get_state()

    def set_auto_isolate(self, enabled: bool) -> Dict[str, Any]:
        with self._lock:
            self.auto_isolate = bool(enabled)
            self._add_event(
                "SYSTEM",
                f"Automated AI Isolation {'ENABLED' if self.auto_isolate else 'DISABLED'}.",
                "info",
            )
            if self.auto_isolate:
                for nid, node in self.nodes.items():
                    if node["compromised"] and not node["isolated"] and nid not in ("project-hub", "hacker-c2"):
                        self._isolate_internal(nid, automatic=True)
            return self.get_state()

    def get_security_report(self) -> Dict[str, Any]:
        with self._lock:
            target = self.nodes.get(self.active_target_id, self.nodes["device-4"])
            hub = self.nodes["project-hub"]
            peers = [self.nodes["device-1"], self.nodes["device-2"], self.nodes["device-3"]]
            peers_safe = all(p["status"] == "safe" and not p["compromised"] for p in peers)

            if target["isolated"]:
                containment = f"CONTAINED — {target['label']} Isolated"
                hacker_access = "BLOCKED (0% Hub Access, 0% Lateral Movement)"
                hub_status = "100% PROTECTED & OPERATIONAL"
            elif target["compromised"]:
                containment = f"ACTIVE THREAT ({self.active_attack_type.upper()}) — Isolation Required"
                hacker_access = f"EXPOSED — Active attack via {target['label']}"
                hub_status = "UNDER ELEVATED SECURITY LOAD"
            elif self.scenario_stage == "resolved":
                containment = f"RESOLVED — {target['label']} Remediated & Restored"
                hacker_access = "TERMINATED (External C2 Tunnel Purged)"
                hub_status = "100% PROTECTED & OPERATIONAL"
            else:
                containment = "HEALTHY — No Active Breaches"
                hacker_access = "NONE — Perimeter Secure"
                hub_status = "100% PROTECTED & OPERATIONAL"

            return {
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "scenario_stage": self.scenario_stage,
                "attack_type": self.active_attack_type,
                "containment_status": containment,
                "hacker_access_status": hacker_access,
                "hub_status": hub_status,
                "hub_ip": hub["ip"],
                "compromised_device": {
                    "id": target["id"],
                    "label": target["label"],
                    "ip": target["ip"],
                    "risk_score": target["risk_score"],
                    "isolated": target["isolated"],
                    "compromised": target["compromised"],
                    "reasons": target["reasons"],
                },
                "peer_devices_safe": peers_safe,
                "peer_devices": [
                    {"label": p["label"], "ip": p["ip"], "status": p["status"], "risk_score": p["risk_score"]}
                    for p in peers
                ],
                "comparison": {
                    "with_doomsday": {
                        "hub_compromised": False,
                        "peers_infected": 0,
                        "files_exfiltrated": "0 MB (Blocked at Hub)",
                        "detection_time_ms": self.detection_time_ms,
                    },
                    "without_defense": {
                        "hub_compromised": True,
                        "peers_infected": 4,
                        "files_exfiltrated": "1,420 MB (All Project Repos)",
                        "detection_time_ms": "Undetected",
                    },
                },
            }

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            nodes_list = list(self.nodes.values())
            total = len(nodes_list)
            suspicious = sum(1 for n in nodes_list if n["status"] == "suspicious")
            compromised = sum(1 for n in nodes_list if n["status"] == "compromised")
            isolated = sum(1 for n in nodes_list if n["isolated"])
            safe = total - suspicious - compromised - isolated

            return {
                "timestamp": time.strftime("%H:%M:%S"),
                "scenario_stage": self.scenario_stage,
                "active_attack_type": self.active_attack_type,
                "active_target_id": self.active_target_id,
                "auto_isolate": self.auto_isolate,
                "stats": {
                    "total_nodes": total,
                    "safe_nodes": safe,
                    "suspicious_nodes": suspicious,
                    "compromised_nodes": compromised,
                    "isolated_nodes": isolated,
                    "threats_isolated_total": self.threats_isolated_count,
                    "files_protected": self.files_protected_count,
                    "detection_accuracy": self.ml.validation_metrics["accuracy"],
                    "avg_detection_ms": self.detection_time_ms,
                    "model_metrics": self.ml.validation_metrics,
                },
                "nodes": nodes_list,
                "edges": self.edges,
                "events": self.events,
                "file_transfers": self.file_transfers,
                "notifications": self.notifications,
                "telemetry_history": self.telemetry_history,
                "report": self.get_security_report(),
            }
