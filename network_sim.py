"""
Network Simulator & Live Telemetry State Machine for Project Doomsday.
Builds a 115+ node radial topology inspired by enterprise network activity maps,
centered around the Project File Hub + 4 Project Devices + External Hacker scenario.
"""

import math
import random
import threading
import time
from typing import Any, Dict, List, Optional

from ml_engine import IsolationForestModel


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

        self.auto_isolate: bool = True
        self.scenario_stage: str = "normal"  # normal | attack_detected | isolated | resolved
        self.attack_started_at: Optional[float] = None
        self.isolated_at: Optional[float] = None
        self.resolved_at: Optional[float] = None
        self.threats_isolated_count: int = 0
        self.files_protected_count: int = 0
        self.detection_time_ms: float = 140.0
        self._notif_seq: int = 0

        self._build_topology()
        self._seed_history()
        self._add_event("SYSTEM", "Project Doomsday AI Defense Engine initialized (Isolation Forest active)", "info")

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
        self.nodes[node_id] = {
            "id": node_id,
            "label": label,
            "x": round(x, 1),
            "y": round(y, 1),
            "node_type": node_type,       # managed | unmanaged | cloud | external | unconfigured | hacker
            "node_class": node_class,     # address | subnet | network
            "host_type": host_type,       # hub | workstation | fileserver | database | router | firewall | hacker | dns
            "cluster": cluster,
            "is_project_core": is_project_core,
            "ip": ip or f"10.24.{idx // 40}.{(idx % 40) + 10}",
            "status": "safe",             # safe | suspicious | compromised | isolated
            "risk_score": self.rng.randint(3, 18),
            "reasons": [],
            "isolated": False,
            "compromised": False,
            "telemetry": {
                "file_req_per_min": round(self.rng.uniform(8.0, 16.0), 1),
                "outbound_mbps": round(self.rng.uniform(0.8, 2.2), 2),
                "inbound_mbps": round(self.rng.uniform(0.5, 1.8), 2),
                "failed_logins": 0,
                "external_connections": 0,
                "external_threat": 0,
                "latency_ms": round(self.rng.uniform(8.0, 22.0), 1),
            },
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
                "kind": kind,       # normal | project | bridge | infra | attack
                "status": status,   # active | blocked | dormant | attack
            }
        )

    def _build_topology(self) -> None:
        """Build radial cluster topology matching the reference map + 4-device Hub core."""
        # 1. Core Managed Hubs (forming the iconic double-fan + bridge visual)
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

        # Fan A: Upper-left dense concentric radial arc (approx 46 nodes)
        fan_a_rings = [
            (88, 10, 115, 295),
            (132, 16, 108, 302),
            (176, 20, 102, 310),
        ]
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

        # Diagonal Bridge Cluster between Core Hub A and Core Hub B (approx 24 nodes)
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

        # Fan B: Lower-center radial arc (approx 36 nodes)
        fan_b_rings = [
            (92, 10, -45, 165),
            (136, 14, -50, 175),
            (178, 12, -35, 165),
        ]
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

        # Fan C: Upper-right cloud/subnet cluster around Edge Gateway C (14 nodes)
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

        # 2. Infrastructure & Project File Hub + 4 Devices (Right/Center-Right Interactive Zone)
        self._add_node(
            "dev-nat", "Dev NAT", 745.0, 295.0,
            node_type="managed", node_class="subnet", host_type="router", cluster="infra",
            ip="10.24.10.1",
        )
        self._add_node(
            "dev-vpc", "Development VPC", 1075.0, 495.0,
            node_type="managed", node_class="network", host_type="router", cluster="infra",
            ip="172.16.0.1",
        )
        self._add_node(
            "dev-internet-a", "Dev Internet A", 1075.0, 385.0,
            node_type="managed", node_class="subnet", host_type="dns", cluster="infra",
            ip="198.51.100.12",
        )
        self._add_node(
            "dev-internet-b", "Dev Internet B", 1195.0, 520.0,
            node_type="managed", node_class="subnet", host_type="dns", cluster="infra",
            ip="198.51.100.24",
        )

        # --- CORE SCENARIO: Project File Hub + 4 Project Devices ---
        hub_x, hub_y = 910.0, 435.0
        self._add_node(
            "project-hub", "Project File Hub", hub_x, hub_y,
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

        # External Hacker / Internet Node (dormant until Device 4 compromise)
        self._add_node(
            "hacker-c2", "Hacker C2 (Internet)", 1285.0, 355.0,
            node_type="unmanaged", node_class="subnet", host_type="hacker",
            cluster="project-core", is_project_core=True, ip="185.220.101.42",
        )
        self.nodes["hacker-c2"]["status"] = "safe"
        self.nodes["hacker-c2"]["risk_score"] = 12

        # Connect infrastructure mesh (like right side of reference image)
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

        # Attack edge (dormant initially, activates when Device 4 is compromised)
        self._add_edge("e-hacker-device4", "hacker-c2", "device-4", kind="attack", status="dormant")
        self._add_edge("e-hacker-internet", "hacker-c2", "dev-internet-a", kind="infra", status="dormant")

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

    def _add_event(self, node_id: str, message: str, severity: str = "info") -> None:
        self.events.insert(
            0,
            {
                "id": f"evt-{int(time.time() * 1000)}-{self.rng.randint(100, 999)}",
                "time": time.strftime("%H:%M:%S"),
                "node_id": node_id,
                "message": message,
                "severity": severity,  # info | warning | critical | success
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
        """Advance simulation by 1 step, update telemetry, and run ML anomaly detection."""
        with self._lock:
            now = time.time()

            # Auto-isolate Device 4 ~2.2 seconds after attack if auto_isolate is ON
            if (
                self.auto_isolate
                and self.scenario_stage == "attack_detected"
                and self.attack_started_at is not None
                and (now - self.attack_started_at) >= 2.2
            ):
                self._isolate_internal("device-4", automatic=True)

            total_mbps = 0.0
            max_risk = 0

            for nid, node in self.nodes.items():
                tel = node["telemetry"]

                if node["isolated"]:
                    # Isolated node has zero hub traffic
                    tel["file_req_per_min"] = 0.0
                    tel["outbound_mbps"] = 0.0
                    tel["inbound_mbps"] = 0.0
                    tel["latency_ms"] = 0.0
                    node["status"] = "isolated"
                    node["risk_score"] = 92 if node["compromised"] else 25
                elif node["compromised"]:
                    # Compromised node actively demands high file traffic
                    tel["file_req_per_min"] = round(self.rng.uniform(430.0, 520.0), 1)
                    tel["outbound_mbps"] = round(self.rng.uniform(76.0, 95.0), 2)
                    tel["inbound_mbps"] = round(self.rng.uniform(54.0, 72.0), 2)
                    tel["failed_logins"] = self.rng.randint(7, 14)
                    tel["external_connections"] = 1
                    tel["external_threat"] = 1
                    tel["latency_ms"] = round(self.rng.uniform(95.0, 145.0), 1)

                    score, cls, reasons = self.ml.score_telemetry(tel)
                    node["risk_score"] = max(score, 91)
                    node["status"] = "compromised"
                    node["reasons"] = reasons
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
                    # Normal organic traffic
                    base_req = 14.0 if node["is_project_core"] else 9.0
                    tel["file_req_per_min"] = round(max(1.0, base_req + self.rng.uniform(-3.5, 4.5)), 1)
                    tel["outbound_mbps"] = round(max(0.2, 1.4 + self.rng.uniform(-0.5, 0.9)), 2)
                    tel["inbound_mbps"] = round(max(0.2, 1.2 + self.rng.uniform(-0.4, 0.8)), 2)
                    tel["failed_logins"] = 0
                    tel["external_connections"] = 0
                    tel["external_threat"] = 0
                    tel["latency_ms"] = round(self.rng.uniform(8.0, 21.0), 1)

                    score, cls, reasons = self.ml.score_telemetry(tel)
                    node["risk_score"] = score
                    node["status"] = cls
                    node["reasons"] = reasons

                total_mbps += tel["outbound_mbps"]
                if not node["isolated"]:
                    max_risk = max(max_risk, node["risk_score"])

            d4 = self.nodes["device-4"]
            self.telemetry_history.append(
                {
                    "ts": now,
                    "label": time.strftime("%H:%M:%S"),
                    "total_mbps": round(total_mbps * 0.14, 1),
                    "device4_req": d4["telemetry"]["file_req_per_min"],
                    "max_risk": max_risk,
                }
            )
            self.telemetry_history = self.telemetry_history[-36:]

    def trigger_device4_attack(self) -> Dict[str, Any]:
        """Simulate Hacker C2 compromising Device 4 via Internet & demanding high file traffic."""
        with self._lock:
            d4 = self.nodes["device-4"]
            d4["isolated"] = False
            d4["compromised"] = True
            d4["telemetry"].update(
                {
                    "file_req_per_min": 486.0,
                    "outbound_mbps": 88.4,
                    "inbound_mbps": 64.2,
                    "failed_logins": 11,
                    "external_connections": 1,
                    "external_threat": 1,
                    "latency_ms": 124.0,
                }
            )
            score, _, reasons = self.ml.score_telemetry(d4["telemetry"])
            d4["risk_score"] = max(score, 95)
            d4["status"] = "compromised"
            d4["reasons"] = reasons + [
                "Attempting high-volume project file exfiltration from Project File Hub"
            ]

            self.nodes["hacker-c2"]["status"] = "compromised"
            self.nodes["hacker-c2"]["risk_score"] = 99

            # Activate attack edges
            for edge in self.edges:
                if edge["id"] in ("e-hacker-device4", "e-hacker-internet"):
                    edge["status"] = "attack"
                if edge["id"] == "e-hub-device-4":
                    edge["status"] = "attack"

            self.scenario_stage = "attack_detected"
            self.attack_started_at = time.time()
            self.isolated_at = None
            self.resolved_at = None
            self.detection_time_ms = round(self.rng.uniform(95.0, 165.0), 1)

            self._add_event(
                "device-4",
                "AI/ML ALERT: Device 4 compromised via external Hacker C2 (185.220.101.42) — 486 file req/min!",
                "critical",
            )
            self._push_notification(
                title="CRITICAL THREAT: Device 4 Compromised",
                message=(
                    "External Hacker C2 (185.220.101.42) hijacked Device 4 and is demanding "
                    "abnormally high file traffic (486 req/min, 88.4 MB/s) from Project File Hub."
                ),
                severity="critical",
                node_id="device-4",
                action="auto_isolating" if self.auto_isolate else "manual_isolate",
            )
            return self.get_state()

    def _isolate_internal(self, node_id: str, automatic: bool = False) -> None:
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

        # Sever connections to Project File Hub and other internal nodes
        for edge in self.edges:
            if edge["source"] == node_id or edge["target"] == node_id:
                if edge["kind"] != "attack":
                    edge["status"] = "blocked"

        if node_id == "device-4":
            self.scenario_stage = "isolated"
            self.isolated_at = time.time()
            self.files_protected_count += 1284

        mode_txt = "AUTO-ISOLATED by AI Defense" if automatic else "ISOLATED by Operator"
        self._add_event(
            node_id,
            f"{node['label']} {mode_txt}. Hub & project resources locked from lateral access.",
            "warning",
        )
        self._push_notification(
            title=f"{node['label']} Isolated — Hub Secured",
            message=(
                f"{node['label']} has been quarantined from Project File Hub. "
                "Hacker cannot access project files or pivot to Devices 1–3. View Security Report."
            ),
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
        """Remediate compromised device: terminate hacker tunnel, purge malware, restore safe link."""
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
            score, cls, reasons = self.ml.score_telemetry(node["telemetry"])
            node["risk_score"] = score
            node["status"] = cls
            node["reasons"] = reasons

            if node_id == "device-4":
                self.nodes["hacker-c2"]["status"] = "safe"
                self.nodes["hacker-c2"]["risk_score"] = 10
                self.nodes["hacker-c2"]["reasons"] = []
                for edge in self.edges:
                    if edge["id"] in ("e-hacker-device4", "e-hacker-internet"):
                        edge["status"] = "dormant"
                    elif edge["source"] == "device-4" or edge["target"] == "device-4":
                        edge["status"] = "active"
                self.scenario_stage = "resolved"
                self.resolved_at = time.time()
            else:
                for edge in self.edges:
                    if edge["source"] == node_id or edge["target"] == node_id:
                        if edge["kind"] != "attack":
                            edge["status"] = "active"

            self._add_event(
                node_id,
                f"RESOLVED: Hacker C2 tunnel terminated, malware purged on {node['label']}, safe Hub link restored.",
                "success",
            )
            self._push_notification(
                title=f"Issue Resolved: {node['label']} Clean",
                message=(
                    f"Malicious session killed and credentials rotated on {node['label']}. "
                    f"AI Risk Score dropped to {node['risk_score']}/100. Safely reconnected to Project File Hub."
                ),
                severity="success",
                node_id=node_id,
                action="resolved",
            )
            return self.get_state()

    def trigger_random_attack(self) -> Dict[str, Any]:
        """Compromise a random non-core node on the broader network to test general AI detection."""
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
            score, _, reasons = self.ml.score_telemetry(node["telemetry"])
            node["risk_score"] = max(score, 86)
            node["status"] = "compromised"
            node["reasons"] = reasons

            self._add_event(
                target_id,
                f"AI/ML ALERT: Unusual outbound surge detected on {node['label']} (Risk {node['risk_score']}/100).",
                "critical",
            )
            self._push_notification(
                title=f"Anomaly Detected: {node['label']}",
                message=f"ML Isolation Forest flagged {node['label']} ({node['ip']}) with risk {node['risk_score']}/100.",
                severity="critical",
                node_id=target_id,
                action="manual_isolate",
            )
            return self.get_state()

    def reset_simulation(self) -> Dict[str, Any]:
        with self._lock:
            for nid, node in self.nodes.items():
                node["compromised"] = False
                node["isolated"] = False
                node["status"] = "safe"
                node["risk_score"] = self.rng.randint(4, 15)
                node["reasons"] = []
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
            for edge in self.edges:
                if edge["kind"] == "attack" or edge["id"] == "e-hacker-internet":
                    edge["status"] = "dormant"
                else:
                    edge["status"] = "active"
            self.scenario_stage = "normal"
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
            return self.get_state()

    def get_security_report(self) -> Dict[str, Any]:
        with self._lock:
            d4 = self.nodes["device-4"]
            hub = self.nodes["project-hub"]
            peers = [self.nodes["device-1"], self.nodes["device-2"], self.nodes["device-3"]]
            peers_safe = all(p["status"] == "safe" and not p["compromised"] for p in peers)

            if d4["isolated"]:
                containment = "CONTAINED — Device 4 Isolated"
                hacker_access = "BLOCKED (0% Hub Access, 0% Lateral Movement)"
                hub_status = "100% PROTECTED & OPERATIONAL"
            elif d4["compromised"]:
                containment = "ACTIVE THREAT — Isolation Required"
                hacker_access = "EXPOSED — Device 4 actively requesting project files"
                hub_status = "UNDER HIGH FILE TRAFFIC LOAD"
            elif self.scenario_stage == "resolved":
                containment = "RESOLVED — Device 4 Remediated & Restored"
                hacker_access = "TERMINATED (External C2 Tunnel Purged)"
                hub_status = "100% PROTECTED & OPERATIONAL"
            else:
                containment = "HEALTHY — No Active Breaches"
                hacker_access = "NONE — Perimeter Secure"
                hub_status = "100% PROTECTED & OPERATIONAL"

            return {
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "scenario_stage": self.scenario_stage,
                "containment_status": containment,
                "hacker_access_status": hacker_access,
                "hub_status": hub_status,
                "hub_ip": hub["ip"],
                "compromised_device": {
                    "id": d4["id"],
                    "label": d4["label"],
                    "ip": d4["ip"],
                    "risk_score": d4["risk_score"],
                    "isolated": d4["isolated"],
                    "compromised": d4["compromised"],
                    "reasons": d4["reasons"],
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
                "auto_isolate": self.auto_isolate,
                "stats": {
                    "total_nodes": total,
                    "safe_nodes": safe,
                    "suspicious_nodes": suspicious,
                    "compromised_nodes": compromised,
                    "isolated_nodes": isolated,
                    "threats_isolated_total": self.threats_isolated_count,
                    "files_protected": self.files_protected_count,
                    "detection_accuracy": 98.7,
                    "avg_detection_ms": self.detection_time_ms,
                },
                "nodes": nodes_list,
                "edges": self.edges,
                "events": self.events,
                "notifications": self.notifications,
                "telemetry_history": self.telemetry_history,
                "report": self.get_security_report(),
            }
