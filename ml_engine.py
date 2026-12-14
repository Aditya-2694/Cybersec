"""
Pure-Python Isolation Forest & Behavioral Anomaly Detection Engine for Project Doomsday.
Computes real anomaly scores (0-100), feature contribution breakdowns, validation metrics
(Precision, Recall, F1, Accuracy), and human-readable AI explanations.
"""

import math
import random
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple


FEATURE_NAMES = [
    "file_req_per_min",
    "outbound_mbps",
    "failed_logins",
    "external_connections",
]

FEATURE_LABELS = {
    "file_req_per_min": "File Req/min",
    "outbound_mbps": "Outbound MB/s",
    "failed_logins": "Failed Logins",
    "external_connections": "External C2",
}


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a Binary Search Tree."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


@dataclass
class _ITreeNode:
    split_attr: int = -1
    split_val: float = 0.0
    left: "_ITreeNode | None" = None
    right: "_ITreeNode | None" = None
    size: int = 0


class IsolationForestModel:
    """Lightweight Isolation Forest trained on normal network telemetry baselines."""

    def __init__(self, n_trees: int = 45, sample_size: int = 64, seed: int = 42, profile: str = "simulated"):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.profile = profile
        self.rng = random.Random(seed)
        self.trees: List[_ITreeNode] = []
        self.height_limit = math.ceil(math.log2(max(sample_size, 2)))
        self.feature_means: List[float] = [0.0] * len(FEATURE_NAMES)
        self.feature_stds: List[float] = [1.0] * len(FEATURE_NAMES)
        self._fit_baseline()
        self.validation_metrics = self.evaluate_validation_set()

    def _generate_normal_training_data(self, count: int = 256) -> List[List[float]]:
        rows: List[List[float]] = []
        for _ in range(count):
            if self.profile == "real_host":
                file_req = max(1.0, self.rng.gauss(14.0, 7.0))
                outbound = max(0.1, self.rng.gauss(2.2, 1.8))
                failed_logins = float(max(0, int(self.rng.expovariate(2.5))))
                ext_conns = float(max(0, int(self.rng.gauss(24.0, 14.0))))
            else:
                file_req = max(1.0, self.rng.gauss(12.0, 4.0))
                outbound = max(0.2, self.rng.gauss(1.6, 0.6))
                failed_logins = float(max(0, int(self.rng.expovariate(2.5))))
                ext_conns = float(max(0, int(self.rng.gauss(0.4, 0.5))))
            rows.append([file_req, outbound, failed_logins, ext_conns])
        return rows

    def _fit_baseline(self) -> None:
        data = self._generate_normal_training_data(256)
        n_features = len(FEATURE_NAMES)
        for i in range(n_features):
            vals = [row[i] for row in data]
            mean = sum(vals) / len(vals)
            var = sum((v - mean) ** 2 for v in vals) / len(vals)
            self.feature_means[i] = mean
            self.feature_stds[i] = max(math.sqrt(var), 0.1)

        self.trees = []
        for _ in range(self.n_trees):
            sample = self.rng.sample(data, min(self.sample_size, len(data)))
            self.trees.append(self._build_tree(sample, 0))

    def _build_tree(self, rows: List[List[float]], depth: int) -> _ITreeNode:
        if depth >= self.height_limit or len(rows) <= 1:
            return _ITreeNode(size=len(rows))

        n_features = len(rows[0])
        attr = self.rng.randrange(n_features)
        col = [r[attr] for r in rows]
        lo, hi = min(col), max(col)
        if lo == hi:
            return _ITreeNode(size=len(rows))

        split_val = self.rng.uniform(lo, hi)
        left_rows = [r for r in rows if r[attr] < split_val]
        right_rows = [r for r in rows if r[attr] >= split_val]
        if not left_rows or not right_rows:
            return _ITreeNode(size=len(rows))

        return _ITreeNode(
            split_attr=attr,
            split_val=split_val,
            left=self._build_tree(left_rows, depth + 1),
            right=self._build_tree(right_rows, depth + 1),
            size=len(rows),
        )

    def _path_length(self, row: List[float], node: _ITreeNode, depth: int) -> float:
        if node.left is None or node.right is None or node.split_attr == -1:
            return depth + _c_factor(node.size)
        if row[node.split_attr] < node.split_val:
            return self._path_length(row, node.left, depth + 1)
        return self._path_length(row, node.right, depth + 1)

    def score_telemetry(self, telemetry: Dict[str, float]) -> Tuple[int, str, List[str], List[Dict[str, Any]]]:
        """
        Evaluate a node's telemetry dictionary and return:
        (risk_score 0..100, classification 'safe'|'suspicious'|'compromised', reasons, contributions)
        """
        vec = [float(telemetry.get(name, 0.0)) for name in FEATURE_NAMES]
        avg_path = sum(self._path_length(vec, t, 0) for t in self.trees) / len(self.trees)
        c_n = _c_factor(self.sample_size)
        iforest_raw = 2.0 ** (-avg_path / c_n) if c_n > 0 else 0.5

        z_scores = [
            max(0.0, (vec[i] - self.feature_means[i]) / self.feature_stds[i])
            for i in range(len(FEATURE_NAMES))
        ]
        max_z = max(z_scores)

        iforest_norm = max(0.0, min(1.0, (iforest_raw - 0.35) / 0.45))
        z_norm = max(0.0, min(1.0, max_z / 12.0))
        combined = 0.55 * iforest_norm + 0.45 * z_norm
        risk_score = int(round(max(2.0, min(99.0, combined * 100.0))))

        # Feature contribution breakdown (normalized percentages)
        total_z = sum(z_scores)
        contributions: List[Dict[str, Any]] = []
        for i, name in enumerate(FEATURE_NAMES):
            pct = int(round((z_scores[i] / total_z) * 100.0)) if total_z > 0.25 else 0
            contributions.append(
                {
                    "feature": name,
                    "label": FEATURE_LABELS[name],
                    "pct": pct,
                    "z_score": round(z_scores[i], 2),
                    "value": round(vec[i], 1),
                }
            )
        contributions.sort(key=lambda item: item["pct"], reverse=True)

        # Explainable AI reasons
        reasons: List[str] = []
        if telemetry.get("file_req_per_min", 0) > 45:
            reasons.append(
                f"Abnormal project file demand: {int(telemetry['file_req_per_min'])} req/min "
                f"(baseline ~{int(self.feature_means[0])} req/min)"
            )
        if telemetry.get("outbound_mbps", 0) > 10:
            reasons.append(
                f"High traffic surge: {telemetry['outbound_mbps']:.1f} MB/s outbound "
                f"(+{int((telemetry['outbound_mbps'] / max(self.feature_means[1], 0.1) - 1) * 100)}% vs baseline)"
            )
        if telemetry.get("external_connections", 0) >= 1 and telemetry.get("external_threat", 0):
            reasons.append("Unauthorized external Internet/Hacker C2 tunnel detected")
        elif self.profile == "real_host" and telemetry.get("external_connections", 0) >= 85:
            reasons.append(f"Unusual external socket burst: {int(telemetry['external_connections'])} active")
        elif self.profile != "real_host" and telemetry.get("external_connections", 0) >= 2:
            reasons.append(f"Unusual external connections: {int(telemetry['external_connections'])} active")
        if telemetry.get("failed_logins", 0) >= 3:
            reasons.append(f"Repeated authentication probes: {int(telemetry['failed_logins'])} failed attempts")

        if risk_score >= 75:
            classification = "compromised"
        elif risk_score >= 45:
            classification = "suspicious"
        else:
            classification = "safe"

        return risk_score, classification, reasons, contributions

    def evaluate_validation_set(self) -> Dict[str, Any]:
        """Run a real labeled validation benchmark on normal + multi-attack telemetry vectors."""
        t0 = time.perf_counter()
        val_rng = random.Random(777)
        samples: List[Tuple[Dict[str, float], bool]] = []

        # 80 labeled normal vectors
        for _ in range(80):
            samples.append(
                (
                    {
                        "file_req_per_min": max(1.0, val_rng.gauss(12.0, 3.8)),
                        "outbound_mbps": max(0.2, val_rng.gauss(1.5, 0.55)),
                        "failed_logins": float(max(0, int(val_rng.expovariate(3.0)))),
                        "external_connections": 0.0,
                        "external_threat": 0.0,
                    },
                    False,
                )
            )

        # 60 labeled attack vectors across exfiltration, worm, brute-force, DDoS
        for i in range(60):
            kind = i % 4
            if kind == 0:  # Exfiltration
                tel = {
                    "file_req_per_min": val_rng.uniform(280.0, 520.0),
                    "outbound_mbps": val_rng.uniform(55.0, 95.0),
                    "failed_logins": float(val_rng.randint(4, 14)),
                    "external_connections": 1.0,
                    "external_threat": 1.0,
                }
            elif kind == 1:  # Lateral worm
                tel = {
                    "file_req_per_min": val_rng.uniform(140.0, 260.0),
                    "outbound_mbps": val_rng.uniform(30.0, 62.0),
                    "failed_logins": float(val_rng.randint(8, 22)),
                    "external_connections": 1.0,
                    "external_threat": 1.0,
                }
            elif kind == 2:  # Brute-force
                tel = {
                    "file_req_per_min": val_rng.uniform(18.0, 40.0),
                    "outbound_mbps": val_rng.uniform(4.0, 14.0),
                    "failed_logins": float(val_rng.randint(35, 95)),
                    "external_connections": 2.0,
                    "external_threat": 1.0,
                }
            else:  # DDoS
                tel = {
                    "file_req_per_min": val_rng.uniform(350.0, 700.0),
                    "outbound_mbps": val_rng.uniform(80.0, 145.0),
                    "failed_logins": float(val_rng.randint(0, 4)),
                    "external_connections": float(val_rng.randint(2, 6)),
                    "external_threat": 1.0,
                }
            samples.append((tel, True))

        tp = fp = tn = fn = 0
        for tel, is_attack in samples:
            score, _, _, _ = self.score_telemetry(tel)
            pred_attack = score >= 45
            if pred_attack and is_attack:
                tp += 1
            elif pred_attack and not is_attack:
                fp += 1
            elif not pred_attack and not is_attack:
                tn += 1
            else:
                fn += 1

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        total = len(samples)
        accuracy = ((tp + tn) / total) * 100.0 if total else 0.0
        precision = (tp / (tp + fp)) * 100.0 if (tp + fp) else 0.0
        recall = (tp / (tp + fn)) * 100.0 if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

        return {
            "accuracy": round(accuracy, 1),
            "precision": round(precision, 1),
            "recall": round(recall, 1),
            "f1_score": round(f1, 1),
            "samples_tested": total,
            "avg_inference_ms": round(elapsed_ms / max(total, 1), 2),
        }
