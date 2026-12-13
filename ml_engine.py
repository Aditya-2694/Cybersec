"""
Pure-Python Isolation Forest & Behavioral Anomaly Detection Engine for Project Doomsday.
Computes real anomaly scores (0-100) and human-readable AI explanations from node telemetry.
"""

import math
import random
from dataclasses import dataclass
from typing import Dict, List, Tuple


FEATURE_NAMES = [
    "file_req_per_min",
    "outbound_mbps",
    "failed_logins",
    "external_connections",
]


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

    def __init__(self, n_trees: int = 40, sample_size: int = 64, seed: int = 42):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.rng = random.Random(seed)
        self.trees: List[_ITreeNode] = []
        self.height_limit = math.ceil(math.log2(max(sample_size, 2)))
        self.feature_means: List[float] = [0.0] * len(FEATURE_NAMES)
        self.feature_stds: List[float] = [1.0] * len(FEATURE_NAMES)
        self._fit_baseline()

    def _generate_normal_training_data(self, count: int = 256) -> List[List[float]]:
        rows: List[List[float]] = []
        for _ in range(count):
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

    def score_telemetry(self, telemetry: Dict[str, float]) -> Tuple[int, str, List[str]]:
        """
        Evaluate a node's telemetry dictionary and return:
        (risk_score 0..100, classification 'safe'|'suspicious'|'compromised', reasons)
        """
        vec = [float(telemetry.get(name, 0.0)) for name in FEATURE_NAMES]
        avg_path = sum(self._path_length(vec, t, 0) for t in self.trees) / len(self.trees)
        c_n = _c_factor(self.sample_size)
        iforest_raw = 2.0 ** (-avg_path / c_n) if c_n > 0 else 0.5

        # Combine Isolation Forest score with standardized behavioral deviation
        z_scores = [
            max(0.0, (vec[i] - self.feature_means[i]) / self.feature_stds[i])
            for i in range(len(FEATURE_NAMES))
        ]
        max_z = max(z_scores)

        # Calibrate into a crisp 0-100 risk score
        iforest_norm = max(0.0, min(1.0, (iforest_raw - 0.35) / 0.45))
        z_norm = max(0.0, min(1.0, max_z / 12.0))
        combined = 0.55 * iforest_norm + 0.45 * z_norm
        risk_score = int(round(max(2.0, min(99.0, combined * 100.0))))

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
        elif telemetry.get("external_connections", 0) >= 2:
            reasons.append(f"Unusual external connections: {int(telemetry['external_connections'])} active")
        if telemetry.get("failed_logins", 0) >= 3:
            reasons.append(f"Repeated authentication probes: {int(telemetry['failed_logins'])} failed attempts")

        if risk_score >= 75:
            classification = "compromised"
        elif risk_score >= 45:
            classification = "suspicious"
        else:
            classification = "safe"

        return risk_score, classification, reasons
