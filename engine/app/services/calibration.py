"""Validation-fitted probability calibration and calibration metrics shared between training and serving."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss

SUPPORTED_CALIBRATION_METHODS = frozenset({"none", "platt", "isotonic"})


def _to_logit(probs: np.ndarray, eps: float = 1e-6) -> np.ndarray:
    clipped = np.clip(np.asarray(probs, dtype=np.float64), eps, 1.0 - eps)
    return np.log(clipped / (1.0 - clipped))


def expected_calibration_error(y_true_binary: np.ndarray, y_prob: np.ndarray, *, n_bins: int = 10) -> float:
    """Compute Expected Calibration Error (ECE) over uniform confidence bins."""
    y_true = np.asarray(y_true_binary, dtype=np.float64)
    probs = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    if len(y_true) == 0:
        return 0.0
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = float(len(y_true))
    for i in range(n_bins):
        lo, hi = bin_edges[i], bin_edges[i + 1]
        if i == n_bins - 1:
            mask = (probs >= lo) & (probs <= hi)
        else:
            mask = (probs >= lo) & (probs < hi)
        count = int(np.sum(mask))
        if count == 0:
            continue
        acc = float(np.mean(y_true[mask]))
        conf = float(np.mean(probs[mask]))
        ece += (count / n) * abs(acc - conf)
    return round(float(ece), 6)


def calibration_metrics(y_true_binary: np.ndarray, y_prob: np.ndarray) -> dict[str, float]:
    """Return Brier score and ECE for binary attack probabilities."""
    y_true = np.asarray(y_true_binary, dtype=np.int32)
    probs = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    if len(y_true) == 0:
        return {"brier_score": 0.0, "ece": 0.0}
    return {
        "brier_score": round(float(brier_score_loss(y_true, probs)), 6),
        "ece": expected_calibration_error(y_true, probs),
    }


@dataclass
class ProbabilityCalibrator:
    """Post-hoc binary attack probability calibrator fitted strictly on validation predictions."""

    method: str
    estimator: Any | None = None
    benign_labels: tuple[str, ...] = ("BENIGN", "Benign", "0")

    def __post_init__(self) -> None:
        if self.method not in SUPPORTED_CALIBRATION_METHODS:
            raise ValueError(
                f"Unsupported calibration method '{self.method}'. "
                f"Expected one of {sorted(SUPPORTED_CALIBRATION_METHODS)}."
            )

    @classmethod
    def fit(
        cls,
        raw_malicious_probs: np.ndarray,
        y_true_binary: np.ndarray,
        *,
        method: str,
        sample_weight: np.ndarray | None = None,
        benign_labels: tuple[str, ...] = ("BENIGN", "Benign", "0"),
    ) -> "ProbabilityCalibrator":
        """Fit Platt scaling (logit logistic regression) or isotonic regression on validation data."""
        if method not in SUPPORTED_CALIBRATION_METHODS:
            raise ValueError(f"Unsupported calibration method '{method}'.")
        probs = np.clip(np.asarray(raw_malicious_probs, dtype=np.float64), 0.0, 1.0)
        targets = np.asarray(y_true_binary, dtype=np.int32)

        if method == "none":
            return cls(method="none", estimator=None, benign_labels=tuple(benign_labels))

        if len(np.unique(targets)) < 2:
            raise ValueError("Calibration requires both benign and attack samples in validation set.")

        if method == "platt":
            logits = _to_logit(probs).reshape(-1, 1)
            lr = LogisticRegression(C=1.0, solver="lbfgs", max_iter=500)
            lr.fit(logits, targets, sample_weight=sample_weight)
            return cls(method="platt", estimator=lr, benign_labels=tuple(benign_labels))

        iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
        iso.fit(probs, targets, sample_weight=sample_weight)
        return cls(method="isotonic", estimator=iso, benign_labels=tuple(benign_labels))

    def calibrate_malicious_probabilities(self, raw_malicious_probs: np.ndarray) -> np.ndarray:
        """Transform raw malicious probabilities into calibrated attack probabilities."""
        probs = np.clip(np.asarray(raw_malicious_probs, dtype=np.float64), 0.0, 1.0)
        if self.method == "none" or self.estimator is None:
            return probs
        if self.method == "platt":
            logits = _to_logit(probs).reshape(-1, 1)
            cal = self.estimator.predict_proba(logits)[:, 1]
            return np.clip(np.asarray(cal, dtype=np.float64), 0.0, 1.0)
        cal = self.estimator.transform(probs)
        return np.clip(np.asarray(cal, dtype=np.float64), 0.0, 1.0)

    def calibrate_proba_matrix(
        self,
        raw_probs: np.ndarray,
        classes: Sequence[str],
        *,
        label_mapping: dict[str, str] | None = None,
    ) -> np.ndarray:
        """Calibrate the aggregate malicious probability of ``raw_probs`` preserving row simplex."""
        matrix = np.asarray(raw_probs, dtype=np.float64).copy()
        if self.method == "none" or self.estimator is None:
            return matrix

        mapping = label_mapping or {}
        benign_indices = [
            idx
            for idx, cls_name in enumerate(classes)
            if cls_name in self.benign_labels or mapping.get(cls_name, cls_name) in self.benign_labels
        ]
        malicious_indices = [idx for idx in range(len(classes)) if idx not in benign_indices]
        if not benign_indices or not malicious_indices:
            return matrix

        raw_mal = np.clip(1.0 - np.sum(matrix[:, benign_indices], axis=1), 0.0, 1.0)
        cal_mal = self.calibrate_malicious_probabilities(raw_mal)
        cal_ben = np.clip(1.0 - cal_mal, 0.0, 1.0)

        if len(benign_indices) == 1 and len(malicious_indices) == 1:
            matrix[:, malicious_indices[0]] = cal_mal
            matrix[:, benign_indices[0]] = cal_ben
            return matrix

        # Multiclass proportional rescaling of benign vs attack mass while preserving attack subclass ranking
        raw_ben_sum = np.maximum(np.sum(matrix[:, benign_indices], axis=1, keepdims=True), 1e-12)
        matrix[:, benign_indices] = matrix[:, benign_indices] * (cal_ben[:, None] / raw_ben_sum)
        raw_mal_sum = np.sum(matrix[:, malicious_indices], axis=1, keepdims=True)
        for row_i in range(len(matrix)):
            if raw_mal_sum[row_i, 0] > 1e-12:
                matrix[row_i, malicious_indices] *= cal_mal[row_i] / raw_mal_sum[row_i, 0]
            else:
                matrix[row_i, malicious_indices] = cal_mal[row_i] / len(malicious_indices)
        return matrix
