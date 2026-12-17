"""Evaluation and reporting utilities for WIT-46 (aligned with model_evaluations)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)

from app.services.calibration import calibration_metrics as compute_calibration_metrics


@dataclass(frozen=True)
class EvaluationReport:
    """Evaluation summary aligned with PostgreSQL ``model_evaluations``."""

    model_version: str
    dataset_name: str
    dataset_version: str
    split_strategy: str
    decision_threshold: float
    true_positive: int
    true_negative: int
    false_positive: int
    false_negative: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate_per_1000: float | None
    roc_auc: float | None
    pr_auc: float | None
    per_class_metrics: Mapping[str, Any]
    protocol: Mapping[str, Any]
    limitations: tuple[str, ...]
    evaluated_at: str
    multiclass_accuracy: float | None = None
    macro_f1: float | None = None
    weighted_f1: float | None = None
    balanced_accuracy: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None
    multiclass_roc_auc_ovr: float | None = None
    confusion_matrix_labels: tuple[str, ...] = ()
    confusion_matrix_values: tuple[tuple[int, ...], ...] = ()
    inference_benchmark: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "dataset_name": self.dataset_name,
            "dataset_version": self.dataset_version,
            "split_strategy": self.split_strategy,
            "decision_threshold": self.decision_threshold,
            "true_positive": self.true_positive,
            "true_negative": self.true_negative,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "false_positive_rate_per_1000": self.false_positive_rate_per_1000,
            "roc_auc": self.roc_auc,
            "pr_auc": self.pr_auc,
            "multiclass_accuracy": self.multiclass_accuracy,
            "macro_f1": self.macro_f1,
            "weighted_f1": self.weighted_f1,
            "balanced_accuracy": self.balanced_accuracy,
            "multiclass_roc_auc_ovr": self.multiclass_roc_auc_ovr,
            "confusion_matrix_labels": list(self.confusion_matrix_labels),
            "confusion_matrix": [list(row) for row in self.confusion_matrix_values],
            "inference_benchmark": dict(self.inference_benchmark),
            "per_class_metrics": dict(self.per_class_metrics),
            "protocol": dict(self.protocol),
            "limitations": list(self.limitations),
            "evaluated_at": self.evaluated_at,
        }


def evaluate_classifier(
    model: CatBoostClassifier,
    X_test: pd.DataFrame,
    y_test: Sequence[str],
    *,
    model_version: str,
    dataset_name: str,
    dataset_version: str,
    split_strategy: str,
    benign_labels: Sequence[str] = ("BENIGN",),
    decision_threshold: float = 0.5,
    calibrator: Any | None = None,
    protocol: Mapping[str, Any] | None = None,
    limitations: Sequence[str] = (),
) -> EvaluationReport:
    """Evaluate a fitted CatBoost model on a held-out test set."""
    if len(X_test) == 0 or len(X_test) != len(y_test):
        raise ValueError("X_test and y_test must be non-empty and equal length.")

    classes = [str(c) for c in model.classes_]
    benign_set = set(benign_labels)
    benign_indices = [idx for idx, cls in enumerate(classes) if cls in benign_set]
    if not benign_indices:
        raise ValueError("Model classes do not include any label in benign_labels.")

    t_start = time.perf_counter()
    probs = np.asarray(model.predict_proba(X_test), dtype=np.float64)
    if calibrator is not None and getattr(calibrator, "method", "none") != "none":
        probs = calibrator.calibrate_proba_matrix(probs, classes)
    infer_seconds = max(time.perf_counter() - t_start, 1e-9)
    benign_prob = np.sum(probs[:, benign_indices], axis=1)
    malicious_prob = np.clip(1.0 - benign_prob, 0.0, 1.0)

    y_true_str = [str(lbl) for lbl in y_test]
    y_true_bin = np.asarray([0 if lbl in benign_set else 1 for lbl in y_true_str], dtype=int)

    if len(classes) == 2:
        y_pred_bin = (malicious_prob >= decision_threshold).astype(int)
        y_pred_str = [
            classes[benign_indices[0]] if pred == 0 else [c for c in classes if c not in benign_set][0]
            for pred in y_pred_bin
        ]
    else:
        winning_idx = np.argmax(probs, axis=1)
        y_pred_str = [classes[idx] for idx in winning_idx]
        y_pred_bin = np.asarray(
            [
                1 if (pred not in benign_set or mal_p >= decision_threshold) else 0
                for pred, mal_p in zip(y_pred_str, malicious_prob)
            ],
            dtype=int,
        )

    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, pos_label=1, average="binary", zero_division=0.0
    )
    accuracy = float((tp + tn) / (tp + tn + fp + fn))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else None
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else None
    fpr_per_1000 = float(fpr * 1000.0) if fpr is not None else None

    has_both_classes = len(np.unique(y_true_bin)) == 2
    roc_auc = float(roc_auc_score(y_true_bin, malicious_prob)) if has_both_classes else None
    pr_auc = float(average_precision_score(y_true_bin, malicious_prob)) if has_both_classes else None

    multiclass_acc = float(accuracy_score(y_true_str, y_pred_str))
    macro_f1 = float(f1_score(y_true_str, y_pred_str, average="macro", zero_division=0.0))
    weighted_f1 = float(f1_score(y_true_str, y_pred_str, average="weighted", zero_division=0.0))
    bal_acc = float(balanced_accuracy_score(y_true_str, y_pred_str))

    multiclass_roc_auc: float | None = None
    if len(classes) > 2 and set(y_true_str) == set(classes):
        try:
            multiclass_roc_auc = float(
                roc_auc_score(y_true_str, probs, multi_class="ovr", average="macro", labels=classes)
            )
        except ValueError:
            multiclass_roc_auc = None

    cm_labels = sorted(set(classes) | set(y_true_str) | set(y_pred_str))
    cm = confusion_matrix(y_true_str, y_pred_str, labels=cm_labels)
    per_class = classification_report(
        y_true_str, y_pred_str, labels=cm_labels, output_dict=True, zero_division=0.0
    )
    n_rows = len(X_test)
    inference_bench = {
        "rows": n_rows,
        "total_seconds": round(infer_seconds, 6),
        "avg_ms_per_flow": round((infer_seconds * 1000.0) / n_rows, 6),
        "flows_per_second": round(n_rows / infer_seconds, 2),
    }

    return EvaluationReport(
        model_version=model_version,
        dataset_name=dataset_name,
        dataset_version=dataset_version,
        split_strategy=split_strategy,
        decision_threshold=float(decision_threshold),
        true_positive=int(tp),
        true_negative=int(tn),
        false_positive=int(fp),
        false_negative=int(fn),
        accuracy=accuracy,
        precision=float(precision),
        recall=float(recall),
        f1_score=float(f1),
        false_positive_rate_per_1000=fpr_per_1000,
        roc_auc=roc_auc,
        pr_auc=pr_auc,
        per_class_metrics=per_class,
        protocol=dict(protocol or {}),
        limitations=tuple(limitations),
        evaluated_at=datetime.now(timezone.utc).isoformat(),
        multiclass_accuracy=multiclass_acc,
        macro_f1=macro_f1,
        weighted_f1=weighted_f1,
        balanced_accuracy=bal_acc,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        multiclass_roc_auc_ovr=multiclass_roc_auc,
        confusion_matrix_labels=tuple(cm_labels),
        confusion_matrix_values=tuple(tuple(int(x) for x in row) for row in cm.tolist()),
        inference_benchmark=inference_bench,
    )


def write_evaluation_report(report: EvaluationReport, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")


def write_structured_evaluation_outputs(
    test_report: EvaluationReport,
    output_dir: Path,
    *,
    validation_report: EvaluationReport | None = None,
) -> None:
    """Write structured evaluation artifacts (metrics, classification report, confusion matrix)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "classification_report.json").write_text(
        json.dumps(dict(test_report.per_class_metrics), indent=2),
        encoding="utf-8",
    )
    cm_df = pd.DataFrame(
        [list(row) for row in test_report.confusion_matrix_values],
        index=list(test_report.confusion_matrix_labels),
        columns=list(test_report.confusion_matrix_labels),
    )
    cm_df.to_csv(output_dir / "confusion_matrix.csv", index=True)
    metrics_payload: dict[str, Any] = {
        "test": test_report.to_dict(),
    }
    if validation_report is not None:
        metrics_payload["validation"] = validation_report.to_dict()
    (output_dir / "metrics.json").write_text(
        json.dumps(metrics_payload, indent=2),
        encoding="utf-8",
    )
