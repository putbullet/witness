"""WIT-64 (T30) reproducible model evaluation verifier against official artifacts."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

import pandas as pd

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from training.evaluate import EvaluationReport, evaluate_classifier
from training.evaluate_wit48_reliability import (
    APPROVED_MODEL_VERSION,
    DEFAULT_ARTIFACT_DIR,
    DEFAULT_DB_REGISTER_SQL,
    EXPECTED_CORPUS_SHA256,
    load_approved_bundle,
    load_clean_corpus_splits,
    verify_artifact_and_registry_consistency,
)

SCALAR_TOLERANCE = 1e-12
SCALAR_KEYS: tuple[str, ...] = (
    "true_positive",
    "true_negative",
    "false_positive",
    "false_negative",
    "accuracy",
    "precision",
    "recall",
    "f1_score",
    "false_positive_rate",
    "false_negative_rate",
    "roc_auc",
    "pr_auc",
    "macro_f1",
    "weighted_f1",
    "balanced_accuracy",
)


def _compare_metric(published: float | int, reproduced: float | int, *, tol: float = SCALAR_TOLERANCE) -> dict[str, Any]:
    pub_f = float(published)
    rep_f = float(reproduced)
    abs_diff = abs(rep_f - pub_f)
    rel_diff = (abs_diff / abs(pub_f)) if pub_f != 0.0 else (0.0 if abs_diff == 0.0 else None)
    return {
        "published": published,
        "reproduced": reproduced,
        "abs_diff": abs_diff,
        "rel_diff": rel_diff,
        "tolerance": tol,
        "within_tolerance": math.isfinite(abs_diff) and abs_diff <= tol,
    }


def verify_sql_view_derivations(
    eval_raw: Mapping[str, Any],
    sql_path: Path = DEFAULT_DB_REGISTER_SQL,
) -> dict[str, Any]:
    """Verify V6 PostgreSQL model_evaluation_metrics view math against evaluation_report.json."""
    tp = int(eval_raw["true_positive"])
    tn = int(eval_raw["true_negative"])
    fp = int(eval_raw["false_positive"])
    fn = int(eval_raw["false_negative"])
    total = tp + tn + fp + fn

    derived_accuracy = (tp + tn) / total if total > 0 else None
    derived_precision = tp / (tp + fp) if (tp + fp) > 0 else None
    derived_recall = tp / (tp + fn) if (tp + fn) > 0 else None
    derived_f1 = (2.0 * tp) / (2.0 * tp + fp + fn) if (2 * tp + fp + fn) > 0 else None

    sql_text = sql_path.read_text(encoding="utf-8") if sql_path.is_file() else ""
    return {
        "sql_file": str(sql_path.relative_to(REPO_ROOT)) if sql_path.is_file() else None,
        "sql_counts_present": all(str(v) in sql_text for v in (tp, tn, fp, fn)),
        "accuracy": _compare_metric(float(eval_raw["accuracy"]), derived_accuracy or 0.0),
        "precision": _compare_metric(float(eval_raw["precision"]), derived_precision or 0.0),
        "recall": _compare_metric(float(eval_raw["recall"]), derived_recall or 0.0),
        "f1_score": _compare_metric(float(eval_raw["f1_score"]), derived_f1 or 0.0),
    }


def _compare_partition_report(
    published: Mapping[str, Any],
    reproduced: EvaluationReport,
    *,
    tol: float = SCALAR_TOLERANCE,
) -> dict[str, Any]:
    rep_dict = reproduced.to_dict()
    scalar_comparison = {
        key: _compare_metric(published[key], rep_dict[key], tol=tol)
        for key in SCALAR_KEYS
    }
    per_class_comparison: dict[str, Any] = {}
    for cls_name in ("ATTACK", "BENIGN"):
        pub_cls = published["per_class_metrics"][cls_name]
        rep_cls = rep_dict["per_class_metrics"][cls_name]
        per_class_comparison[cls_name] = {
            metric: _compare_metric(pub_cls[metric], rep_cls[metric], tol=tol)
            for metric in ("precision", "recall", "f1-score", "support")
        }

    all_passed = (
        all(item["within_tolerance"] for item in scalar_comparison.values())
        and all(
            item["within_tolerance"]
            for cls_metrics in per_class_comparison.values()
            for item in cls_metrics.values()
        )
        and list(published["confusion_matrix_labels"]) == list(rep_dict["confusion_matrix_labels"])
        and list(published["confusion_matrix"]) == list(rep_dict["confusion_matrix"])
    )
    return {
        "all_within_tolerance": all_passed,
        "positive_class": "ATTACK",
        "confusion_matrix_labels_match": list(published["confusion_matrix_labels"]) == list(rep_dict["confusion_matrix_labels"]),
        "confusion_matrix_match": list(published["confusion_matrix"]) == list(rep_dict["confusion_matrix"]),
        "confusion_matrix": {
            "labels": list(rep_dict["confusion_matrix_labels"]),
            "published": published["confusion_matrix"],
            "reproduced": rep_dict["confusion_matrix"],
        },
        "scalars": scalar_comparison,
        "per_class": per_class_comparison,
    }


def verify_reproducibility(
    *,
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
    corpus_csv: Path | None = None,
) -> dict[str, Any]:
    """Run WIT-64 reproducibility checks against frozen v1.2.0 artifacts and optional corpus."""
    resolved_dir = artifact_dir.resolve(strict=True)
    eval_raw = json.loads((resolved_dir / "evaluation_report.json").read_text(encoding="utf-8"))
    val_raw = json.loads((resolved_dir / "validation_report.json").read_text(encoding="utf-8"))
    consistency = verify_artifact_and_registry_consistency(resolved_dir)
    sql_view = verify_sql_view_derivations(eval_raw)

    reproduced_partitions: dict[str, Any] = {}
    corpus_verified = False
    if corpus_csv is not None:
        predictor, preprocessor, contract, manifest_raw = load_approved_bundle(resolved_dir)
        assert predictor.model is not None and predictor.manifest is not None
        train_df, val_df, test_df, split_strategy = load_clean_corpus_splits(
            corpus_csv,
            contract.feature_columns,
            expected_sha256=EXPECTED_CORPUS_SHA256,
        )
        train_groups = set(train_df["group_id"].astype(str).unique())
        val_groups = set(val_df["group_id"].astype(str).unique())
        test_groups = set(test_df["group_id"].astype(str).unique())
        if (train_groups & test_groups) or (val_groups & test_groups) or (train_groups & val_groups):
            raise RuntimeError("Group leakage detected across train/validation/test splits.")

        for part_name, part_df, published_raw in (
            ("test", test_df, eval_raw),
            ("validation", val_df, val_raw),
        ):
            X_part = preprocessor.prepare_dataframe(part_df[list(contract.feature_columns)]).features
            y_part = part_df["Label"].astype(str).tolist()
            rep = evaluate_classifier(
                predictor.model,
                X_part,
                y_part,
                model_version=predictor.manifest.model_version,
                dataset_name=str(manifest_raw["training_dataset"]),
                dataset_version=str(manifest_raw["training_dataset_version"]),
                split_strategy=split_strategy,
                benign_labels=predictor.manifest.benign_labels,
                decision_threshold=predictor.manifest.decision_threshold,
            )
            reproduced_partitions[part_name] = {
                "rows": len(part_df),
                "groups": {str(k): int(v) for k, v in part_df["group_id"].value_counts().to_dict().items()},
                **_compare_partition_report(published_raw, rep),
            }
        corpus_verified = True

    return {
        "ticket": "WIT-64",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": APPROVED_MODEL_VERSION,
        "artifact_consistency": consistency,
        "sql_view_derivations": sql_view,
        "corpus_verified": corpus_verified,
        "corpus_sha256": EXPECTED_CORPUS_SHA256 if corpus_verified else None,
        "reproduced_partitions": reproduced_partitions,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WIT-64 reproducible evaluation verifier")
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--corpus-csv", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args(argv)

    result = verify_reproducibility(artifact_dir=args.artifact_dir, corpus_csv=args.corpus_csv)
    rendered = json.dumps(result, indent=2)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
