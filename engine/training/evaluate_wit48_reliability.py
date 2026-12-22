"""Independent model performance and SHAP/LIME reliability evaluation (WIT-48)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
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

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.calibration import calibration_metrics
from app.services.explainer import (
    SHAP_ABSOLUTE_TOLERANCE,
    SHAP_IMPLEMENTATION_VERSION,
    SHAP_RELATIVE_TOLERANCE,
    ShapTreeExplainerService,
)
from app.services.lime_explainer import LimeExplanationService
from app.services.predictor import CatBoostPredictor, ObservationInput
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor
from training.train import split_leakage_free

APPROVED_MODEL_VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
DEFAULT_ARTIFACT_DIR = ENGINE_ROOT / "training" / "artifacts" / APPROVED_MODEL_VERSION
DEFAULT_XAI_FIXTURES_DIR = ENGINE_ROOT / "tests" / "fixtures" / "xai"
DEFAULT_DB_REGISTER_SQL = REPO_ROOT / "docs" / "testing" / "evidence" / "register-approved-model-v1.2.0.sql"
EXPECTED_CORPUS_SHA256 = "32731cbf8747aa4f96d298af4a31d00a9f26d7f36bd0511de96bfa8305e88561"

WIT57_FIXTURE_PATHS: tuple[str, ...] = (
    "normal/xai-normal-dns-01.json",
    "normal/xai-normal-https-02.json",
    "suspicious/xai-suspicious-syn-scan-01.json",
    "suspicious/xai-suspicious-rst-probe-02.json",
)


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of raw file bytes."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_lf_normalized(path: Path) -> str:
    """Compute SHA-256 hex digest after CRLF->LF normalization for cross-OS manifests."""
    normalized = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(normalized).hexdigest()


def load_approved_bundle(
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
) -> tuple[CatBoostPredictor, FlowPreprocessor, FeatureSchemaContract, dict[str, Any]]:
    """Load the frozen approved CatBoost artifact and preprocessor without mutation."""
    resolved_dir = artifact_dir.resolve(strict=True)
    manifest_path = resolved_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Model manifest not found: {manifest_path}")

    manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw_manifest_sha256 = sha256_file(manifest_path)

    predictor = CatBoostPredictor()
    manifest = predictor.load_from_manifest(
        manifest_path,
        trusted_dir=resolved_dir,
        expected_model_version=str(manifest_raw["model_version"]),
        expected_manifest_sha256=raw_manifest_sha256,
    )
    contract = FeatureSchemaContract(
        schema_version=manifest.feature_schema_version or manifest.model_version,
        feature_columns=manifest.feature_schema,
        strict_column_order=bool(manifest.feature_schema_version),
        non_finite_policy="IMPUTE_WITH_ARTIFACT",
        preprocessing_version=manifest.preprocessing_version or "median-imputer-v1",
    )
    if manifest.preprocessing_artifact_path is None:
        raise ValueError("Approved model manifest is missing preprocessing_artifact_path.")
    preprocessor = FlowPreprocessor.from_artifact_file(
        contract,
        manifest.preprocessing_artifact_path,
        expected_sha256=manifest.preprocessing_sha256,
    )
    return predictor, preprocessor, contract, manifest_raw


def verify_artifact_and_registry_consistency(
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
    sql_path: Path = DEFAULT_DB_REGISTER_SQL,
) -> dict[str, Any]:
    """Verify artifact hashes, report consistency, and DB registration SQL parity."""
    resolved_dir = artifact_dir.resolve(strict=True)
    manifest_path = resolved_dir / "manifest.json"
    eval_path = resolved_dir / "evaluation_report.json"
    val_path = resolved_dir / "validation_report.json"
    cm_path = resolved_dir / "confusion_matrix.csv"
    cls_path = resolved_dir / "classification_report.json"

    manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    eval_raw = json.loads(eval_path.read_text(encoding="utf-8"))
    val_raw = json.loads(val_path.read_text(encoding="utf-8"))
    cls_raw = json.loads(cls_path.read_text(encoding="utf-8"))
    cm_df = pd.read_csv(cm_path, index_col=0)

    model_path = resolved_dir / str(manifest_raw["artifact_path"])
    preproc_path = resolved_dir / str(manifest_raw["preprocessing_artifact_path"])
    actual_model_sha = sha256_file(model_path)
    actual_preproc_sha = sha256_file(preproc_path)

    cm_attack_row = cm_df.loc["ATTACK"]
    cm_benign_row = cm_df.loc["BENIGN"]
    cm_matches_eval = (
        int(cm_attack_row["ATTACK"]) == int(eval_raw["true_positive"])
        and int(cm_attack_row["BENIGN"]) == int(eval_raw["false_negative"])
        and int(cm_benign_row["ATTACK"]) == int(eval_raw["false_positive"])
        and int(cm_benign_row["BENIGN"]) == int(eval_raw["true_negative"])
    )

    sql_text = sql_path.read_text(encoding="utf-8") if sql_path.is_file() else ""
    sql_checks = {
        "sql_present": sql_path.is_file(),
        "version_present": APPROVED_MODEL_VERSION in sql_text,
        "artifact_sha256_present": actual_model_sha in sql_text,
        "preprocessing_sha256_present": actual_preproc_sha in sql_text,
        "threshold_present": str(manifest_raw["decision_threshold"]) in sql_text,
        "confusion_counts_present": all(
            str(eval_raw[key]) in sql_text
            for key in ("true_positive", "true_negative", "false_positive", "false_negative")
        ),
        "roc_auc_present": re.search(r"0\.9232242212379663", sql_text) is not None,
        "pr_auc_present": re.search(r"0\.9905989444512383", sql_text) is not None,
    }

    checks = {
        "model_version_match": manifest_raw["model_version"] == eval_raw["model_version"] == val_raw["model_version"] == APPROVED_MODEL_VERSION,
        "artifact_sha256_match": actual_model_sha == manifest_raw["artifact_sha256"],
        "preprocessing_sha256_match": actual_preproc_sha == manifest_raw["preprocessing_sha256"],
        "feature_count": len(manifest_raw["feature_schema"]),
        "class_to_index": manifest_raw["class_to_index"],
        "decision_threshold": manifest_raw["decision_threshold"],
        "confusion_matrix_csv_matches_eval_report": cm_matches_eval,
        "classification_report_matches_eval_report": (
            math.isclose(float(cls_raw["ATTACK"]["f1-score"]), float(eval_raw["f1_score"]), rel_tol=1e-12, abs_tol=1e-12)
            and math.isclose(float(cls_raw["macro avg"]["f1-score"]), float(eval_raw["macro_f1"]), rel_tol=1e-12, abs_tol=1e-12)
            and int(cls_raw["ATTACK"]["support"]) == int(eval_raw["true_positive"]) + int(eval_raw["false_negative"])
            and int(cls_raw["BENIGN"]["support"]) == int(eval_raw["false_positive"]) + int(eval_raw["true_negative"])
        ),
        "sql_checks": sql_checks,
    }

    return {
        "model_version": manifest_raw["model_version"],
        "artifact_sha256": actual_model_sha,
        "artifact_size_bytes": model_path.stat().st_size,
        "preprocessing_sha256": actual_preproc_sha,
        "manifest_raw_sha256": sha256_file(manifest_path),
        "manifest_lf_sha256": sha256_lf_normalized(manifest_path),
        "reported_test_metrics": {
            "rows": int(eval_raw["true_positive"] + eval_raw["true_negative"] + eval_raw["false_positive"] + eval_raw["false_negative"]),
            "true_positive": int(eval_raw["true_positive"]),
            "false_negative": int(eval_raw["false_negative"]),
            "false_positive": int(eval_raw["false_positive"]),
            "true_negative": int(eval_raw["true_negative"]),
            "accuracy": float(eval_raw["accuracy"]),
            "precision": float(eval_raw["precision"]),
            "recall": float(eval_raw["recall"]),
            "f1_score": float(eval_raw["f1_score"]),
            "macro_f1": float(eval_raw["macro_f1"]),
            "weighted_f1": float(eval_raw["weighted_f1"]),
            "balanced_accuracy": float(eval_raw["balanced_accuracy"]),
            "roc_auc": float(eval_raw["roc_auc"]),
            "pr_auc": float(eval_raw["pr_auc"]),
            "false_positive_rate": float(eval_raw["false_positive_rate"]),
            "false_negative_rate": float(eval_raw["false_negative_rate"]),
        },
        "checks": checks,
    }


def load_clean_corpus_splits(
    corpus_csv: Path,
    feature_columns: Sequence[str],
    *,
    expected_sha256: str = EXPECTED_CORPUS_SHA256,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, str]:
    """Load the WIT-57 clean corpus and replay the exact group-disjoint split."""
    if not corpus_csv.is_file():
        raise FileNotFoundError(f"Corpus CSV not found: {corpus_csv}")
    actual_sha256 = sha256_file(corpus_csv)
    if actual_sha256 != expected_sha256:
        raise ValueError(
            f"Corpus SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        )

    df = pd.read_csv(corpus_csv, low_memory=False)
    df["Label"] = df["Label"].astype(str).map(lambda x: "BENIGN" if x == "BENIGN" else "ATTACK")
    return split_leakage_free(
        df,
        label_column="Label",
        group_column="group_id",
        feature_columns=feature_columns,
        split_strategy="group_column",
        test_size=0.18,
        validation_size=0.12,
        random_seed=30,
    )


def recompute_partition_metrics(
    predictor: CatBoostPredictor,
    preprocessor: FlowPreprocessor,
    partition_df: pd.DataFrame,
    *,
    partition_name: str,
) -> dict[str, Any]:
    """Independently compute metrics on a fixed partition without fitting or tuning."""
    manifest = predictor.manifest
    model = predictor.model
    if manifest is None or model is None:
        raise RuntimeError("Predictor must be loaded before evaluation.")
    if len(partition_df) == 0:
        raise ValueError("Evaluation partition must not be empty.")

    X_eval = preprocessor.prepare_dataframe(partition_df[list(manifest.feature_schema)]).features
    classes = [str(c) for c in model.classes_]
    attack_idx = classes.index("ATTACK")

    probs = np.asarray(model.predict_proba(X_eval), dtype=np.float64)
    mal_prob = probs[:, attack_idx]
    y_true_str = partition_df["Label"].astype(str).tolist()
    y_true_bin = np.asarray([0 if lbl == "BENIGN" else 1 for lbl in y_true_str], dtype=int)
    y_pred_bin = (mal_prob >= manifest.decision_threshold).astype(int)
    y_pred_str = ["BENIGN" if pred == 0 else "ATTACK" for pred in y_pred_bin]

    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, pos_label=1, average="binary", zero_division=0.0
    )
    cm_ordered = confusion_matrix(y_true_str, y_pred_str, labels=["ATTACK", "BENIGN"])
    cal = calibration_metrics(y_true_bin, mal_prob)
    per_class = classification_report(
        y_true_str, y_pred_str, labels=["ATTACK", "BENIGN"], output_dict=True, zero_division=0.0
    )

    return {
        "partition": partition_name,
        "rows": int(len(partition_df)),
        "groups": {str(k): int(v) for k, v in partition_df["group_id"].value_counts().to_dict().items()},
        "class_support": {
            "ATTACK": int((y_true_bin == 1).sum()),
            "BENIGN": int((y_true_bin == 0).sum()),
        },
        "class_balance": {
            "attack_ratio": float((y_true_bin == 1).mean()),
            "benign_ratio": float((y_true_bin == 0).mean()),
        },
        "class_order": classes,
        "positive_class": "ATTACK",
        "decision_threshold": float(manifest.decision_threshold),
        "confusion_matrix_labels": ["ATTACK", "BENIGN"],
        "confusion_matrix": [[int(x) for x in row] for row in cm_ordered.tolist()],
        "true_positive": int(tp),
        "false_negative": int(fn),
        "false_positive": int(fp),
        "true_negative": int(tn),
        "accuracy": float(accuracy_score(y_true_str, y_pred_str)),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "macro_f1": float(f1_score(y_true_str, y_pred_str, average="macro", zero_division=0.0)),
        "weighted_f1": float(f1_score(y_true_str, y_pred_str, average="weighted", zero_division=0.0)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true_str, y_pred_str)),
        "roc_auc": float(roc_auc_score(y_true_bin, mal_prob)),
        "pr_auc": float(average_precision_score(y_true_bin, mal_prob)),
        "false_positive_rate": float(fp / (fp + tn)),
        "false_negative_rate": float(fn / (fn + tp)),
        "calibration_brier_score": float(cal["brier_score"]),
        "calibration_ece": float(cal["ece"]),
        "per_class_metrics": per_class,
    }


def _jaccard(a: Sequence[str], b: Sequence[str]) -> float:
    set_a, set_b = set(a), set(b)
    if not set_a and not set_b:
        return 1.0
    return float(len(set_a & set_b) / len(set_a | set_b))


def _rank_spearman(
    names: Sequence[str],
    scores_a: Mapping[str, float],
    scores_b: Mapping[str, float],
) -> float | None:
    vec_a = np.asarray([abs(float(scores_a[name])) for name in names], dtype=np.float64)
    vec_b = np.asarray([abs(float(scores_b[name])) for name in names], dtype=np.float64)
    if np.allclose(vec_a, vec_a[0]) or np.allclose(vec_b, vec_b[0]):
        return None
    corr = spearmanr(vec_a, vec_b).statistic
    return float(corr) if corr is not None and math.isfinite(float(corr)) else None


def _evaluate_lime_background(
    service: LimeExplanationService,
    observation: ObservationInput,
    *,
    model_version: str,
    explained_class: str,
    feature_names: Sequence[str],
    seeds: Sequence[int],
    sample_counts: Sequence[int],
    background_label: str,
) -> dict[str, Any]:
    """Evaluate LIME local fidelity, same-seed determinism, and seed/sample stability."""
    base_seed = seeds[0]
    run_a = service.explain_observation(
        observation,
        expected_model_version=model_version,
        explained_class=explained_class,
        random_seed=base_seed,
        num_samples=2000,
    )
    run_b = service.explain_observation(
        observation,
        expected_model_version=model_version,
        explained_class=explained_class,
        random_seed=base_seed,
        num_samples=2000,
    )
    same_seed_max_diff = max(
        abs(left.weight - right.weight)
        for left, right in zip(run_a.contributions, run_b.contributions, strict=True)
    )

    seed_runs: list[dict[str, Any]] = []
    seed_weight_maps: list[dict[str, float]] = []
    seed_top5: list[list[str]] = []
    seed_top10: list[list[str]] = []

    for seed in seeds:
        res = run_a if seed == base_seed else service.explain_observation(
            observation,
            expected_model_version=model_version,
            explained_class=explained_class,
            random_seed=seed,
            num_samples=2000,
        )
        sorted_items = sorted(res.contributions, key=lambda c: abs(c.weight), reverse=True)
        weight_map = {c.feature: float(c.weight) for c in res.contributions}
        seed_weight_maps.append(weight_map)
        seed_top5.append([c.feature for c in sorted_items[:5]])
        seed_top10.append([c.feature for c in sorted_items[:10]])
        seed_runs.append({
            "seed": seed,
            "num_samples": 2000,
            "model_probability": float(res.model_probability),
            "local_prediction": float(res.local_prediction),
            "surrogate_abs_error": abs(float(res.local_prediction) - float(res.model_probability)),
            "surrogate_out_of_unit_interval": not (0.0 <= float(res.local_prediction) <= 1.0),
            "local_intercept": float(res.local_intercept),
            "local_fidelity_r2": res.local_fidelity,
            "top_5": [
                {"feature": c.feature, "condition": c.condition, "weight": float(c.weight)}
                for c in sorted_items[:5]
            ],
        })

    top5_jaccards = [
        _jaccard(seed_top5[i], seed_top5[j])
        for i in range(len(seeds))
        for j in range(i + 1, len(seeds))
    ]
    top10_jaccards = [
        _jaccard(seed_top10[i], seed_top10[j])
        for i in range(len(seeds))
        for j in range(i + 1, len(seeds))
    ]
    pairwise_spearman = [
        val
        for i in range(len(seeds))
        for j in range(i + 1, len(seeds))
        if (val := _rank_spearman(feature_names, seed_weight_maps[i], seed_weight_maps[j])) is not None
    ]

    sample_runs: list[dict[str, Any]] = []
    for n_samples in sample_counts:
        res = run_a if n_samples == 2000 else service.explain_observation(
            observation,
            expected_model_version=model_version,
            explained_class=explained_class,
            random_seed=base_seed,
            num_samples=n_samples,
        )
        sorted_items = sorted(res.contributions, key=lambda c: abs(c.weight), reverse=True)
        sample_runs.append({
            "num_samples": n_samples,
            "local_fidelity_r2": res.local_fidelity,
            "local_prediction": float(res.local_prediction),
            "surrogate_abs_error": abs(float(res.local_prediction) - float(res.model_probability)),
            "top_5_features": [c.feature for c in sorted_items[:5]],
            "top_5_jaccard_vs_2000": _jaccard([c.feature for c in sorted_items[:5]], seed_top5[0]),
        })

    r2_values = [item["local_fidelity_r2"] for item in seed_runs if item["local_fidelity_r2"] is not None]
    return {
        "background_label": background_label,
        "reference_id": run_a.reference_id,
        "reference_sha256": run_a.reference_sha256,
        "reference_row_count": run_a.reference_row_count,
        "discretizer": run_a.discretizer,
        "kernel_width": float(run_a.kernel_width),
        "output_space": run_a.output_space,
        "same_seed_max_weight_diff": float(same_seed_max_diff),
        "same_seed_reproducible": same_seed_max_diff == 0.0,
        "r2_min": min(r2_values) if r2_values else None,
        "r2_mean": float(np.mean(r2_values)) if r2_values else None,
        "r2_max": max(r2_values) if r2_values else None,
        "max_surrogate_abs_error": max(item["surrogate_abs_error"] for item in seed_runs),
        "any_surrogate_out_of_unit_interval": any(item["surrogate_out_of_unit_interval"] for item in seed_runs),
        "cross_seed_top5_jaccard_mean": float(np.mean(top5_jaccards)) if top5_jaccards else 1.0,
        "cross_seed_top5_jaccard_min": min(top5_jaccards) if top5_jaccards else 1.0,
        "cross_seed_top10_jaccard_mean": float(np.mean(top10_jaccards)) if top10_jaccards else 1.0,
        "cross_seed_abs_spearman_mean": float(np.mean(pairwise_spearman)) if pairwise_spearman else None,
        "seed_runs": seed_runs,
        "sample_sensitivity": sample_runs,
        "default_seed_weight_map": seed_weight_maps[0],
        "default_seed_top5": seed_top5[0],
        "default_seed_top10": seed_top10[0],
    }


def _compare_shap_and_lime(
    feature_names: Sequence[str],
    shap_contribs: Mapping[str, float],
    lime_weights: Mapping[str, float],
) -> dict[str, Any]:
    """Compare SHAP RAW attributions and LIME PROBABILITY surrogate weights without conflating scales."""
    shap_top5 = [k for k, _ in sorted(shap_contribs.items(), key=lambda kv: abs(kv[1]), reverse=True)[:5]]
    shap_top10 = [k for k, _ in sorted(shap_contribs.items(), key=lambda kv: abs(kv[1]), reverse=True)[:10]]
    lime_top5 = [k for k, _ in sorted(lime_weights.items(), key=lambda kv: abs(kv[1]), reverse=True)[:5]]
    lime_top10 = [k for k, _ in sorted(lime_weights.items(), key=lambda kv: abs(kv[1]), reverse=True)[:10]]

    same_sign = 0
    opposite_sign = 0
    top_divergences: list[dict[str, Any]] = []
    shap_ranks = {k: idx + 1 for idx, (k, _) in enumerate(sorted(shap_contribs.items(), key=lambda kv: abs(kv[1]), reverse=True))}
    lime_ranks = {k: idx + 1 for idx, (k, _) in enumerate(sorted(lime_weights.items(), key=lambda kv: abs(kv[1]), reverse=True))}

    for name in feature_names:
        s_val = float(shap_contribs[name])
        l_val = float(lime_weights[name])
        if s_val == 0.0 or l_val == 0.0:
            continue
        if (s_val > 0.0) == (l_val > 0.0):
            same_sign += 1
        else:
            opposite_sign += 1
            if shap_ranks[name] <= 10 or lime_ranks[name] <= 10:
                top_divergences.append({
                    "feature": name,
                    "shap_raw": s_val,
                    "shap_rank": shap_ranks[name],
                    "lime_weight": l_val,
                    "lime_rank": lime_ranks[name],
                })

    return {
        "top_5_shared": [f for f in shap_top5 if f in set(lime_top5)],
        "top_5_jaccard": _jaccard(shap_top5, lime_top5),
        "top_10_shared": [f for f in shap_top10 if f in set(lime_top10)],
        "top_10_jaccard": _jaccard(shap_top10, lime_top10),
        "abs_rank_spearman": _rank_spearman(feature_names, shap_contribs, lime_weights),
        "nonzero_same_direction_count": same_sign,
        "nonzero_opposite_direction_count": opposite_sign,
        "top10_direction_disagreements": sorted(
            top_divergences, key=lambda item: min(item["shap_rank"], item["lime_rank"])
        ),
    }


def load_wit57_observations(
    predictor: CatBoostPredictor,
    preprocessor: FlowPreprocessor,
    fixtures_dir: Path = DEFAULT_XAI_FIXTURES_DIR,
) -> list[tuple[str, str, ObservationInput]]:
    """Load the 4 WIT-57 synthetic XAI reference fixtures."""
    manifest = predictor.manifest
    assert manifest is not None
    items: list[tuple[str, str, ObservationInput]] = []
    for rel in WIT57_FIXTURE_PATHS:
        raw = json.loads((fixtures_dir / rel).read_text(encoding="utf-8"))
        feat_df = preprocessor.prepare_dataframe(
            pd.DataFrame([raw["features"]], columns=manifest.feature_schema)
        ).features
        obs = ObservationInput(
            observation_id=str(raw["observation_id"]),
            flow_index=0,
            features={col: float(feat_df.iloc[0][col]) for col in manifest.feature_schema},
        )
        items.append(("SYNTHETIC_FIXTURE", str(raw["canonical_label"]), obs))
    return items


def select_held_out_observations(
    predictor: CatBoostPredictor,
    preprocessor: FlowPreprocessor,
    test_df: pd.DataFrame,
) -> list[tuple[str, str, ObservationInput]]:
    """Deterministically select normal, suspicious, FP, and FN flows from held-out test."""
    manifest = predictor.manifest
    model = predictor.model
    assert manifest is not None and model is not None
    X_test = preprocessor.prepare_dataframe(test_df[list(manifest.feature_schema)]).features
    classes = [str(c) for c in model.classes_]
    mal_prob = np.asarray(model.predict_proba(X_test), dtype=np.float64)[:, classes.index("ATTACK")]

    criteria: list[tuple[str, Any]] = [
        ("test-ustc-bittorrent-tn-01", (test_df["group_id"] == "ustc_bittorrent") & (test_df["Label"] == "BENIGN") & (mal_prob < 0.2)),
        ("test-ustc-outlook-tn-01", (test_df["group_id"] == "ustc_outlook") & (test_df["Label"] == "BENIGN") & (mal_prob < 0.3)),
        ("test-ctu13-neris-tp-01", (test_df["group_id"] == "ctu13_botnet_43") & (test_df["Label"] == "ATTACK") & (mal_prob > 0.85)),
        ("test-iot23-21-1-tp-01", (test_df["group_id"] == "iot23_malware_21_1") & (test_df["Label"] == "ATTACK") & (mal_prob > 0.85)),
        ("test-heldout-fp-01", (test_df["Label"] == "BENIGN") & (mal_prob >= manifest.decision_threshold)),
        ("test-heldout-fn-01", (test_df["Label"] == "ATTACK") & (mal_prob < manifest.decision_threshold)),
    ]
    selected: list[tuple[str, str, ObservationInput]] = []
    for obs_id, mask in criteria:
        matches = test_df[mask]
        if matches.empty:
            continue
        idx = int(matches.index[0])
        true_lbl = "BENIGN" if test_df.loc[idx, "Label"] == "BENIGN" else "MALICIOUS"
        obs = ObservationInput(
            observation_id=obs_id,
            flow_index=idx,
            features={col: float(X_test.iloc[idx][col]) for col in manifest.feature_schema},
        )
        selected.append(("HELD_OUT_TEST", true_lbl, obs))
    return selected


def evaluate_common_observations(
    predictor: CatBoostPredictor,
    preprocessor: FlowPreprocessor,
    observations: Sequence[tuple[str, str, ObservationInput]],
    *,
    lime_services: Mapping[str, LimeExplanationService],
    seeds: Sequence[int] = (42, 7, 99, 1234, 2026),
    sample_counts: Sequence[int] = (500, 2000, 5000),
) -> list[dict[str, Any]]:
    """Run SHAP and LIME across identical observations and collect reliability metrics."""
    manifest = predictor.manifest
    model = predictor.model
    assert manifest is not None and model is not None

    shap_service = ShapTreeExplainerService.from_predictor(predictor)
    raw_classes = [str(c) for c in model.classes_]
    mapped_classes = [manifest.label_mapping.get(c, c) for c in raw_classes]
    results: list[dict[str, Any]] = []

    for provenance, true_label, obs in observations:
        pred = predictor.predict_observations(
            [obs], expected_model_version=manifest.model_version
        ).predictions[0]
        target_index = mapped_classes.index(pred.predicted_class)

        shap_a = shap_service.explain_observation(
            predictor,
            obs,
            expected_model_version=manifest.model_version,
            explained_class=pred.predicted_class,
            target_class_index=target_index,
            preprocessor=preprocessor,
        )
        shap_b = shap_service.explain_observation(
            predictor,
            obs,
            expected_model_version=manifest.model_version,
            explained_class=pred.predicted_class,
            target_class_index=target_index,
            preprocessor=preprocessor,
        )
        shap_repeat_diff = max(
            abs(shap_a.contributions[col] - shap_b.contributions[col])
            for col in manifest.feature_schema
        )
        shap_tol = shap_a.absolute_tolerance + shap_a.relative_tolerance * abs(shap_a.model_output)
        shap_top5 = sorted(shap_a.contributions.items(), key=lambda kv: abs(kv[1]), reverse=True)[:5]

        lime_reports: dict[str, Any] = {}
        comparisons: dict[str, Any] = {}
        for bg_label, lime_svc in lime_services.items():
            lime_res = _evaluate_lime_background(
                lime_svc,
                obs,
                model_version=manifest.model_version,
                explained_class=pred.predicted_class,
                feature_names=manifest.feature_schema,
                seeds=seeds,
                sample_counts=sample_counts,
                background_label=bg_label,
            )
            default_weights = lime_res.pop("default_seed_weight_map")
            lime_res.pop("default_seed_top5")
            lime_res.pop("default_seed_top10")
            lime_reports[bg_label] = lime_res
            comparisons[bg_label] = _compare_shap_and_lime(
                manifest.feature_schema,
                shap_a.contributions,
                default_weights,
            )

        results.append({
            "observation_id": obs.observation_id,
            "provenance": provenance,
            "true_label": true_label,
            "predicted_class": pred.predicted_class,
            "canonical_label": pred.canonical_label,
            "malicious_probability": float(pred.malicious_probability),
            "confidence": float(pred.confidence),
            "model_version": manifest.model_version,
            "target_class_index": target_index,
            "shap": {
                "method_version": shap_a.shap_version,
                "implementation_version": SHAP_IMPLEMENTATION_VERSION,
                "output_space": shap_a.output_space,
                "feature_perturbation": shap_a.feature_perturbation,
                "approximate": shap_a.approximate,
                "baseline": float(shap_a.base_value),
                "model_output": float(shap_a.model_output),
                "sigmoid_model_output": float(1.0 / (1.0 + math.exp(-shap_a.model_output))),
                "additivity_residual": float(shap_a.additivity_residual),
                "abs_additivity_residual": abs(float(shap_a.additivity_residual)),
                "tolerance": float(shap_tol),
                "additivity_validated": bool(shap_a.additivity_validated),
                "repeat_run_max_diff": float(shap_repeat_diff),
                "top_5": [{"feature": k, "value": float(v)} for k, v in shap_top5],
            },
            "lime": lime_reports,
            "comparison": comparisons,
        })
    return results


def build_wit48_report(
    *,
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
    fixtures_dir: Path = DEFAULT_XAI_FIXTURES_DIR,
    corpus_csv: Path | None = None,
    seeds: Sequence[int] = (42, 7, 99, 1234, 2026),
    sample_counts: Sequence[int] = (500, 2000, 5000),
) -> dict[str, Any]:
    """Execute the complete WIT-48 independent model + SHAP/LIME reliability evaluation."""
    predictor, preprocessor, contract, manifest_raw = load_approved_bundle(artifact_dir)
    consistency = verify_artifact_and_registry_consistency(artifact_dir)

    synth_bg_df = preprocessor.prepare_dataframe(
        pd.read_csv(fixtures_dir / "background_reference.csv")[list(contract.feature_columns)]
    ).features
    lime_services: dict[str, LimeExplanationService] = {
        "synthetic_wit57_8row": LimeExplanationService(
            predictor,
            synth_bg_df,
            reference_id="synthetic-wit57-8row",
            reference_model_version=manifest_raw["model_version"],
        )
    }

    observations = load_wit57_observations(predictor, preprocessor, fixtures_dir)
    held_out_eval: dict[str, Any] | None = None
    validation_eval: dict[str, Any] | None = None

    if corpus_csv is not None:
        train_df, val_df, test_df, split_strategy = load_clean_corpus_splits(
            corpus_csv, contract.feature_columns
        )
        train_groups = set(train_df["group_id"].astype(str).unique())
        val_groups = set(val_df["group_id"].astype(str).unique())
        test_groups = set(test_df["group_id"].astype(str).unique())
        if (train_groups & test_groups) or (val_groups & test_groups) or (train_groups & val_groups):
            raise RuntimeError("Group leakage detected across train/validation/test splits.")

        held_out_eval = recompute_partition_metrics(
            predictor, preprocessor, test_df, partition_name="test"
        )
        held_out_eval["split_strategy"] = split_strategy
        held_out_eval["corpus_sha256"] = EXPECTED_CORPUS_SHA256
        held_out_eval["disjoint_group_check_passed"] = True

        validation_eval = recompute_partition_metrics(
            predictor, preprocessor, val_df, partition_name="validation"
        )

        # Sample LIME reference strictly from X_train only (never val_df or test_df).
        bg_train_raw = pd.concat(
            [
                train_df[train_df["Label"] == "BENIGN"].sample(n=250, random_state=42),
                train_df[train_df["Label"] == "ATTACK"].sample(n=250, random_state=42),
            ],
            ignore_index=True,
        )
        bg_train = preprocessor.prepare_dataframe(
            bg_train_raw[list(contract.feature_columns)]
        ).features
        lime_services["train_split_stratified_500"] = LimeExplanationService(
            predictor,
            bg_train,
            reference_id="train-split-stratified-500",
            reference_model_version=manifest_raw["model_version"],
        )
        observations.extend(select_held_out_observations(predictor, preprocessor, test_df))

    common_evaluations = evaluate_common_observations(
        predictor,
        preprocessor,
        observations,
        lime_services=lime_services,
        seeds=seeds,
        sample_counts=sample_counts,
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ticket": "WIT-48",
        "model_consistency": consistency,
        "held_out_test_recomputed": held_out_eval,
        "validation_recomputed": validation_eval,
        "xai_protocol": {
            "shap": {
                "output_space": "RAW",
                "feature_perturbation": "TREE_PATH_DEPENDENT",
                "approximate": False,
                "absolute_tolerance": SHAP_ABSOLUTE_TOLERANCE,
                "relative_tolerance": SHAP_RELATIVE_TOLERANCE,
            },
            "lime": {
                "output_space": "PROBABILITY",
                "discretizer": "quartile",
                "feature_selection": "none",
                "seeds_tested": list(seeds),
                "sample_counts_tested": list(sample_counts),
            },
        },
        "common_observations": common_evaluations,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WIT-48 independent model and SHAP/LIME evaluation")
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_XAI_FIXTURES_DIR)
    parser.add_argument("--corpus-csv", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args(argv)

    report = build_wit48_report(
        artifact_dir=args.artifact_dir,
        fixtures_dir=args.fixtures_dir,
        corpus_csv=args.corpus_csv,
    )
    rendered = json.dumps(report, indent=2)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
