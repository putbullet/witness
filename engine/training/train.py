"""Reproducible CatBoost training scaffold for WIT-46 (T12).

Status:
    BLOCKED by WIT-45 (dataset preparation) and pending collective WIT-44
    model/schema approval. This module refuses to run on placeholder config
    and never invents dataset paths or evaluation metrics.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from importlib.metadata import PackageNotFoundError, version as pkg_version
import json
from pathlib import Path
import platform
import random
import time
from typing import Any, Mapping, Sequence

from catboost import CatBoostClassifier
import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import GroupShuffleSplit, StratifiedShuffleSplit

from app.services.calibration import (
    SUPPORTED_CALIBRATION_METHODS,
    ProbabilityCalibrator,
    calibration_metrics,
)
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor
from training.evaluate import (
    EvaluationReport,
    evaluate_classifier,
    write_evaluation_report,
    write_structured_evaluation_outputs,
)

SUPPORTED_TARGET_MODES = frozenset({"binary", "multiclass"})
SUPPORTED_SPLIT_STRATEGIES = frozenset({"group_column", "feature_hash_group", "stratified"})


class TrainingConfigurationError(Exception):
    """Raised when training config is incomplete or blocked by unmet dependencies."""


@dataclass(frozen=True)
class TrainingConfig:
    """Validated training run configuration."""

    status: str
    model_version: str
    dataset_name: str
    dataset_version: str
    source_path: Path
    output_dir: Path
    feature_columns: tuple[str, ...]
    label_column: str
    label_path: Path | None = None
    readme_path: Path | None = None
    group_column: str | None = None
    sample_weight_column: str | None = None
    excluded_columns: tuple[str, ...] = ()
    split_strategy: str = "feature_hash_group"
    target_mode: str = "multiclass"
    benign_labels: tuple[str, ...] = ("BENIGN", "Benign", "0")
    extractor_name: str = "cicflowmeter"
    extractor_version: str = "0.5.0"
    preprocessing_version: str = "median-imputer-v1"
    random_seed: int = 42
    test_size: float = 0.2
    validation_size: float = 0.15
    decision_threshold: float = 0.5
    iterations: int = 500
    learning_rate: float = 0.05
    depth: int = 6
    l2_leaf_reg: float = 5.0
    early_stopping_rounds: int = 50
    auto_class_weights: str | None = "Balanced"
    thread_count: int = -1
    exclude_conflicting_feature_hash_groups: bool = False
    model_name: str | None = None
    feature_schema_version: str | None = None
    calibration_method: str = "none"
    label_mapping_overrides: Mapping[str, str] = field(default_factory=dict)
    limitations: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.target_mode not in SUPPORTED_TARGET_MODES:
            raise ValueError(f"Unsupported target_mode '{self.target_mode}'.")
        if self.split_strategy not in SUPPORTED_SPLIT_STRATEGIES:
            raise ValueError(f"Unsupported split_strategy '{self.split_strategy}'.")
        if self.calibration_method not in SUPPORTED_CALIBRATION_METHODS:
            raise ValueError(f"Unsupported calibration_method '{self.calibration_method}'.")

    @classmethod
    def from_json_file(cls, config_path: Path) -> "TrainingConfig":
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        status = str(raw.get("status", "BLOCKED"))
        if status != "READY_FOR_TRAINING":
            raise TrainingConfigurationError(
                f"Training run aborted because config status is '{status}'. "
                "WIT-45 dataset preparation and WIT-44 team approval must complete first."
            )
        source_raw = raw.get("source_path")
        output_raw = raw.get("output_dir")
        if not source_raw or not output_raw:
            raise TrainingConfigurationError("source_path and output_dir must be configured.")
        label_raw = raw.get("label_path")
        readme_raw = raw.get("readme_path")
        return cls(
            status=status,
            model_version=str(raw["model_version"]),
            dataset_name=str(raw["dataset_name"]),
            dataset_version=str(raw["dataset_version"]),
            source_path=Path(source_raw),
            output_dir=Path(output_raw),
            feature_columns=tuple(str(c) for c in raw["feature_columns"]),
            label_column=str(raw["label_column"]),
            label_path=Path(label_raw) if label_raw else None,
            readme_path=Path(readme_raw) if readme_raw else None,
            group_column=raw.get("group_column"),
            sample_weight_column=raw.get("sample_weight_column"),
            excluded_columns=tuple(str(c) for c in raw.get("excluded_columns", ())),
            split_strategy=str(raw.get("split_strategy", "feature_hash_group")),
            target_mode=str(raw.get("target_mode", "multiclass")),
            benign_labels=tuple(str(lbl) for lbl in raw.get("benign_labels", ["BENIGN", "Benign", "0"])),
            extractor_name=str(raw.get("extractor_name", "cicflowmeter")),
            extractor_version=str(raw.get("extractor_version", "0.5.0")),
            preprocessing_version=str(raw.get("preprocessing_version", "median-imputer-v1")),
            random_seed=int(raw.get("random_seed", 42)),
            test_size=float(raw.get("test_size", 0.2)),
            validation_size=float(raw.get("validation_size", 0.15)),
            decision_threshold=float(raw.get("decision_threshold", 0.5)),
            iterations=int(raw.get("iterations", 500)),
            learning_rate=float(raw.get("learning_rate", 0.05)),
            depth=int(raw.get("depth", 6)),
            l2_leaf_reg=float(raw.get("l2_leaf_reg", 5.0)),
            early_stopping_rounds=int(raw.get("early_stopping_rounds", 50)),
            auto_class_weights=(
                str(raw["auto_class_weights"])
                if raw.get("auto_class_weights") is not None
                else None
            ),
            thread_count=int(raw.get("thread_count", -1)),
            exclude_conflicting_feature_hash_groups=bool(
                raw.get("exclude_conflicting_feature_hash_groups", False)
            ),
            model_name=str(raw["model_name"]) if raw.get("model_name") is not None else None,
            feature_schema_version=(
                str(raw["feature_schema_version"]) if raw.get("feature_schema_version") is not None else None
            ),
            calibration_method=str(raw.get("calibration_method", "none")),
            label_mapping_overrides={
                str(k): str(v) for k, v in dict(raw.get("label_mapping_overrides", {})).items()
            },
            limitations=tuple(str(item) for item in raw.get("limitations", [])),
        )


def parse_readme_label_mapping(readme_path: Path) -> dict[str, str]:
    """Parse tab/space-separated '<Name> <Code>' lines from CIC-UNSW-NB15 Readme.txt."""
    mapping: dict[str, str] = {}
    for line in readme_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].isdigit():
            mapping[parts[1]] = parts[0]
    if not mapping:
        raise ValueError(f"No label mappings parsed from {readme_path}.")
    return mapping


def load_training_dataframe(config: TrainingConfig) -> tuple[pd.DataFrame, dict[str, str]]:
    """Load unified or split Data.csv + Label.csv with strict row-alignment checks."""
    if not config.source_path.is_file():
        raise TrainingConfigurationError(f"Training dataset file not found: {config.source_path}")
    dataframe = pd.read_csv(config.source_path, low_memory=False)
    label_mapping: dict[str, str] = {}

    if config.label_path is not None:
        if not config.label_path.is_file():
            raise TrainingConfigurationError(f"Label file not found: {config.label_path}")
        label_df = pd.read_csv(config.label_path, low_memory=False)
        if len(label_df) != len(dataframe):
            raise ValueError(
                f"Data/Label row count mismatch: {len(dataframe)} feature rows vs {len(label_df)} labels."
            )
        if config.label_column not in label_df.columns:
            raise ValueError(f"Label column '{config.label_column}' missing from {config.label_path}.")
        dataframe[config.label_column] = label_df[config.label_column].values

    if config.readme_path is not None:
        if not config.readme_path.is_file():
            raise TrainingConfigurationError(f"Readme mapping file not found: {config.readme_path}")
        label_mapping = parse_readme_label_mapping(config.readme_path)
        dataframe[config.label_column] = (
            dataframe[config.label_column].astype(str).map(lambda code: label_mapping.get(code, code))
        )

    return dataframe, label_mapping


def set_reproducible_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)


def compute_feature_hash_groups(
    dataframe: pd.DataFrame,
    feature_columns: Sequence[str],
) -> pd.Series:
    """Assign an identical group key to duplicate feature vectors to prevent split leakage."""
    return pd.util.hash_pandas_object(dataframe[list(feature_columns)], index=False)


def split_leakage_free(
    dataframe: pd.DataFrame,
    *,
    label_column: str,
    group_column: str | None,
    feature_columns: Sequence[str] | None = None,
    split_strategy: str = "group_column",
    test_size: float,
    validation_size: float,
    random_seed: int,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, str]:
    """Split dataframe into disjoint train, validation, and test partitions."""
    if not (0.0 < test_size < 0.5 and 0.0 < validation_size < 0.5):
        raise ValueError("test_size and validation_size must lie in (0, 0.5)")

    if split_strategy == "group_column" or group_column:
        if not group_column or group_column not in dataframe.columns:
            raise ValueError(f"group_column '{group_column}' missing from dataset.")
        groups = dataframe[group_column]
        outer = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_seed)
        train_val_idx, test_idx = next(outer.split(dataframe, dataframe[label_column], groups))
        train_val_df = dataframe.iloc[train_val_idx].reset_index(drop=True)
        test_df = dataframe.iloc[test_idx].reset_index(drop=True)

        adjusted_val_size = validation_size / (1.0 - test_size)
        inner = GroupShuffleSplit(
            n_splits=1, test_size=adjusted_val_size, random_state=random_seed + 1
        )
        train_idx, val_idx = next(
            inner.split(train_val_df, train_val_df[label_column], train_val_df[group_column])
        )
        train_df = train_val_df.iloc[train_idx].reset_index(drop=True)
        val_df = train_val_df.iloc[val_idx].reset_index(drop=True)
        return train_df, val_df, test_df, f"group_shuffle_split({group_column})"

    if split_strategy == "feature_hash_group":
        if not feature_columns:
            raise ValueError("feature_columns are required for feature_hash_group splitting.")
        groups = compute_feature_hash_groups(dataframe, feature_columns)
        outer = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_seed)
        train_val_idx, test_idx = next(outer.split(dataframe, dataframe[label_column], groups))
        train_val_df = dataframe.iloc[train_val_idx].reset_index(drop=True)
        test_df = dataframe.iloc[test_idx].reset_index(drop=True)

        tv_groups = compute_feature_hash_groups(train_val_df, feature_columns)
        adjusted_val_size = validation_size / (1.0 - test_size)
        inner = GroupShuffleSplit(
            n_splits=1, test_size=adjusted_val_size, random_state=random_seed + 1
        )
        train_idx, val_idx = next(
            inner.split(train_val_df, train_val_df[label_column], tv_groups)
        )
        train_df = train_val_df.iloc[train_idx].reset_index(drop=True)
        val_df = train_val_df.iloc[val_idx].reset_index(drop=True)
        return train_df, val_df, test_df, "feature_hash_group_split"

    outer = StratifiedShuffleSplit(n_splits=1, test_size=test_size, random_state=random_seed)
    train_val_idx, test_idx = next(outer.split(dataframe, dataframe[label_column]))
    train_val_df = dataframe.iloc[train_val_idx].reset_index(drop=True)
    test_df = dataframe.iloc[test_idx].reset_index(drop=True)

    adjusted_val_size = validation_size / (1.0 - test_size)
    inner = StratifiedShuffleSplit(
        n_splits=1, test_size=adjusted_val_size, random_state=random_seed + 1
    )
    train_idx, val_idx = next(inner.split(train_val_df, train_val_df[label_column]))
    train_df = train_val_df.iloc[train_idx].reset_index(drop=True)
    val_df = train_val_df.iloc[val_idx].reset_index(drop=True)
    return train_df, val_df, test_df, "stratified_shuffle_split"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _software_versions() -> dict[str, str]:
    versions: dict[str, str] = {"python": platform.python_version()}
    for pkg in ("catboost", "pandas", "numpy", "scikit-learn", "joblib", "shap", "cicflowmeter", "scapy"):
        try:
            versions[pkg] = pkg_version(pkg)
        except PackageNotFoundError:
            versions[pkg] = "unavailable"
    return versions


def run_training_pipeline(
    config: TrainingConfig,
    dataframe: pd.DataFrame | None = None,
) -> tuple[dict[str, Any], EvaluationReport]:
    """Execute deterministic preprocessing fit, CatBoost training, evaluation, and export."""
    if config.status != "READY_FOR_TRAINING":
        raise TrainingConfigurationError(
            f"Refusing to run training while status is '{config.status}'."
        )
    set_reproducible_seed(config.random_seed)

    label_mapping: dict[str, str] = {}
    dataset_file_checksums: dict[str, str] = {}
    if dataframe is None:
        dataframe, label_mapping = load_training_dataframe(config)
        for path_item in (config.source_path, config.label_path, config.readme_path):
            if path_item is not None and path_item.is_file():
                dataset_file_checksums[path_item.name] = _sha256(path_item)

    required_cols = list(config.feature_columns) + [config.label_column]
    if config.sample_weight_column:
        required_cols.append(config.sample_weight_column)
    missing = [col for col in required_cols if col not in dataframe.columns]
    if missing:
        raise ValueError(f"Dataset missing required columns: {missing}")

    working_df = dataframe.copy()
    benign_set = set(config.benign_labels)
    if config.target_mode == "binary":
        working_df[config.label_column] = working_df[config.label_column].astype(str).map(
            lambda lbl: "BENIGN" if lbl in benign_set else "ATTACK"
        )
        effective_benign_labels = ("BENIGN",)
    else:
        effective_benign_labels = config.benign_labels

    excluded_conflicting_groups = 0
    excluded_conflicting_rows = 0
    if config.exclude_conflicting_feature_hash_groups:
        hashes = compute_feature_hash_groups(working_df, config.feature_columns)
        label_counts_per_hash = working_df.groupby(hashes)[config.label_column].nunique()
        conflicting_hashes = set(label_counts_per_hash[label_counts_per_hash > 1].index)
        excluded_conflicting_groups = len(conflicting_hashes)
        if conflicting_hashes:
            keep_mask = ~hashes.isin(conflicting_hashes)
            excluded_conflicting_rows = int((~keep_mask).sum())
            working_df = working_df.loc[keep_mask].reset_index(drop=True)

    train_df, val_df, test_df, split_strategy = split_leakage_free(
        working_df,
        label_column=config.label_column,
        group_column=config.group_column,
        feature_columns=config.feature_columns,
        split_strategy=config.split_strategy,
        test_size=config.test_size,
        validation_size=config.validation_size,
        random_seed=config.random_seed,
    )

    feature_list = list(config.feature_columns)
    X_train_raw = train_df[feature_list].replace([np.inf, -np.inf], np.nan)

    # Fit preprocessing strictly on the training partition, then apply the shared
    # FastAPI FlowPreprocessor across train, validation, and test splits.
    imputer = SimpleImputer(strategy="median")
    imputer.fit(X_train_raw)

    contract = FeatureSchemaContract(
        schema_version=config.feature_schema_version or config.model_version,
        feature_columns=tuple(feature_list),
        excluded_columns=config.excluded_columns,
        strict_column_order=bool(config.feature_schema_version),
        non_finite_policy="IMPUTE_WITH_ARTIFACT",
        preprocessing_version=config.preprocessing_version,
    )
    shared_preprocessor = FlowPreprocessor(contract, fitted_transformer=imputer)
    X_train = shared_preprocessor.prepare_dataframe(train_df[feature_list]).features
    X_val = shared_preprocessor.prepare_dataframe(val_df[feature_list]).features
    X_test = shared_preprocessor.prepare_dataframe(test_df[feature_list]).features

    y_train = train_df[config.label_column].astype(str).tolist()
    y_val = val_df[config.label_column].astype(str).tolist()
    y_test = test_df[config.label_column].astype(str).tolist()

    catboost_kwargs: dict[str, Any] = {
        "iterations": config.iterations,
        "learning_rate": config.learning_rate,
        "depth": config.depth,
        "l2_leaf_reg": config.l2_leaf_reg,
        "random_seed": config.random_seed,
        "thread_count": config.thread_count,
        "verbose": False,
        "allow_writing_files": False,
    }
    if config.auto_class_weights and config.auto_class_weights.lower() != "none":
        catboost_kwargs["auto_class_weights"] = config.auto_class_weights

    sample_weight_train = (
        train_df[config.sample_weight_column].to_numpy(dtype=np.float64)
        if config.sample_weight_column
        else None
    )
    model = CatBoostClassifier(**catboost_kwargs)
    t_train_start = time.perf_counter()
    if config.early_stopping_rounds and config.early_stopping_rounds > 0:
        model.fit(
            X_train,
            y_train,
            sample_weight=sample_weight_train,
            eval_set=(X_val, y_val),
            early_stopping_rounds=config.early_stopping_rounds,
        )
    else:
        model.fit(
            X_train,
            y_train,
            sample_weight=sample_weight_train,
        )
    training_duration_seconds = round(time.perf_counter() - t_train_start, 3)

    version_dir = config.output_dir / config.model_version
    version_dir.mkdir(parents=True, exist_ok=True)

    model_path = version_dir / f"{config.model_version}.cbm"
    imputer_path = version_dir / f"{config.model_version}-preprocessor.joblib"
    calibrator_path = version_dir / f"{config.model_version}-calibrator.joblib"
    manifest_path = version_dir / "manifest.json"
    eval_path = version_dir / "evaluation_report.json"
    val_eval_path = version_dir / "validation_report.json"
    training_cfg_path = version_dir / "training_config.json"

    model.save_model(str(model_path))
    joblib.dump(imputer, imputer_path)

    artifact_sha256 = _sha256(model_path)
    preprocessing_sha256 = _sha256(imputer_path)
    artifact_size_bytes = model_path.stat().st_size

    combined_label_mapping = dict(label_mapping)
    combined_label_mapping.update(config.label_mapping_overrides)
    classes = [str(c) for c in model.classes_]
    class_to_index = {cls_name: idx for idx, cls_name in enumerate(classes)}

    benign_idx_list = [idx for idx, c in enumerate(classes) if c in effective_benign_labels]
    val_raw_probs = np.asarray(model.predict_proba(X_val), dtype=np.float64)
    val_raw_mal = np.clip(1.0 - np.sum(val_raw_probs[:, benign_idx_list], axis=1), 0.0, 1.0)
    y_val_bin = np.asarray([0 if lbl in effective_benign_labels else 1 for lbl in y_val], dtype=np.int32)

    calibrator: ProbabilityCalibrator | None = None
    calibration_sha256: str | None = None
    if config.calibration_method != "none":
        cal_sw = (
            val_df[config.sample_weight_column].to_numpy(dtype=np.float64)
            if config.sample_weight_column
            else None
        )
        calibrator = ProbabilityCalibrator.fit(
            val_raw_mal,
            y_val_bin,
            method=config.calibration_method,
            sample_weight=cal_sw,
            benign_labels=effective_benign_labels,
        )
        joblib.dump(calibrator, calibrator_path)
        calibration_sha256 = _sha256(calibrator_path)

    test_raw_probs = np.asarray(model.predict_proba(X_test), dtype=np.float64)
    test_raw_mal = np.clip(1.0 - np.sum(test_raw_probs[:, benign_idx_list], axis=1), 0.0, 1.0)
    y_test_bin = np.asarray([0 if lbl in effective_benign_labels else 1 for lbl in y_test], dtype=np.int32)
    test_cal_mal = (
        calibrator.calibrate_malicious_probabilities(test_raw_mal)
        if calibrator is not None
        else test_raw_mal
    )
    calibration_summary = {
        "method": config.calibration_method,
        "validation_uncalibrated": calibration_metrics(y_val_bin, val_raw_mal),
        "validation_calibrated": calibration_metrics(
            y_val_bin,
            calibrator.calibrate_malicious_probabilities(val_raw_mal) if calibrator else val_raw_mal,
        ),
        "test_uncalibrated": calibration_metrics(y_test_bin, test_raw_mal),
        "test_calibrated": calibration_metrics(y_test_bin, test_cal_mal),
    }

    best_iter = model.get_best_iteration()
    resolved_best_iteration = int(best_iter) if best_iter is not None else int(config.iterations)

    protocol_info = {
        "random_seed": config.random_seed,
        "train_rows": len(X_train),
        "validation_rows": len(X_val),
        "test_rows": len(X_test),
        "excluded_conflicting_groups": excluded_conflicting_groups,
        "excluded_conflicting_rows": excluded_conflicting_rows,
        "group_column": config.group_column,
        "preprocessing_sha256": preprocessing_sha256,
        "calibration_method": config.calibration_method,
        "calibration_sha256": calibration_sha256,
        "calibration_metrics": calibration_summary,
        "training_duration_seconds": training_duration_seconds,
        "best_iteration": resolved_best_iteration,
        "artifact_size_bytes": artifact_size_bytes,
    }

    val_report = evaluate_classifier(
        model,
        X_val,
        y_val,
        model_version=config.model_version,
        dataset_name=config.dataset_name,
        dataset_version=config.dataset_version,
        split_strategy=split_strategy,
        benign_labels=effective_benign_labels,
        decision_threshold=config.decision_threshold,
        calibrator=calibrator,
        protocol={**protocol_info, "partition": "validation"},
        limitations=config.limitations,
    )
    write_evaluation_report(val_report, val_eval_path)

    report = evaluate_classifier(
        model,
        X_test,
        y_test,
        model_version=config.model_version,
        dataset_name=config.dataset_name,
        dataset_version=config.dataset_version,
        split_strategy=split_strategy,
        benign_labels=effective_benign_labels,
        decision_threshold=config.decision_threshold,
        calibrator=calibrator,
        protocol={**protocol_info, "partition": "test"},
        limitations=config.limitations,
    )
    write_evaluation_report(report, eval_path)
    write_structured_evaluation_outputs(report, version_dir, validation_report=val_report)

    software_versions = _software_versions()
    training_cfg_payload = {
        "model_name": config.model_name or config.model_version,
        "model_version": config.model_version,
        "algorithm": "CATBOOST",
        "dataset_name": config.dataset_name,
        "dataset_version": config.dataset_version,
        "dataset_file_checksums": dataset_file_checksums,
        "split_strategy": split_strategy,
        "test_size": config.test_size,
        "validation_size": config.validation_size,
        "random_seed": config.random_seed,
        "exclude_conflicting_feature_hash_groups": config.exclude_conflicting_feature_hash_groups,
        "excluded_conflicting_groups": excluded_conflicting_groups,
        "excluded_conflicting_rows": excluded_conflicting_rows,
        "target_mode": config.target_mode,
        "benign_labels": list(effective_benign_labels),
        "decision_threshold": config.decision_threshold,
        "catboost_params": {
            "iterations": config.iterations,
            "learning_rate": config.learning_rate,
            "depth": config.depth,
            "l2_leaf_reg": config.l2_leaf_reg,
            "early_stopping_rounds": config.early_stopping_rounds,
            "auto_class_weights": config.auto_class_weights,
            "best_iteration": resolved_best_iteration,
        },
        "training_duration_seconds": training_duration_seconds,
        "software_versions": software_versions,
    }
    training_cfg_path.write_text(json.dumps(training_cfg_payload, indent=2), encoding="utf-8")

    manifest = {
        "model_name": config.model_name or config.model_version,
        "model_version": config.model_version,
        "algorithm": "CATBOOST",
        "artifact_path": model_path.name,
        "artifact_sha256": artifact_sha256,
        "artifact_size_bytes": artifact_size_bytes,
        "extractor_name": config.extractor_name,
        "extractor_version": config.extractor_version,
        "preprocessing_version": config.preprocessing_version,
        "preprocessing_artifact_path": imputer_path.name,
        "preprocessing_sha256": preprocessing_sha256,
        "training_dataset": config.dataset_name,
        "training_dataset_version": config.dataset_version,
        "dataset_file_checksums": dataset_file_checksums,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_duration_seconds": training_duration_seconds,
        "feature_schema": feature_list,
        "target_mode": config.target_mode,
        "benign_labels": list(effective_benign_labels),
        "label_mapping": combined_label_mapping,
        "class_to_index": class_to_index,
        "decision_threshold": config.decision_threshold,
        "random_seed": config.random_seed,
        "software_versions": software_versions,
        "calibration_metrics": calibration_summary,
        "evaluation_summary": {
            "accuracy": report.accuracy,
            "precision": report.precision,
            "recall": report.recall,
            "f1_score": report.f1_score,
            "macro_f1": report.macro_f1,
            "weighted_f1": report.weighted_f1,
            "balanced_accuracy": report.balanced_accuracy,
            "roc_auc": report.roc_auc,
            "pr_auc": report.pr_auc,
            "false_positive_rate_per_1000": report.false_positive_rate_per_1000,
        },
    }
    if config.feature_schema_version:
        manifest["feature_schema_version"] = config.feature_schema_version
    if calibrator is not None and calibration_sha256 is not None:
        manifest["calibration_method"] = config.calibration_method
        manifest["calibration_artifact_path"] = calibrator_path.name
        manifest["calibration_sha256"] = calibration_sha256
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest, report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WITNESS CatBoost training scaffold (WIT-46)")
    parser.add_argument("--config", required=True, help="Path to validated JSON training configuration")
    args = parser.parse_args(argv)
    config = TrainingConfig.from_json_file(Path(args.config))
    manifest, report = run_training_pipeline(config)
    print(
        json.dumps(
            {
                "model_version": manifest["model_version"],
                "artifact_sha256": manifest["artifact_sha256"],
                "accuracy": report.accuracy,
                "f1_score": report.f1_score,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
