"""Reproducible CatBoost training scaffold for WIT-46 (T12).

Status:
    BLOCKED by WIT-45 (dataset preparation) and pending collective WIT-44
    model/schema approval. This module refuses to run on placeholder config
    and never invents dataset paths or evaluation metrics.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import random
from typing import Any, Sequence

from catboost import CatBoostClassifier
import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import GroupShuffleSplit, StratifiedShuffleSplit

from training.evaluate import EvaluationReport, evaluate_classifier, write_evaluation_report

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
    auto_class_weights: str = "Balanced"
    limitations: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.target_mode not in SUPPORTED_TARGET_MODES:
            raise ValueError(f"Unsupported target_mode '{self.target_mode}'.")
        if self.split_strategy not in SUPPORTED_SPLIT_STRATEGIES:
            raise ValueError(f"Unsupported split_strategy '{self.split_strategy}'.")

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
            auto_class_weights=str(raw.get("auto_class_weights", "Balanced")),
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
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
    if dataframe is None:
        dataframe, label_mapping = load_training_dataframe(config)

    required_cols = list(config.feature_columns) + [config.label_column]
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
    X_val_raw = val_df[feature_list].replace([np.inf, -np.inf], np.nan)
    X_test_raw = test_df[feature_list].replace([np.inf, -np.inf], np.nan)

    # Fit preprocessing strictly on the training partition to prevent data leakage.
    imputer = SimpleImputer(strategy="median")
    X_train = pd.DataFrame(imputer.fit_transform(X_train_raw), columns=feature_list)
    X_val = pd.DataFrame(imputer.transform(X_val_raw), columns=feature_list)
    X_test = pd.DataFrame(imputer.transform(X_test_raw), columns=feature_list)

    y_train = train_df[config.label_column].astype(str).tolist()
    y_val = val_df[config.label_column].astype(str).tolist()
    y_test = test_df[config.label_column].astype(str).tolist()

    model = CatBoostClassifier(
        iterations=config.iterations,
        learning_rate=config.learning_rate,
        depth=config.depth,
        l2_leaf_reg=config.l2_leaf_reg,
        auto_class_weights=config.auto_class_weights,
        random_seed=config.random_seed,
        verbose=False,
    )
    model.fit(
        X_train,
        y_train,
        eval_set=(X_val, y_val),
        early_stopping_rounds=config.early_stopping_rounds,
    )

    version_dir = config.output_dir / config.model_version
    version_dir.mkdir(parents=True, exist_ok=True)

    model_path = version_dir / f"{config.model_version}.cbm"
    imputer_path = version_dir / f"{config.model_version}-preprocessor.joblib"
    manifest_path = version_dir / "manifest.json"
    eval_path = version_dir / "evaluation_report.json"

    model.save_model(str(model_path))
    joblib.dump(imputer, imputer_path)

    artifact_sha256 = _sha256(model_path)
    preprocessing_sha256 = _sha256(imputer_path)

    manifest = {
        "model_version": config.model_version,
        "algorithm": "CATBOOST",
        "artifact_path": model_path.name,
        "artifact_sha256": artifact_sha256,
        "extractor_name": config.extractor_name,
        "extractor_version": config.extractor_version,
        "preprocessing_version": config.preprocessing_version,
        "preprocessing_artifact_path": imputer_path.name,
        "preprocessing_sha256": preprocessing_sha256,
        "training_dataset": config.dataset_name,
        "training_dataset_version": config.dataset_version,
        "feature_schema": feature_list,
        "target_mode": config.target_mode,
        "benign_labels": list(effective_benign_labels),
        "label_mapping": label_mapping,
        "decision_threshold": config.decision_threshold,
        "random_seed": config.random_seed,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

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
        protocol={
            "random_seed": config.random_seed,
            "train_rows": len(X_train),
            "validation_rows": len(X_val),
            "test_rows": len(X_test),
            "group_column": config.group_column,
            "preprocessing_sha256": preprocessing_sha256,
        },
        limitations=config.limitations,
    )
    write_evaluation_report(report, eval_path)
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
