"""Optional SHAP TreeExplainer helper for CatBoost predictions (WIT-11 / US12 prep)."""

from __future__ import annotations

from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Mapping

import numpy as np
import pandas as pd
import shap
from catboost import CatBoostClassifier


def _shap_version() -> str:
    try:
        return version("shap")
    except PackageNotFoundError:
        return "unknown"


@dataclass(frozen=True)
class FlowShapExplanation:
    """Single-flow SHAP explanation aligned with PostgreSQL ``shap_explanations``."""

    shap_version: str
    output_space: str
    explained_label: str
    base_value: float
    model_output: float
    contributions: Mapping[str, float]
    is_complete: bool


class ShapTreeExplainerService:
    """Computes local SHAP feature attributions without blocking classification."""

    def __init__(
        self,
        model: CatBoostClassifier,
        feature_names: tuple[str, ...],
        *,
        benign_labels: tuple[str, ...] = ("BENIGN", "Benign", "0"),
    ) -> None:
        self._model = model
        self._feature_names = feature_names
        self._benign_labels = frozenset(benign_labels)
        self._explainer = shap.TreeExplainer(model)
        self._version = _shap_version()

    def _resolve_binary_target_index(
        self,
        classes: list[str],
        *,
        explained_label: str,
        class_index: int | None,
    ) -> int:
        if class_index is not None:
            return int(class_index)
        if explained_label in classes:
            return classes.index(explained_label)
        normalized = explained_label.strip().upper()
        benign_upper = {lbl.strip().upper() for lbl in self._benign_labels} | {"BENIGN", "NORMAL"}
        wants_benign = normalized in benign_upper
        for idx, cls_name in enumerate(classes):
            is_benign = cls_name in self._benign_labels or cls_name.strip().upper() in benign_upper
            if is_benign == wants_benign:
                return idx
        return 1

    def explain_row(
        self,
        features: pd.DataFrame,
        *,
        row_index: int = 0,
        explained_label: str = "MALICIOUS",
        class_index: int | None = None,
    ) -> FlowShapExplanation:
        """Compute local RAW-space SHAP attributions oriented toward ``explained_label``."""
        row_frame = features.iloc[[row_index]][list(self._feature_names)]
        raw_values = self._explainer.shap_values(row_frame)
        expected = self._explainer.expected_value
        classes = [str(c) for c in getattr(self._model, "classes_", [])]

        if isinstance(raw_values, list):
            target_idx = 1 if class_index is None and len(raw_values) > 1 else (class_index or 0)
            contrib_vec = np.asarray(raw_values[target_idx], dtype=np.float64)[0]
            base_val = float(np.asarray(expected, dtype=np.float64).ravel()[target_idx])
        else:
            arr = np.asarray(raw_values, dtype=np.float64)
            if arr.ndim == 3:
                target_idx = 1 if class_index is None and arr.shape[2] > 1 else (class_index or 0)
                contrib_vec = arr[0, :, target_idx]
                base_val = float(np.asarray(expected, dtype=np.float64).ravel()[target_idx])
            else:
                contrib_vec = np.asarray(arr[0], dtype=np.float64).copy()
                base_val = float(np.asarray(expected, dtype=np.float64).ravel()[0])
                # CatBoost binary RawFormulaVal / SHAP explains classes_[1] log-odds.
                # If target class is classes_[0] (e.g. classes_ == ['ATTACK', 'BENIGN']),
                # negate so positive SHAP values increase P(explained_label).
                if len(classes) == 2:
                    target_idx = self._resolve_binary_target_index(
                        classes, explained_label=explained_label, class_index=class_index
                    )
                    if target_idx == 0:
                        contrib_vec = -contrib_vec
                        base_val = -base_val

        contributions = {
            name: float(contrib_vec[idx])
            for idx, name in enumerate(self._feature_names)
        }
        model_output = float(base_val + float(np.sum(contrib_vec)))

        return FlowShapExplanation(
            shap_version=self._version,
            output_space="RAW",
            explained_label=explained_label,
            base_value=base_val,
            model_output=model_output,
            contributions=contributions,
            is_complete=len(contributions) == len(self._feature_names),
        )
