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

    def __init__(self, model: CatBoostClassifier, feature_names: tuple[str, ...]) -> None:
        self._model = model
        self._feature_names = feature_names
        self._explainer = shap.TreeExplainer(model)
        self._version = _shap_version()

    def explain_row(
        self,
        features: pd.DataFrame,
        *,
        row_index: int = 0,
        explained_label: str = "MALICIOUS",
        class_index: int | None = None,
    ) -> FlowShapExplanation:
        """Compute local RAW-space SHAP attributions for a single observation row."""
        row_frame = features.iloc[[row_index]][list(self._feature_names)]
        raw_values = self._explainer.shap_values(row_frame)
        expected = self._explainer.expected_value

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
                contrib_vec = arr[0]
                base_val = float(np.asarray(expected, dtype=np.float64).ravel()[0])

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
