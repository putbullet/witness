"""Individual SHAP TreeExplainer service for CatBoost predictions (WIT-15 / WIT-58)."""

from __future__ import annotations

from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
import math
from time import monotonic
from typing import Any, Mapping, Sequence

from catboost import CatBoostClassifier
import numpy as np
import pandas as pd
import shap

from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
)
from app.services.preprocessing import FlowPreprocessor

SHAP_ABSOLUTE_TOLERANCE = 1e-6
SHAP_RELATIVE_TOLERANCE = 1e-5
SHAP_IMPLEMENTATION_VERSION = "witness-shap-tree-v1"
SHAP_FEATURE_PERTURBATION_WIRE = "TREE_PATH_DEPENDENT"


def _shap_version() -> str:
    try:
        return version("shap")
    except PackageNotFoundError:
        return "unknown"


@dataclass(frozen=True)
class FlowShapExplanation:
    """Single-flow SHAP explanation aligned with WIT-58 RAW space and PostgreSQL."""

    shap_version: str
    output_space: str
    explained_label: str
    base_value: float
    model_output: float
    contributions: Mapping[str, float]
    is_complete: bool
    target_class_index: int = 0
    model_version: str | None = None
    absolute_tolerance: float = SHAP_ABSOLUTE_TOLERANCE
    relative_tolerance: float = SHAP_RELATIVE_TOLERANCE
    additivity_residual: float = 0.0
    additivity_validated: bool = True
    feature_perturbation: str = SHAP_FEATURE_PERTURBATION_WIRE
    approximate: bool = False


class ShapTreeExplainerService:
    """Computes verified local RAW-space SHAP attributions for CatBoost predictions."""

    def __init__(
        self,
        model: CatBoostClassifier,
        feature_names: Sequence[str],
        *,
        benign_labels: Sequence[str] = ("BENIGN", "Benign", "0"),
        label_mapping: Mapping[str, str] | None = None,
        model_version: str | None = None,
        feature_perturbation: str = "tree_path_dependent",
    ) -> None:
        if model is None:
            raise ModelNotReadyError("No validated classification model is loaded.")
        features_tuple = tuple(feature_names)
        if (
            not features_tuple
            or any(not isinstance(name, str) or not name.strip() for name in features_tuple)
            or len(set(features_tuple)) != len(features_tuple)
        ):
            raise ClassificationError("SCHEMA_MISMATCH", "SHAP feature schema must be non-empty and unique.")

        model_features = list(getattr(model, "feature_names_", []) or [])
        if model_features and model_features != list(features_tuple):
            raise ClassificationError(
                "SCHEMA_MISMATCH",
                "Loaded CatBoost model feature_names_ do not match the SHAP feature schema.",
            )

        classes = [str(c) for c in getattr(model, "classes_", [])]
        if len(classes) < 2 or len(set(classes)) != len(classes) or any(not c.strip() for c in classes):
            raise ClassificationError(
                "MODEL_COMPATIBILITY_ERROR",
                "Loaded CatBoost model must define at least two valid output classes.",
            )

        if feature_perturbation != "tree_path_dependent":
            raise ClassificationError(
                "EXPLANATION_UNAVAILABLE",
                "WITNESS SHAP v1 supports only deterministic tree_path_dependent perturbation.",
            )

        try:
            explainer = shap.TreeExplainer(
                model,
                data=None,
                feature_perturbation="tree_path_dependent",
            )
        except Exception as exc:
            raise ClassificationError(
                "EXPLANATION_UNAVAILABLE",
                "SHAP TreeExplainer could not be initialized for the loaded model.",
            ) from exc

        self._model = model
        self._feature_names = features_tuple
        self._classes = classes
        self._label_mapping = dict(label_mapping or {})
        self._benign_labels = frozenset(benign_labels)
        self._model_version = model_version
        self._explainer = explainer
        self._version = _shap_version()

    @classmethod
    def from_predictor(cls, predictor: CatBoostPredictor) -> "ShapTreeExplainerService":
        """Construct a SHAP service bound to an already verified CatBoostPredictor."""
        manifest = predictor.manifest
        model = predictor.model
        if not predictor.is_ready or manifest is None or model is None:
            raise ModelNotReadyError("No validated classification model is loaded.")
        return cls(
            model,
            manifest.feature_schema,
            benign_labels=manifest.benign_labels,
            label_mapping=manifest.label_mapping,
            model_version=manifest.model_version,
        )

    def _resolve_target_index(
        self,
        *,
        explained_label: str,
        class_index: int | None,
    ) -> int:
        if not isinstance(explained_label, str) or not explained_label.strip():
            raise ClassificationError("EXPLAINED_CLASS_MISMATCH", "Target class label must not be empty.")

        mapped_classes = [self._label_mapping.get(raw_cls, raw_cls) for raw_cls in self._classes]
        if class_index is not None:
            if isinstance(class_index, bool) or not isinstance(class_index, int) or not 0 <= class_index < len(self._classes):
                raise ClassificationError(
                    "EXPLAINED_CLASS_MISMATCH",
                    f"Target class index {class_index} is out of bounds for model classes.",
                )
            raw_selected = self._classes[class_index]
            mapped_selected = mapped_classes[class_index]
            if explained_label in (raw_selected, mapped_selected):
                return class_index
            if len(self._classes) == 2 and self._matches_binary_alias(explained_label, class_index):
                return class_index
            raise ClassificationError(
                "EXPLAINED_CLASS_MISMATCH",
                f"Target class '{explained_label}' does not match class index {class_index} ('{mapped_selected}').",
            )

        mapped_matches = [idx for idx, lbl in enumerate(mapped_classes) if lbl == explained_label]
        if len(mapped_matches) == 1:
            return mapped_matches[0]
        if len(mapped_matches) > 1:
            raise ClassificationError(
                "MODEL_COMPATIBILITY_ERROR",
                f"Target class '{explained_label}' maps ambiguously across multiple model outputs.",
            )

        raw_matches = [idx for idx, lbl in enumerate(self._classes) if lbl == explained_label]
        if len(raw_matches) == 1:
            return raw_matches[0]

        if len(self._classes) == 2:
            benign_upper = {lbl.strip().upper() for lbl in self._benign_labels} | {"BENIGN", "NORMAL"}
            normalized = explained_label.strip().upper()
            if normalized in benign_upper:
                wants_benign = True
            elif normalized in {"MALICIOUS", "ATTACK", "SUSPICIOUS"}:
                wants_benign = False
            else:
                raise ClassificationError(
                    "EXPLAINED_CLASS_MISMATCH",
                    f"Unsupported target class '{explained_label}' for binary classes {mapped_classes}.",
                )
            matching_indices = [
                idx
                for idx, (raw_cls, mapped_cls) in enumerate(zip(self._classes, mapped_classes, strict=True))
                if (raw_cls in self._benign_labels or raw_cls.strip().upper() in benign_upper or mapped_cls.strip().upper() in benign_upper)
                == wants_benign
            ]
            if len(matching_indices) == 1:
                return matching_indices[0]

        raise ClassificationError(
            "EXPLAINED_CLASS_MISMATCH",
            f"Unsupported target class '{explained_label}' for model classes {mapped_classes}.",
        )

    def _matches_binary_alias(self, explained_label: str, class_index: int) -> bool:
        benign_upper = {lbl.strip().upper() for lbl in self._benign_labels} | {"BENIGN", "NORMAL"}
        normalized = explained_label.strip().upper()
        if normalized not in benign_upper and normalized not in {"MALICIOUS", "ATTACK", "SUSPICIOUS"}:
            return False
        wants_benign = normalized in benign_upper
        raw_cls = self._classes[class_index]
        mapped_cls = self._label_mapping.get(raw_cls, raw_cls)
        is_benign = (
            raw_cls in self._benign_labels
            or raw_cls.strip().upper() in benign_upper
            or mapped_cls.strip().upper() in benign_upper
        )
        return is_benign == wants_benign

    def _validate_row_frame(self, features: pd.DataFrame, row_index: int) -> pd.DataFrame:
        if not isinstance(features, pd.DataFrame):
            raise ClassificationError("INVALID_OBSERVATIONS", "SHAP input features must be a DataFrame.")
        if isinstance(row_index, bool) or not isinstance(row_index, int) or not 0 <= row_index < len(features):
            raise ClassificationError("INVALID_OBSERVATIONS", f"Invalid observation row_index '{row_index}'.")
        if list(features.columns) != list(self._feature_names):
            raise ClassificationError(
                "SCHEMA_MISMATCH",
                "SHAP input columns and order do not match the model feature schema.",
            )

        row_frame = features.iloc[[row_index]].copy()
        for col in self._feature_names:
            series = row_frame[col]
            if pd.api.types.is_bool_dtype(series) or any(isinstance(v, bool) for v in series.tolist()):
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Feature '{col}' contains disallowed boolean values.",
                )
            try:
                converted = pd.to_numeric(series, errors="raise").astype(np.float64)
            except (TypeError, ValueError) as exc:
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Feature '{col}' contains non-numeric values.",
                ) from exc
            if not np.isfinite(converted.to_numpy(dtype=np.float64)).all():
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Feature '{col}' contains non-finite values.",
                )
            row_frame[col] = converted
        return row_frame

    def explain_row(
        self,
        features: pd.DataFrame,
        *,
        row_index: int = 0,
        explained_label: str = "MALICIOUS",
        class_index: int | None = None,
    ) -> FlowShapExplanation:
        """Compute verified RAW-space SHAP attributions for the selected target class."""
        row_frame = self._validate_row_frame(features, row_index)
        target_idx = self._resolve_target_index(explained_label=explained_label, class_index=class_index)

        try:
            raw_pred = np.asarray(
                self._model.predict(row_frame, prediction_type="RawFormulaVal"),
                dtype=np.float64,
            )
            raw_values = self._explainer.shap_values(row_frame, check_additivity=False)
            expected = self._explainer.expected_value
        except ClassificationError:
            raise
        except Exception as exc:
            raise ClassificationError("EXPLANATION_FAILED", "SHAP calculation failed.") from exc

        try:
            if len(self._classes) == 2:
                raw_flat = raw_pred.ravel()
                if raw_flat.size != 1:
                    raise ValueError(f"Unexpected binary RawFormulaVal shape {raw_pred.shape}")
                actual_model_output = float(raw_flat[0])
                arr = np.asarray(raw_values[1] if isinstance(raw_values, list) else raw_values, dtype=np.float64)
                if arr.ndim == 3:
                    contrib_vec = np.asarray(arr[0, :, target_idx], dtype=np.float64).copy()
                    base_val = float(np.asarray(expected, dtype=np.float64).ravel()[target_idx])
                    if target_idx == 0:
                        actual_model_output = -actual_model_output
                else:
                    contrib_vec = np.asarray(arr[0], dtype=np.float64).copy()
                    base_val = float(np.asarray(expected, dtype=np.float64).ravel()[0])
                    # CatBoost binary RawFormulaVal / SHAP explains classes_[1] log-odds.
                    # Negate raw output, baseline, and contributions together for classes_[0].
                    if target_idx == 0:
                        contrib_vec = -contrib_vec
                        base_val = -base_val
                        actual_model_output = -actual_model_output
            else:
                raw_mat = raw_pred.reshape(1, len(self._classes))
                actual_model_output = float(raw_mat[0, target_idx])
                if isinstance(raw_values, list):
                    contrib_vec = np.asarray(raw_values[target_idx], dtype=np.float64)[0].copy()
                    base_val = float(np.asarray(expected, dtype=np.float64).ravel()[target_idx])
                else:
                    arr = np.asarray(raw_values, dtype=np.float64)
                    if arr.ndim != 3 or arr.shape[2] != len(self._classes):
                        raise ValueError(f"Unexpected multiclass SHAP shape {arr.shape}")
                    contrib_vec = np.asarray(arr[0, :, target_idx], dtype=np.float64).copy()
                    base_val = float(np.asarray(expected, dtype=np.float64).ravel()[target_idx])
        except Exception as exc:
            raise ClassificationError("EXPLANATION_FAILED", "SHAP output structure is incompatible.") from exc

        if (
            contrib_vec.shape != (len(self._feature_names),)
            or not math.isfinite(base_val)
            or not math.isfinite(actual_model_output)
            or not np.isfinite(contrib_vec).all()
        ):
            raise ClassificationError("EXPLANATION_FAILED", "SHAP calculation produced incomplete or non-finite values.")

        reconstructed_output = float(base_val + float(np.sum(contrib_vec)))
        residual = float(actual_model_output - reconstructed_output)
        tolerance = SHAP_ABSOLUTE_TOLERANCE + SHAP_RELATIVE_TOLERANCE * abs(actual_model_output)
        if not math.isfinite(reconstructed_output) or not math.isfinite(residual) or abs(residual) > tolerance:
            raise ClassificationError(
                "ADDITIVITY_FAILED",
                f"SHAP additivity check failed (|residual|={abs(residual):.3e} > tolerance={tolerance:.3e}).",
            )

        contributions = {
            name: float(contrib_vec[idx])
            for idx, name in enumerate(self._feature_names)
        }
        return FlowShapExplanation(
            shap_version=self._version,
            output_space="RAW",
            explained_label=explained_label,
            base_value=base_val,
            model_output=actual_model_output,
            contributions=contributions,
            is_complete=len(contributions) == len(self._feature_names),
            target_class_index=target_idx,
            model_version=self._model_version,
            absolute_tolerance=SHAP_ABSOLUTE_TOLERANCE,
            relative_tolerance=SHAP_RELATIVE_TOLERANCE,
            additivity_residual=residual,
            additivity_validated=True,
            feature_perturbation=SHAP_FEATURE_PERTURBATION_WIRE,
            approximate=False,
        )

    def explain_observation(
        self,
        predictor: CatBoostPredictor,
        observation: ObservationInput,
        *,
        expected_model_version: str,
        explained_class: str,
        target_class_index: int | None = None,
        preprocessor: FlowPreprocessor | None = None,
        timeout_seconds: float | None = None,
        require_predicted_class_match: bool = True,
    ) -> FlowShapExplanation:
        """Validate version, preprocessing, and prediction agreement before explaining."""
        manifest = predictor.manifest
        if not predictor.is_ready or manifest is None or predictor.model is None:
            raise ModelNotReadyError("No validated classification model is loaded.")
        if expected_model_version != manifest.model_version or (
            self._model_version is not None and self._model_version != manifest.model_version
        ):
            raise ClassificationError(
                "MODEL_VERSION_MISMATCH",
                "Requested model differs from the loaded SHAP model.",
            )
        if self._feature_names != manifest.feature_schema:
            raise ClassificationError("SCHEMA_MISMATCH", "SHAP feature schema differs from the loaded manifest.")
        if timeout_seconds is not None and (
            not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 30
        ):
            raise ClassificationError("INVALID_EXPLANATION_PARAMETERS", "SHAP timeout must be within (0, 30] seconds.")

        deadline = (monotonic() + timeout_seconds) if timeout_seconds is not None else None

        def check_deadline() -> None:
            if deadline is not None and monotonic() >= deadline:
                raise ClassificationError("EXPLANATION_TIMEOUT", "SHAP calculation exceeded its time budget.")

        feature_cols = list(manifest.feature_schema)
        if tuple(observation.features.keys()) != manifest.feature_schema:
            raise ClassificationError(
                "SCHEMA_MISMATCH",
                f"Observation {observation.observation_id} features do not match schema order.",
            )
        for col in feature_cols:
            val = observation.features[col]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Observation {observation.observation_id} feature '{col}' must be a finite number.",
                )

        input_frame = pd.DataFrame(
            [[float(observation.features[col]) for col in feature_cols]],
            columns=feature_cols,
            dtype=np.float64,
        )
        if preprocessor is not None:
            if tuple(preprocessor.contract.feature_columns) != manifest.feature_schema:
                raise ClassificationError(
                    "SCHEMA_MISMATCH",
                    "Preprocessor contract differs from the loaded manifest feature schema.",
                )
            prepared = preprocessor.prepare_dataframe(input_frame, expected_flow_count=1)
            model_frame = prepared.features
            if not np.allclose(
                input_frame.to_numpy(dtype=np.float64),
                model_frame.to_numpy(dtype=np.float64),
                rtol=0.0,
                atol=0.0,
            ):
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    "Preprocessing modified finite submitted observation features.",
                )
        else:
            model_frame = input_frame

        check_deadline()
        prepared_observation = ObservationInput(
            observation_id=observation.observation_id,
            flow_index=observation.flow_index,
            features={col: float(model_frame.iloc[0][col]) for col in feature_cols},
            source_ip=observation.source_ip,
            destination_ip=observation.destination_ip,
            source_port=observation.source_port,
            destination_port=observation.destination_port,
            protocol_number=observation.protocol_number,
            flow_started_at=observation.flow_started_at,
        )
        prediction = predictor.predict_observations(
            [prepared_observation],
            expected_model_version=expected_model_version,
        ).predictions[0]
        check_deadline()
        if require_predicted_class_match and prediction.predicted_class != explained_class:
            raise ClassificationError(
                "EXPLAINED_CLASS_MISMATCH",
                "Requested class differs from the reproduced prediction.",
            )

        explanation = self.explain_row(
            model_frame,
            row_index=0,
            explained_label=explained_class,
            class_index=target_class_index,
        )
        check_deadline()
        return explanation
