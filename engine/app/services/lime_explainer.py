"""Local tabular LIME explanations for prepared CatBoost observations (WIT-18)."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from importlib.metadata import version
from time import monotonic

import numpy as np
import pandas as pd
from lime.lime_tabular import LimeTabularExplainer

from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
)


@dataclass(frozen=True)
class LimeContribution:
    feature: str
    condition: str
    weight: float


@dataclass(frozen=True)
class FlowLimeExplanation:
    observation_id: str
    flow_index: int
    model_version: str
    lime_version: str
    explained_class: str
    output_space: str
    model_probability: float
    local_prediction: float
    local_intercept: float
    local_fidelity: float | None
    contributions: tuple[LimeContribution, ...]
    reference_id: str
    reference_sha256: str
    reference_row_count: int
    random_seed: int
    num_samples: int
    discretizer: str
    kernel_width: float


class LimeExplanationService:
    """Explain the persisted class using the original prepared feature vector.

    The caller provides an authorized, model-compatible reference dataset in
    prepared feature space. The service never obtains background rows from
    user captures. A fresh LIME instance per request keeps random state local.
    """

    def __init__(
        self,
        predictor: CatBoostPredictor,
        reference_features: pd.DataFrame,
        *,
        reference_id: str,
        reference_model_version: str,
    ) -> None:
        manifest = predictor.manifest
        if manifest is None or not predictor.is_ready:
            raise ModelNotReadyError()
        if reference_model_version != manifest.model_version:
            raise ClassificationError("MODEL_VERSION_MISMATCH", "LIME reference model version is incompatible.")
        if not reference_id.strip():
            raise ClassificationError("INVALID_REFERENCE", "LIME reference identity is required.")
        if tuple(reference_features.columns) != manifest.feature_schema:
            raise ClassificationError("SCHEMA_MISMATCH", "LIME reference schema differs from the model schema.")
        if not 2 <= len(reference_features) <= 10_000:
            raise ClassificationError("INVALID_REFERENCE", "LIME reference must contain 2 to 10000 prepared rows.")
        if any(
            not pd.api.types.is_numeric_dtype(dtype) or pd.api.types.is_bool_dtype(dtype)
            for dtype in reference_features.dtypes
        ):
            raise ClassificationError("INVALID_REFERENCE", "LIME reference must contain numeric features.")
        try:
            reference = reference_features.to_numpy(dtype="<f8", copy=True)
        except (TypeError, ValueError) as exc:
            raise ClassificationError("INVALID_REFERENCE", "LIME reference must contain numeric features.") from exc
        if not np.isfinite(reference).all():
            raise ClassificationError("INVALID_REFERENCE", "LIME reference contains non-finite features.")

        self._predictor = predictor
        self._reference = reference
        self._reference_id = reference_id
        self._reference_model_version = reference_model_version
        self._feature_names = manifest.feature_schema
        self._reference_sha256 = hashlib.sha256(
            reference.tobytes(order="C")
        ).hexdigest()

    def explain_observation(
        self,
        observation: ObservationInput,
        *,
        expected_model_version: str,
        explained_class: str,
        random_seed: int = 42,
        num_samples: int = 2000,
        timeout_seconds: float = 10.0,
    ) -> FlowLimeExplanation:
        """Return signed local surrogate weights in class probability space."""
        manifest = self._predictor.manifest
        model = self._predictor.model
        if manifest is None or model is None:
            raise ModelNotReadyError()
        if expected_model_version != manifest.model_version or expected_model_version != self._reference_model_version:
            raise ClassificationError("MODEL_VERSION_MISMATCH", "Requested model and LIME reference must match the loaded model.")
        if manifest.feature_schema != self._feature_names:
            raise ClassificationError("SCHEMA_MISMATCH", "Loaded model schema differs from the LIME reference.")
        if type(random_seed) is not int or not 0 <= random_seed < 2**32:
            raise ClassificationError("INVALID_EXPLANATION_PARAMETERS", "LIME seed must be a valid unsigned 32-bit integer.")
        if type(num_samples) is not int or not 2 <= num_samples <= 5000:
            raise ClassificationError("INVALID_EXPLANATION_PARAMETERS", "LIME samples must be an integer from 2 to 5000.")
        if not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 30:
            raise ClassificationError("INVALID_EXPLANATION_PARAMETERS", "LIME timeout must be within (0, 30] seconds.")

        deadline = monotonic() + timeout_seconds

        def check_deadline() -> None:
            if monotonic() >= deadline:
                raise ClassificationError("EXPLANATION_TIMEOUT", "LIME calculation exceeded its time budget.")

        # Classification applies the production class mapping, decision threshold
        # and calibration. Reject a target that disagrees with the stored class.
        prediction = self._predictor.predict_observations(
            [observation], expected_model_version=expected_model_version
        ).predictions[0]
        check_deadline()
        if prediction.predicted_class != explained_class:
            raise ClassificationError("EXPLAINED_CLASS_MISMATCH", "Requested class differs from the reproduced prediction.")
        raw_classes = [str(label) for label in model.classes_]
        class_names = [manifest.label_mapping.get(label, label) for label in raw_classes]
        target_indices = [index for index, label in enumerate(class_names) if label == explained_class]
        if len(target_indices) != 1:
            raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "LIME target class is ambiguous in model outputs.")
        target_index = target_indices[0]
        row = np.asarray([observation.features[name] for name in self._feature_names], dtype=np.float64)
        kernel_width = 0.75 * math.sqrt(len(self._feature_names))

        def predict_probabilities(samples: np.ndarray) -> np.ndarray:
            # Bound each model call and check the deadline between batches.
            batches = []
            for start in range(0, len(samples), 128):
                check_deadline()
                frame = pd.DataFrame(samples[start:start + 128], columns=self._feature_names)
                batches.append(self._predictor.predict_prepared_probabilities(
                    frame, expected_model_version=expected_model_version
                ))
            check_deadline()
            return np.concatenate(batches, axis=0)

        try:
            explainer = LimeTabularExplainer(
                self._reference,
                mode="classification",
                feature_names=list(self._feature_names),
                class_names=class_names,
                random_state=random_seed,
                discretize_continuous=True,
                discretizer="quartile",
                feature_selection="none",
                kernel_width=kernel_width,
            )
            check_deadline()
            explanation = explainer.explain_instance(
                row,
                predict_probabilities,
                labels=(target_index,),
                num_features=len(self._feature_names),
                num_samples=num_samples,
            )
            check_deadline()
            conditions = explanation.as_list(label=target_index)
            weights = explanation.as_map()[target_index]
            contributions = tuple(
                LimeContribution(self._feature_names[index], condition, float(weight))
                for (index, weight), (condition, _) in zip(weights, conditions, strict=True)
            )
            probability = float(explanation.predict_proba[target_index])
            local_prediction = float(explanation.local_pred[0])
            intercept = float(explanation.intercept[target_index])
            fidelity = float(explanation.score)
        except ClassificationError:
            raise
        except Exception as exc:
            raise ClassificationError("EXPLANATION_FAILED", "LIME calculation failed.") from exc

        if not all(math.isfinite(value) for value in (
            probability, local_prediction, intercept, *(item.weight for item in contributions)
        )):
            raise ClassificationError("EXPLANATION_FAILED", "LIME emitted non-finite values.")

        return FlowLimeExplanation(
            observation_id=observation.observation_id,
            flow_index=observation.flow_index,
            model_version=expected_model_version,
            lime_version=version("lime"),
            explained_class=explained_class,
            output_space="PROBABILITY",
            model_probability=probability,
            local_prediction=local_prediction,
            local_intercept=intercept,
            local_fidelity=fidelity if math.isfinite(fidelity) else None,
            contributions=contributions,
            reference_id=self._reference_id,
            reference_sha256=self._reference_sha256,
            reference_row_count=len(self._reference),
            random_seed=random_seed,
            num_samples=num_samples,
            discretizer="quartile",
            kernel_width=kernel_width,
        )
