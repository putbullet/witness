"""CatBoost observation classification service for WIT-11 (US11).

Loads a verified CatBoost model artifact from an explicit manifest, validates
feature schemas, maps binary or multi-class predictions to ``normal`` /
``suspicious`` (and canonical ``BENIGN`` / ``MALICIOUS`` labels) without
erasing detailed attack classes, and never produces fake or partial results.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier


class ModelNotReadyError(Exception):
    """Raised when classification is requested before a validated model is loaded."""

    def __init__(self, message: str = "No validated classification model is loaded.") -> None:
        super().__init__(message)
        self.code = "MODEL_NOT_READY"
        self.message = message


class ClassificationError(Exception):
    """Raised when input observations or model inference fail validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ModelManifest:
    """Integrity-checked model metadata and label mapping contract."""

    model_version: str
    algorithm: str
    artifact_path: Path
    artifact_sha256: str
    feature_schema: tuple[str, ...]
    benign_labels: tuple[str, ...] = ("BENIGN",)
    label_mapping: Mapping[str, str] = None  # type: ignore[assignment]
    decision_threshold: float = 0.5

    def __post_init__(self) -> None:
        if not self.model_version:
            raise ValueError("model_version must not be empty")
        if not self.feature_schema:
            raise ValueError("feature_schema must not be empty")
        if not 0.0 <= self.decision_threshold <= 1.0:
            raise ValueError("decision_threshold must be in [0.0, 1.0]")
        if self.label_mapping is None:
            object.__setattr__(self, "label_mapping", {})

    @classmethod
    def from_file(cls, manifest_path: Path) -> "ModelManifest":
        if not manifest_path.is_file() or manifest_path.is_symlink():
            raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", "Model manifest file is unavailable.")
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", f"Invalid model manifest JSON: {exc}") from exc

        artifact_ref = Path(raw["artifact_path"])
        artifact_path = artifact_ref if artifact_ref.is_absolute() else (manifest_path.parent / artifact_ref).resolve()

        return cls(
            model_version=str(raw["model_version"]),
            algorithm=str(raw.get("algorithm", "CATBOOST")),
            artifact_path=artifact_path,
            artifact_sha256=str(raw["artifact_sha256"]).lower(),
            feature_schema=tuple(str(col) for col in raw["feature_schema"]),
            benign_labels=tuple(str(lbl) for lbl in raw.get("benign_labels", ["BENIGN"])),
            label_mapping={str(k): str(v) for k, v in raw.get("label_mapping", {}).items()},
            decision_threshold=float(raw.get("decision_threshold", 0.5)),
        )


@dataclass(frozen=True)
class ObservationInput:
    """Single prepared observation with preserved identity and optional endpoints."""

    observation_id: str
    flow_index: int
    features: Mapping[str, float]
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol_number: int | None = None
    flow_started_at: str | None = None


@dataclass(frozen=True)
class ObservationPrediction:
    """Per-observation classification result preserving detailed attack class."""

    observation_id: str
    flow_index: int
    classification: str
    display_label: str
    canonical_label: str
    predicted_class: str
    malicious_probability: float
    confidence: float
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol_number: int | None = None
    flow_started_at: str | None = None


@dataclass(frozen=True)
class ClassificationBatchResult:
    """Complete, reconciled batch classification output."""

    model_version: str
    algorithm: str
    total_observations: int
    normal_count: int
    suspicious_count: int
    complete: bool
    predictions: list[ObservationPrediction]


class CatBoostPredictor:
    """Loads a verified CatBoost classifier once and scores prepared observations."""

    def __init__(self) -> None:
        self._model: CatBoostClassifier | None = None
        self._manifest: ModelManifest | None = None
        self._classes: list[str] = []

    @property
    def is_ready(self) -> bool:
        return self._model is not None and self._manifest is not None

    @property
    def manifest(self) -> ModelManifest | None:
        return self._manifest

    @property
    def model(self) -> CatBoostClassifier | None:
        return self._model

    def clear(self) -> None:
        self._model = None
        self._manifest = None
        self._classes = []

    def load_from_manifest(self, manifest_path: Path) -> ModelManifest:
        """Verify artifact SHA-256 and feature schema, then load the CatBoost model."""
        manifest = ModelManifest.from_file(manifest_path)
        artifact = manifest.artifact_path
        if not artifact.is_file() or artifact.is_symlink():
            raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", "Model artifact file is unavailable.")

        actual_sha256 = hashlib.sha256(artifact.read_bytes()).hexdigest()
        if not hmac.compare_digest(actual_sha256, manifest.artifact_sha256):
            raise ClassificationError(
                "ARTIFACT_INTEGRITY_ERROR",
                "Model artifact SHA-256 verification failed.",
            )

        classifier = CatBoostClassifier()
        try:
            classifier.load_model(str(artifact))
        except Exception as exc:
            raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", f"Unable to load CatBoost model: {exc}") from exc

        model_features = list(getattr(classifier, "feature_names_", []) or [])
        if model_features != list(manifest.feature_schema):
            raise ClassificationError(
                "SCHEMA_MISMATCH",
                "Loaded model feature_names_ do not match the manifest feature_schema.",
            )

        classes = [str(c) for c in getattr(classifier, "classes_", [])]
        if len(classes) < 2:
            raise ClassificationError(
                "ARTIFACT_INTEGRITY_ERROR",
                "Loaded CatBoost model must define at least two output classes.",
            )

        self._model = classifier
        self._manifest = manifest
        self._classes = classes
        return manifest

    def predict_observations(
        self,
        observations: Sequence[ObservationInput],
        *,
        expected_model_version: str | None = None,
    ) -> ClassificationBatchResult:
        """Classify a sequence of prepared observations atomically."""
        if not self.is_ready:
            raise ModelNotReadyError()

        assert self._model is not None
        assert self._manifest is not None

        if expected_model_version is not None and expected_model_version != self._manifest.model_version:
            raise ClassificationError(
                "MODEL_VERSION_MISMATCH",
                f"Expected model version '{expected_model_version}', but '{self._manifest.model_version}' is loaded.",
            )

        if not observations:
            raise ClassificationError("INVALID_OBSERVATIONS", "At least one observation is required.")

        expected_cols = list(self._manifest.feature_schema)
        expected_set = set(expected_cols)
        rows: list[list[float]] = []
        seen_observation_ids: set[str] = set()
        seen_flow_indices: set[int] = set()

        for obs in observations:
            if not obs.observation_id or not obs.observation_id.strip():
                raise ClassificationError("INVALID_OBSERVATIONS", "observation_id must not be empty.")
            if obs.observation_id in seen_observation_ids:
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Duplicate observation_id '{obs.observation_id}' in batch.",
                )
            seen_observation_ids.add(obs.observation_id)

            if obs.flow_index < 0:
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Observation {obs.observation_id} has negative flow_index ({obs.flow_index}).",
                )
            if obs.flow_index in seen_flow_indices:
                raise ClassificationError(
                    "INVALID_OBSERVATIONS",
                    f"Duplicate flow_index {obs.flow_index} in batch.",
                )
            seen_flow_indices.add(obs.flow_index)
            provided_keys = set(obs.features.keys())
            if provided_keys != expected_set:
                missing = sorted(expected_set - provided_keys)
                extra = sorted(provided_keys - expected_set)
                raise ClassificationError(
                    "SCHEMA_MISMATCH",
                    f"Observation {obs.observation_id} feature mismatch (missing={missing[:5]}, extra={extra[:5]}).",
                )
            row_values: list[float] = []
            for col in expected_cols:
                raw_val = obs.features[col]
                if isinstance(raw_val, bool):
                    raise ClassificationError(
                        "INVALID_OBSERVATIONS",
                        f"Observation {obs.observation_id} feature '{col}' cannot be boolean.",
                    )
                val = float(raw_val)
                if not np.isfinite(val):
                    raise ClassificationError(
                        "INVALID_OBSERVATIONS",
                        f"Observation {obs.observation_id} feature '{col}' contains non-finite value.",
                    )
                row_values.append(val)
            rows.append(row_values)

        feature_df = pd.DataFrame(rows, columns=expected_cols)
        try:
            probabilities = np.asarray(self._model.predict_proba(feature_df), dtype=np.float64)
        except Exception as exc:
            raise ClassificationError("INFERENCE_FAILED", f"Model inference failed: {exc}") from exc

        if probabilities.shape != (len(observations), len(self._classes)):
            raise ClassificationError(
                "INFERENCE_FAILED",
                f"Unexpected probability matrix shape {probabilities.shape}.",
            )
        if not np.isfinite(probabilities).all():
            raise ClassificationError("INFERENCE_FAILED", "Model emitted non-finite probabilities.")

        benign_raw_classes = {
            raw_cls
            for raw_cls in self._classes
            if raw_cls in self._manifest.benign_labels
            or self._manifest.label_mapping.get(raw_cls, raw_cls) in self._manifest.benign_labels
        }
        if not benign_raw_classes:
            raise ClassificationError(
                "ARTIFACT_INTEGRITY_ERROR",
                "No benign class in the model matches manifest.benign_labels.",
            )

        benign_indices = [idx for idx, c in enumerate(self._classes) if c in benign_raw_classes]

        predictions: list[ObservationPrediction] = []
        normal_count = 0
        suspicious_count = 0

        for row_idx, obs in enumerate(observations):
            row_probs = probabilities[row_idx]
            benign_prob = float(np.sum(row_probs[benign_indices]))
            malicious_prob = float(np.clip(1.0 - benign_prob, 0.0, 1.0))

            winning_idx = int(np.argmax(row_probs))
            winning_raw = self._classes[winning_idx]
            detailed_class = self._manifest.label_mapping.get(winning_raw, winning_raw)
            confidence = float(np.clip(row_probs[winning_idx], 0.0, 1.0))

            if len(self._classes) == 2:
                is_suspicious = malicious_prob >= self._manifest.decision_threshold
                if is_suspicious and winning_raw in benign_raw_classes:
                    non_benign = [c for c in self._classes if c not in benign_raw_classes]
                    detailed_class = self._manifest.label_mapping.get(non_benign[0], non_benign[0])
                    confidence = malicious_prob
                elif not is_suspicious and winning_raw not in benign_raw_classes:
                    detailed_class = self._manifest.label_mapping.get(
                        self._classes[benign_indices[0]], self._classes[benign_indices[0]]
                    )
                    confidence = float(np.clip(1.0 - malicious_prob, 0.0, 1.0))
            else:
                is_suspicious = (winning_raw not in benign_raw_classes) or (
                    malicious_prob >= self._manifest.decision_threshold
                )

            if is_suspicious:
                classification = "suspicious"
                display_label = "Suspicious"
                canonical_label = "MALICIOUS"
                suspicious_count += 1
            else:
                classification = "normal"
                display_label = "Normal"
                canonical_label = "BENIGN"
                normal_count += 1

            predictions.append(
                ObservationPrediction(
                    observation_id=obs.observation_id,
                    flow_index=obs.flow_index,
                    classification=classification,
                    display_label=display_label,
                    canonical_label=canonical_label,
                    predicted_class=detailed_class,
                    malicious_probability=malicious_prob,
                    confidence=confidence,
                    source_ip=obs.source_ip,
                    destination_ip=obs.destination_ip,
                    source_port=obs.source_port,
                    destination_port=obs.destination_port,
                    protocol_number=obs.protocol_number,
                    flow_started_at=obs.flow_started_at,
                )
            )

        total = len(predictions)
        if total != len(observations) or total != (normal_count + suspicious_count):
            raise ClassificationError(
                "COUNT_MISMATCH",
                "Prediction reconciliation failed; refusing to return partial results.",
            )

        return ClassificationBatchResult(
            model_version=self._manifest.model_version,
            algorithm=self._manifest.algorithm,
            total_observations=total,
            normal_count=normal_count,
            suspicious_count=suspicious_count,
            complete=True,
            predictions=predictions,
        )
