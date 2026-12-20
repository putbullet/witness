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
import math
import re
import stat
import tempfile
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
import pandas as pd
from catboost import CatBoostClassifier

from app.services.calibration import SUPPORTED_CALIBRATION_METHODS

SUPPORTED_PREPROCESSING_VERSIONS = frozenset({"median-imputer-v1", "median-imputer-calibrated-v2"})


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
    target_mode: str | None = None
    extractor_name: str | None = None
    extractor_version: str | None = None
    preprocessing_version: str | None = None
    preprocessing_artifact_path: Path | None = None
    preprocessing_sha256: str | None = None
    feature_schema_version: str | None = None
    calibration_method: str | None = None
    calibration_artifact_path: Path | None = None
    calibration_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.model_version, str) or not self.model_version.strip():
            raise ValueError("model_version must not be empty")
        if self.algorithm != "CATBOOST":
            raise ValueError("unsupported algorithm")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", self.artifact_sha256):
            raise ValueError("invalid artifact SHA-256")
        if not self.feature_schema or any(not isinstance(f, str) or not f.strip() for f in self.feature_schema):
            raise ValueError("feature_schema must not be empty")
        if len(set(self.feature_schema)) != len(self.feature_schema):
            raise ValueError("duplicate feature names")
        if not self.benign_labels or any(not isinstance(v, str) or not v.strip() for v in self.benign_labels):
            raise ValueError("invalid benign labels")
        if len(set(self.benign_labels)) != len(self.benign_labels):
            raise ValueError("duplicate benign labels")
        if not isinstance(self.decision_threshold, (int, float)) or isinstance(self.decision_threshold, bool) or not math.isfinite(self.decision_threshold) or not 0.0 <= self.decision_threshold <= 1.0:
            raise ValueError("decision_threshold must be in [0.0, 1.0]")
        if self.label_mapping is None:
            object.__setattr__(self, "label_mapping", {})
        if any(not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip() for k, v in self.label_mapping.items()):
            raise ValueError("invalid label mapping")
        if self.target_mode is not None and self.target_mode not in ("binary", "multiclass"):
            raise ValueError("unsupported target mode")
        if self.extractor_name is not None and self.extractor_name != "cicflowmeter":
            raise ValueError("unsupported extractor")
        if self.extractor_version is not None and self.extractor_version != "0.5.0":
            raise ValueError("incompatible extractor version")
        if self.preprocessing_version is not None and self.preprocessing_version not in SUPPORTED_PREPROCESSING_VERSIONS:
            raise ValueError("unsupported preprocessing version")
        if (self.preprocessing_artifact_path is None) != (self.preprocessing_sha256 is None):
            raise ValueError("incomplete preprocessing metadata")
        if self.preprocessing_artifact_path is not None and self.preprocessing_version is None:
            raise ValueError("preprocessing version missing")
        if (self.extractor_name is None) != (self.extractor_version is None):
            raise ValueError("incomplete extractor metadata")
        if self.preprocessing_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", self.preprocessing_sha256):
            raise ValueError("invalid preprocessing SHA-256")
        if self.calibration_method is not None and self.calibration_method not in SUPPORTED_CALIBRATION_METHODS:
            raise ValueError("unsupported calibration method")
        if (self.calibration_artifact_path is None) != (self.calibration_sha256 is None):
            raise ValueError("incomplete calibration metadata")
        if self.calibration_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", self.calibration_sha256):
            raise ValueError("invalid calibration SHA-256")

    @classmethod
    def from_file(cls, manifest_path: Path, *, trusted_dir: Path, expected_sha256: str) -> "ModelManifest":
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
            raise ClassificationError("MODEL_MANIFEST_UNTRUSTED", "Approved manifest SHA-256 is invalid.")
        _checked_file(manifest_path, trusted_dir, "MODEL_MANIFEST_MISSING", "Model manifest")
        try:
            payload = manifest_path.read_bytes()
        except OSError as exc:
            raise ClassificationError("MODEL_MANIFEST_MISSING", "Model manifest is unreadable.") from exc
        if not hmac.compare_digest(hashlib.sha256(payload).hexdigest(), expected_sha256.lower()):
            raise ClassificationError("MODEL_MANIFEST_UNTRUSTED", "Model manifest SHA-256 verification failed.")
        try:
            raw = json.loads(payload, parse_constant=_reject_json_constant)
            if not isinstance(raw, dict):
                raise ValueError("manifest must be an object")
            required = ("model_version", "algorithm", "artifact_path", "artifact_sha256", "feature_schema", "benign_labels", "label_mapping", "decision_threshold")
            if any(key not in raw for key in required):
                raise ValueError("required field missing")
            for key in ("model_version", "algorithm", "artifact_path", "artifact_sha256"):
                if not isinstance(raw[key], str):
                    raise ValueError("invalid string field")
            if not isinstance(raw["feature_schema"], list) or not isinstance(raw["benign_labels"], list) or not isinstance(raw["label_mapping"], dict):
                raise ValueError("invalid collection field")
            for key in (
                "target_mode",
                "extractor_name",
                "extractor_version",
                "preprocessing_version",
                "preprocessing_artifact_path",
                "preprocessing_sha256",
                "feature_schema_version",
                "calibration_method",
                "calibration_artifact_path",
                "calibration_sha256",
            ):
                if key in raw and not isinstance(raw[key], str):
                    raise ValueError("invalid optional field")
            artifact = _sibling_path(manifest_path, raw["artifact_path"], ".cbm")
            preprocessor = None
            if "preprocessing_artifact_path" in raw:
                preprocessor = _sibling_path(manifest_path, raw["preprocessing_artifact_path"], ".joblib")
            calibrator = None
            if "calibration_artifact_path" in raw:
                calibrator = _sibling_path(manifest_path, raw["calibration_artifact_path"], ".joblib")
            return cls(
                model_version=raw["model_version"], algorithm=raw["algorithm"],
                artifact_path=artifact, artifact_sha256=raw["artifact_sha256"].lower(),
                feature_schema=tuple(raw["feature_schema"]), benign_labels=tuple(raw["benign_labels"]),
                label_mapping=raw["label_mapping"], decision_threshold=raw["decision_threshold"],
                target_mode=raw.get("target_mode"), extractor_name=raw.get("extractor_name"),
                extractor_version=raw.get("extractor_version"), preprocessing_version=raw.get("preprocessing_version"),
                preprocessing_artifact_path=preprocessor, preprocessing_sha256=raw.get("preprocessing_sha256"),
                feature_schema_version=raw.get("feature_schema_version"),
                calibration_method=raw.get("calibration_method"),
                calibration_artifact_path=calibrator,
                calibration_sha256=raw.get("calibration_sha256"),
            )
        except (UnicodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
            raise ClassificationError("MODEL_MANIFEST_INVALID", "Model manifest is invalid or incompatible.") from exc


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Nonstandard JSON constant: {value}")


def _sibling_path(manifest_path: Path, reference: str, suffix: str) -> Path:
    ref = Path(reference)
    if not reference or ref.is_absolute() or ref.name != reference or ref.suffix != suffix or reference in (".", ".."):
        raise ValueError("unsafe artifact reference")
    return manifest_path.parent / ref


def _checked_file(path: Path, trusted_dir: Path, missing_code: str, label: str) -> None:
    try:
        root = trusted_dir.resolve(strict=True)
        if not root.is_dir() or not path.is_absolute() or ".." in path.parts:
            raise ValueError("unsafe location")
        relative = path.relative_to(root)
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("symbolic link")
        mode = path.stat().st_mode
        if not stat.S_ISREG(mode):
            raise ValueError("not a regular file")
    except FileNotFoundError as exc:
        raise ClassificationError(missing_code, f"{label} file is unavailable.") from exc
    except (OSError, ValueError) as exc:
        raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", f"{label} location is unsafe or unreadable.") from exc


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
        self._calibrator: Any | None = None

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
        self._calibrator = None

    def load_from_manifest(
        self, manifest_path: Path, *, trusted_dir: Path,
        expected_model_version: str, expected_manifest_sha256: str,
    ) -> ModelManifest:
        """Approve metadata, verify files, then load the exact verified CBM bytes."""
        self.clear()
        if not expected_model_version or not expected_model_version.strip():
            raise ClassificationError("MODEL_VERSION_MISMATCH", "Approved model version is missing.")
        manifest = ModelManifest.from_file(
            manifest_path, trusted_dir=trusted_dir, expected_sha256=expected_manifest_sha256
        )
        if manifest.model_version != expected_model_version:
            raise ClassificationError("MODEL_VERSION_MISMATCH", "Model version differs from the approved deployment version.")
        _checked_file(manifest.artifact_path, trusted_dir, "MODEL_ARTIFACT_MISSING", "Model artifact")
        try:
            artifact_bytes = manifest.artifact_path.read_bytes()
        except OSError as exc:
            raise ClassificationError("MODEL_ARTIFACT_MISSING", "Model artifact is unreadable.") from exc
        if not hmac.compare_digest(hashlib.sha256(artifact_bytes).hexdigest(), manifest.artifact_sha256):
            raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", "Model artifact SHA-256 verification failed.")
        if manifest.preprocessing_artifact_path is not None:
            _checked_file(manifest.preprocessing_artifact_path, trusted_dir, "MODEL_ARTIFACT_MISSING", "Preprocessing artifact")
            try:
                preprocessor_bytes = manifest.preprocessing_artifact_path.read_bytes()
            except OSError as exc:
                raise ClassificationError("MODEL_ARTIFACT_MISSING", "Preprocessing artifact is unreadable.") from exc
            assert manifest.preprocessing_sha256 is not None
            if not hmac.compare_digest(hashlib.sha256(preprocessor_bytes).hexdigest(), manifest.preprocessing_sha256.lower()):
                raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", "Preprocessing artifact SHA-256 verification failed.")
        loaded_calibrator: Any | None = None
        if manifest.calibration_artifact_path is not None:
            _checked_file(manifest.calibration_artifact_path, trusted_dir, "MODEL_ARTIFACT_MISSING", "Calibration artifact")
            try:
                calibrator_bytes = manifest.calibration_artifact_path.read_bytes()
            except OSError as exc:
                raise ClassificationError("MODEL_ARTIFACT_MISSING", "Calibration artifact is unreadable.") from exc
            assert manifest.calibration_sha256 is not None
            if not hmac.compare_digest(hashlib.sha256(calibrator_bytes).hexdigest(), manifest.calibration_sha256.lower()):
                raise ClassificationError("ARTIFACT_INTEGRITY_ERROR", "Calibration artifact SHA-256 verification failed.")
            try:
                with tempfile.TemporaryDirectory(prefix="witness-calibrator-") as cal_dir:
                    verified_cal = Path(cal_dir) / "verified_calibrator.joblib"
                    verified_cal.write_bytes(calibrator_bytes)
                    loaded_calibrator = joblib.load(verified_cal)
            except Exception as exc:
                raise ClassificationError("MODEL_LOAD_FAILED", "Verified calibration artifact could not be loaded.") from exc
            if not hasattr(loaded_calibrator, "calibrate_proba_matrix"):
                raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Calibration artifact lacks calibrate_proba_matrix().")
        if manifest.extractor_name is not None:
            try:
                installed_extractor = version(manifest.extractor_name)
            except PackageNotFoundError as exc:
                raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Required extractor dependency is unavailable.") from exc
            if installed_extractor != manifest.extractor_version:
                raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Extractor dependency version is incompatible.")

        classifier = CatBoostClassifier()
        try:
            with tempfile.TemporaryDirectory(prefix="witness-model-") as directory:
                verified_copy = Path(directory) / "verified.cbm"
                verified_copy.write_bytes(artifact_bytes)
                classifier.load_model(str(verified_copy), format="cbm")
        except Exception as exc:
            raise ClassificationError("MODEL_LOAD_FAILED", "Verified CatBoost model could not be loaded.") from exc

        model_features = list(getattr(classifier, "feature_names_", []) or [])
        if model_features != list(manifest.feature_schema):
            raise ClassificationError(
                "SCHEMA_MISMATCH",
                "Loaded model feature_names_ do not match the manifest feature_schema.",
            )

        classes = [str(c) for c in getattr(classifier, "classes_", [])]
        if len(classes) < 2:
            raise ClassificationError(
                "MODEL_COMPATIBILITY_ERROR",
                "Loaded CatBoost model must define at least two output classes.",
            )
        if len(set(classes)) != len(classes) or not all(c.strip() for c in classes):
            raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Loaded model has invalid output classes.")
        if manifest.target_mode == "binary" and set(classes) != {"BENIGN", "ATTACK"}:
            raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Binary model output classes are incompatible.")
        if manifest.target_mode == "multiclass" and len(classes) < 2:
            raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Multiclass model output classes are incompatible.")
        if any(c in manifest.benign_labels and manifest.label_mapping.get(c, c) not in manifest.benign_labels for c in classes):
            raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Benign output class mapping is inconsistent.")
        benign = [c for c in classes if c in manifest.benign_labels or manifest.label_mapping.get(c, c) in manifest.benign_labels]
        if not benign or len(benign) == len(classes):
            raise ClassificationError("MODEL_COMPATIBILITY_ERROR", "Model must have benign and malicious output classes.")

        self._model = classifier
        self._manifest = manifest
        self._classes = classes
        self._calibrator = loaded_calibrator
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
        probabilities = self.predict_prepared_probabilities(
            feature_df, expected_model_version=self._manifest.model_version
        )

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
                is_suspicious = malicious_prob >= self._manifest.decision_threshold
                if is_suspicious and winning_raw in benign_raw_classes:
                    non_benign_indices = [
                        idx for idx, cls in enumerate(self._classes) if cls not in benign_raw_classes
                    ]
                    if non_benign_indices:
                        top_attack_idx = max(non_benign_indices, key=lambda idx: float(row_probs[idx]))
                        top_attack_raw = self._classes[top_attack_idx]
                        detailed_class = self._manifest.label_mapping.get(top_attack_raw, top_attack_raw)
                        confidence = malicious_prob
                elif not is_suspicious and winning_raw not in benign_raw_classes and benign_indices:
                    benign_raw = self._classes[benign_indices[0]]
                    detailed_class = self._manifest.label_mapping.get(benign_raw, benign_raw)
                    confidence = float(np.clip(1.0 - malicious_prob, 0.0, 1.0))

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

    def predict_prepared_probabilities(
        self, features: pd.DataFrame, *, expected_model_version: str
    ) -> np.ndarray:
        """Score prepared feature rows in model class order, including calibration."""
        if not self.is_ready:
            raise ModelNotReadyError()
        assert self._model is not None
        assert self._manifest is not None
        if expected_model_version != self._manifest.model_version:
            raise ClassificationError("MODEL_VERSION_MISMATCH", "Expected model version differs from the loaded model.")
        if tuple(features.columns) != self._manifest.feature_schema:
            raise ClassificationError("SCHEMA_MISMATCH", "Prepared feature order differs from the model schema.")
        if features.empty or not np.isfinite(features.to_numpy(dtype=np.float64)).all():
            raise ClassificationError("INVALID_OBSERVATIONS", "Prepared features must contain finite values.")

        try:
            probabilities = np.asarray(self._model.predict_proba(features), dtype=np.float64)
        except Exception as exc:
            raise ClassificationError("INFERENCE_FAILED", "Model inference failed.") from exc
        if probabilities.shape != (len(features), len(self._classes)):
            raise ClassificationError(
                "INFERENCE_FAILED",
                f"Unexpected probability matrix shape {probabilities.shape}.",
            )
        if not np.isfinite(probabilities).all():
            raise ClassificationError("INFERENCE_FAILED", "Model emitted non-finite probabilities.")
        if self._calibrator is not None:
            probabilities = self._calibrator.calibrate_proba_matrix(
                probabilities,
                self._classes,
                label_mapping=dict(self._manifest.label_mapping),
            )
            if not np.isfinite(probabilities).all():
                raise ClassificationError("INFERENCE_FAILED", "Calibrator emitted non-finite probabilities.")
        return probabilities
