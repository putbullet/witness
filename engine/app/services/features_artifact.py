"""Build and atomically retain WIT-58 model-ready FEATURES artifacts on analysis completion."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import tempfile
from typing import Any, Mapping, Sequence
import uuid

from app.services.explanation_contract import MAX_BODY_BYTES, MAX_TIMEOUT_MS, parse_json, validator
from app.services.explanation_worker import _verify_approved_profile
from app.services.predictor import CatBoostPredictor, _checked_file
from app.services.preprocessing import FeatureSchemaContract

MAX_FEATURES_ARTIFACT_BYTES = 16 * 1024 * 1024


def xai_provisioning_configured() -> bool:
    """Return True only when all required XAI provisioning env vars are populated."""
    required = (
        "WITNESS_EXPLANATION_PROFILES_PATH",
        "WITNESS_EXPLANATION_PROFILES_SHA256",
        "WITNESS_EXPLANATION_CATALOG_PATH",
        "WITNESS_EXPLANATION_PIPELINE_REVISION",
    )
    return all(bool(os.environ.get(name, "").strip()) for name in required)


def retain_features_artifact(
    *,
    analysis_id: str,
    model_version_id: str,
    model_version: str,
    observations: Sequence[Mapping[str, Any]],
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
    results_root: Path = Path("/data/results"),
) -> dict[str, Any]:
    """Validate, build, and atomically write a WIT-58 FEATURES JSON artifact."""
    if not xai_provisioning_configured():
        return {"retained": False, "reason": "XAI_UNCONFIGURED"}

    manifest = predictor.manifest
    model = predictor.model
    if not predictor.is_ready or manifest is None or model is None:
        return {"retained": False, "reason": "MODEL_NOT_READY"}
    if model_version != manifest.model_version:
        return {"retained": False, "reason": "MODEL_VERSION_MISMATCH"}

    try:
        parsed_analysis_id = str(uuid.UUID(analysis_id))
        parsed_model_id = str(uuid.UUID(model_version_id))
    except (ValueError, TypeError):
        return {"retained": False, "reason": "INVALID_IDENTITY"}

    catalog_path = Path(os.environ.get("WITNESS_EXPLANATION_CATALOG_PATH", ""))
    trusted_dir = Path(os.environ.get("WITNESS_TRUSTED_MODEL_DIR", "/models"))
    try:
        if not catalog_path.is_absolute() or catalog_path.is_symlink() or not catalog_path.is_file():
            return {"retained": False, "reason": "CATALOG_UNAVAILABLE"}
        _checked_file(catalog_path, trusted_dir, "CATALOG_UNAVAILABLE", "Explanation catalog")
        catalog_bytes = catalog_path.read_bytes()
        if len(catalog_bytes) > MAX_BODY_BYTES:
            return {"retained": False, "reason": "CATALOG_TOO_LARGE"}
        catalog_sha256 = hashlib.sha256(catalog_bytes).hexdigest()
        catalog = parse_json(catalog_bytes)
        catalog_units = [{"name": item["name"], "unit": item["unit"]} for item in catalog]
    except Exception:
        return {"retained": False, "reason": "CATALOG_INVALID"}

    actual_provenance = {
        "manifestSha256": os.environ.get("WITNESS_EXPECTED_MANIFEST_SHA256", ""),
        "artifactSha256": manifest.artifact_sha256,
        "preprocessingSha256": manifest.preprocessing_sha256,
        "preprocessingVersion": contract.preprocessing_version,
        "extractorName": manifest.extractor_name,
        "extractorVersion": manifest.extractor_version,
        "featureSchemaSha256": contract.contract_sha256(),
        "featureCatalogSha256": catalog_sha256,
        "pipelineRevision": os.environ.get("WITNESS_EXPLANATION_PIPELINE_REVISION", ""),
    }

    try:
        profile = _verify_approved_profile(
            model_version_id=parsed_model_id,
            model_version=model_version,
            feature_schema_version=contract.schema_version,
            provenance=actual_provenance,
            catalog_units=catalog_units,
            predictor=predictor,
            contract=contract,
        )
    except Exception:
        return {"retained": False, "reason": "PROFILE_INCOMPATIBLE"}

    classes = profile["classes"]
    mapped = [manifest.label_mapping.get(label, label) for label in classes]
    req_validator = validator("InternalRequest")
    expected_features = set(contract.feature_columns)

    entries: list[dict[str, Any]] = []
    for item in observations:
        predicted_class = str(item["predicted_class"])
        if mapped.count(predicted_class) != 1:
            return {"retained": False, "reason": "AMBIGUOUS_CLASS_MAPPING"}
        target_index = mapped.index(predicted_class)
        features_map = item["features"]
        if set(features_map) != expected_features:
            return {"retained": False, "reason": "FEATURE_SCHEMA_INCOMPATIBLE"}
        feature_list = []
        for unit_entry in catalog_units:
            name = unit_entry["name"]
            val = float(features_map[name])
            if not math.isfinite(val):
                return {"retained": False, "reason": "NON_FINITE_FEATURE"}
            feature_list.append({"name": name, "unit": unit_entry["unit"], "value": val})

        confidence_raw = item.get("confidence")
        entry = {
            "contractVersion": "1.0.0",
            "identity": {
                "analysisId": parsed_analysis_id,
                "predictionId": str(item["prediction_id"]),
                "observationId": str(item["observation_id"]),
                "flowIndex": int(item["flow_index"]),
                "modelVersionId": parsed_model_id,
                "modelVersion": manifest.model_version,
                "featureSchemaVersion": contract.schema_version,
                "predictedClass": predicted_class,
                "targetClass": predicted_class,
                "targetClassIndex": target_index,
            },
            "method": "SHAP",
            "features": feature_list,
            "provenance": actual_provenance,
            "timeoutMs": MAX_TIMEOUT_MS,
            "expectedPrediction": {
                "canonicalLabel": str(item["canonical_label"]),
                "maliciousProbability": float(item["malicious_probability"]),
                "confidence": float(confidence_raw) if confidence_raw is not None else None,
            },
        }
        if not req_validator.is_valid(entry):
            return {"retained": False, "reason": "INVALID_OBSERVATION_ENVELOPE"}
        entries.append(entry)

    envelope = {"contractVersion": "1.0.0", "observations": entries}
    encoded = json.dumps(envelope, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_FEATURES_ARTIFACT_BYTES:
        return {"retained": False, "reason": "ARTIFACT_LIMIT_EXCEEDED"}

    resolved_root = results_root.resolve(strict=False)
    resolved_root.mkdir(parents=True, exist_ok=True)
    target_dir = (resolved_root / parsed_analysis_id).resolve(strict=False)
    if target_dir.parent != resolved_root or target_dir.is_symlink():
        return {"retained": False, "reason": "UNSAFE_TARGET_PATH"}
    target_dir.mkdir(parents=True, exist_ok=True)
    target_file = target_dir / "features.json"
    if target_file.is_symlink():
        return {"retained": False, "reason": "UNSAFE_TARGET_PATH"}

    fd, tmp_name = tempfile.mkstemp(prefix="features-", suffix=".tmp", dir=str(target_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target_file)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        return {"retained": False, "reason": "WRITE_FAILED"}

    return {
        "retained": True,
        "storageKey": f"{parsed_analysis_id}/features.json",
        "sizeBytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }
