"""Isolated explanation calculation with independently verified model inputs."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import math
import os
import sys
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from app.services.explainer import (
    SHAP_IMPLEMENTATION_VERSION,
    ShapTreeExplainerService,
)
from app.services.global_importance import (
    GlobalObservationCandidate,
    compute_global_shap_from_observations,
)
from app.services.explanation_contract import (
    MAX_BODY_BYTES,
    ExplanationError,
    parse_json,
    validator,
)
from app.services.lime_explainer import LimeExplanationService
from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
    _checked_file,
)
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor

MAX_REFERENCE_BYTES = 16 * 1024 * 1024


def verified_bytes(
    path_setting: str,
    digest: str,
    limit: int,
    error_code: str,
    *,
    within_model_dir: bool = False,
) -> bytes:
    """Read a bounded operator-selected file and check its exact-byte digest."""
    path = Path(os.environ.get(path_setting, ""))
    try:
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            raise ValueError("Invalid configured file")
        if within_model_dir:
            _checked_file(
                path,
                Path(os.environ.get("WITNESS_TRUSTED_MODEL_DIR", "/models")),
                error_code,
                "Explanation input",
            )
        with path.open("rb") as handle:
            payload = handle.read(limit + 1)
        if len(payload) > limit or not hmac.compare_digest(
            hashlib.sha256(payload).hexdigest(), digest
        ):
            raise ValueError("Invalid configured digest or size")
        return payload
    except (OSError, ValueError, TypeError, ClassificationError) as exc:
        raise ExplanationError(error_code) from exc


def _verify_approved_profile(
    *,
    model_version_id: str,
    model_version: str,
    feature_schema_version: str,
    provenance: dict,
    catalog_units: list[dict],
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
) -> dict:
    manifest = predictor.manifest
    model = predictor.model
    if manifest is None or model is None:
        raise ExplanationError("HISTORICAL_MODEL_UNAVAILABLE")
    if model_version != manifest.model_version:
        raise ExplanationError("MODEL_VERSION_MISMATCH")

    try:
        profiles = parse_json(verified_bytes(
            "WITNESS_EXPLANATION_PROFILES_PATH",
            os.environ.get("WITNESS_EXPLANATION_PROFILES_SHA256", ""),
            MAX_BODY_BYTES,
            "FEATURE_SCHEMA_INCOMPATIBLE",
        ))
        if set(profiles) != {"models"} or not isinstance(profiles["models"], list):
            raise ValueError("Invalid profile envelope")
        matching = [
            item for item in profiles["models"]
            if item["modelVersionId"] == model_version_id
        ]
        if len(matching) != 1:
            raise ValueError("Missing or ambiguous approved model profile")
        profile = matching[0]
        actual_provenance = {
            "manifestSha256": os.environ.get("WITNESS_EXPECTED_MANIFEST_SHA256", ""),
            "artifactSha256": manifest.artifact_sha256,
            "preprocessingSha256": manifest.preprocessing_sha256,
            "preprocessingVersion": contract.preprocessing_version,
            "extractorName": manifest.extractor_name,
            "extractorVersion": manifest.extractor_version,
            "featureSchemaSha256": contract.contract_sha256(),
            "featureCatalogSha256": provenance["featureCatalogSha256"],
            "pipelineRevision": os.environ.get("WITNESS_EXPLANATION_PIPELINE_REVISION", ""),
        }
        if (
            provenance != actual_provenance
            or profile["provenance"] != actual_provenance
            or profile["modelVersion"] != manifest.model_version
            or profile["featureSchemaVersion"] != contract.schema_version
            or feature_schema_version != contract.schema_version
            or isinstance(profile["decisionThreshold"], bool)
            or profile["decisionThreshold"] != manifest.decision_threshold
            or profile["classes"] != [str(label) for label in model.classes_]
        ):
            raise ValueError("Incompatible model provenance")
        catalog = parse_json(verified_bytes(
            "WITNESS_EXPLANATION_CATALOG_PATH",
            actual_provenance["featureCatalogSha256"],
            MAX_BODY_BYTES,
            "FEATURE_SCHEMA_INCOMPATIBLE",
            within_model_dir=True,
        ))
        units = [{"name": item["name"], "unit": item["unit"]} for item in catalog]
        if (
            units != profile["features"]
            or tuple(item["name"] for item in units) != manifest.feature_schema
            or catalog_units != units
        ):
            raise ValueError("Incompatible feature order or units")
        references = profile["references"]
        if not isinstance(references, list) or len(references) > 16:
            raise ValueError("Invalid reference list")
        for reference in references:
            if not validator("Reference").is_valid(reference):
                raise ValueError("Invalid reference metadata")
    except ExplanationError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ExplanationError("FEATURE_SCHEMA_INCOMPATIBLE") from exc
    return profile


def verified_profile(request: dict, predictor: CatBoostPredictor, contract: FeatureSchemaContract) -> dict:
    identity = request["identity"]
    return _verify_approved_profile(
        model_version_id=identity["modelVersionId"],
        model_version=identity["modelVersion"],
        feature_schema_version=identity["featureSchemaVersion"],
        provenance=request["provenance"],
        catalog_units=[{"name": item["name"], "unit": item["unit"]} for item in request["features"]],
        predictor=predictor,
        contract=contract,
    )


def load_reference(profile: dict, feature_names: tuple[str, ...]) -> tuple[pd.DataFrame, dict]:
    reference_id = os.environ.get("WITNESS_LIME_REFERENCE_ID", "")
    candidates = [item for item in profile["references"] if item["id"] == reference_id]
    if len(candidates) != 1:
        raise ExplanationError("EXPLANATION_UNAVAILABLE")
    reference = candidates[0]
    if not 2 <= reference["rowCount"] <= 10_000:
        raise ExplanationError("EXPLANATION_UNAVAILABLE")
    payload = verified_bytes(
        "WITNESS_LIME_REFERENCE_PATH", reference["sha256"],
        MAX_REFERENCE_BYTES, "EXPLANATION_UNAVAILABLE", within_model_dir=True,
    )
    try:
        frame = pd.read_csv(io.BytesIO(payload), float_precision="round_trip")
        if len(frame) != reference["rowCount"] or tuple(frame.columns) != feature_names:
            raise ValueError("Incompatible reference rows")
        return frame, reference
    except (ValueError, TypeError) as exc:
        raise ExplanationError("EXPLANATION_UNAVAILABLE") from exc


def _verify_and_predict_observation(
    request: dict,
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
) -> tuple[dict, ObservationInput, str, int]:
    """Validate WIT-58 request, provenance, target class, and prediction reproducibility."""
    if not validator("InternalRequest").is_valid(request):
        raise ExplanationError("FEATURES_UNAVAILABLE")
    profile = verified_profile(request, predictor, contract)
    manifest = predictor.manifest
    assert manifest is not None
    identity = request["identity"]
    classes = profile["classes"]
    mapped = [manifest.label_mapping.get(label, label) for label in classes]
    target = identity["targetClass"]
    target_class_index = int(identity["targetClassIndex"])
    if (
        int(identity["predictionId"]) > 2**63 - 1
        or target != identity["predictedClass"]
        or mapped.count(target) != 1
        or mapped.index(target) != target_class_index
    ):
        raise ExplanationError("FEATURES_UNAVAILABLE")

    observation = ObservationInput(
        observation_id=identity["observationId"],
        flow_index=int(identity["flowIndex"]),
        features={feature["name"]: float(feature["value"]) for feature in request["features"]},
    )
    prediction = predictor.predict_observations(
        [observation], expected_model_version=manifest.model_version
    ).predictions[0]
    expected = request["expectedPrediction"]

    def close(actual: float, persisted: float) -> bool:
        return math.isfinite(actual) and abs(actual - persisted) <= 1e-8 + 1e-6 * abs(persisted)

    if (
        prediction.predicted_class != target
        or prediction.canonical_label != expected["canonicalLabel"]
        or not close(prediction.malicious_probability, expected["maliciousProbability"])
        or (expected["confidence"] is not None and not close(prediction.confidence, expected["confidence"]))
    ):
        raise ExplanationError("FEATURES_UNAVAILABLE")

    return profile, observation, target, target_class_index


def calculate_shap(
    request: dict,
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
    *,
    preprocessor: FlowPreprocessor | None = None,
) -> dict:
    """Compute a verified WIT-58 individual SHAP explanation."""
    if not validator("InternalRequest").is_valid(request):
        raise ExplanationError("FEATURES_UNAVAILABLE")
    if request["method"] != "SHAP":
        raise ExplanationError("EXPLANATION_UNAVAILABLE")
    _, observation, target, target_class_index = _verify_and_predict_observation(
        request, predictor, contract
    )
    manifest = predictor.manifest
    assert manifest is not None

    service = ShapTreeExplainerService.from_predictor(predictor)
    result = service.explain_observation(
        predictor,
        observation,
        expected_model_version=manifest.model_version,
        explained_class=target,
        target_class_index=target_class_index,
        preprocessor=preprocessor,
        timeout_seconds=request["timeoutMs"] / 1000,
    )
    response = {
        "contractVersion": request["contractVersion"],
        "identity": request["identity"],
        "method": "SHAP",
        "methodVersion": result.shap_version,
        "outputSpace": result.output_space,
        "features": request["features"],
        "provenance": request["provenance"],
        "calculation": {
            "computedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "durationMs": 0,  # Parent records the complete worker wall time.
            "implementationVersion": SHAP_IMPLEMENTATION_VERSION,
            "referenceData": None,
        },
        "shap": {
            "baseline": result.base_value,
            "modelOutput": result.model_output,
            "contributions": [
                {"featureName": name, "value": result.contributions[name]}
                for name in manifest.feature_schema
            ],
            "absoluteTolerance": result.absolute_tolerance,
            "relativeTolerance": result.relative_tolerance,
            "additivityResidual": result.additivity_residual,
            "additivityValidated": result.additivity_validated,
            "featurePerturbation": result.feature_perturbation,
            "approximate": result.approximate,
        },
    }
    if not validator("ShapResponse").is_valid(response):
        raise ExplanationError("ENGINE_INVALID_RESPONSE")
    return response


def calculate_lime(request: dict, predictor: CatBoostPredictor, contract: FeatureSchemaContract) -> dict:
    if not validator("InternalRequest").is_valid(request):
        raise ExplanationError("FEATURES_UNAVAILABLE")
    if request["method"] != "LIME":
        raise ExplanationError("EXPLANATION_UNAVAILABLE")
    profile, observation, target, _ = _verify_and_predict_observation(request, predictor, contract)
    manifest = predictor.manifest
    assert manifest is not None
    identity = request["identity"]

    frame, reference = load_reference(profile, manifest.feature_schema)
    result = LimeExplanationService(
        predictor, frame, reference_id=reference["id"],
        reference_model_version=manifest.model_version,
    ).explain_observation(
        observation,
        expected_model_version=manifest.model_version,
        explained_class=target,
        timeout_seconds=request["timeoutMs"] / 1000,
    )
    response = {
        "contractVersion": request["contractVersion"],
        "identity": identity,
        "method": "LIME",
        "methodVersion": result.lime_version,
        "outputSpace": result.output_space,
        "features": request["features"],
        "provenance": request["provenance"],
        "calculation": {
            "computedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "durationMs": 0,  # Parent records the complete worker wall time.
            "implementationVersion": "witness-lime-v1",
            "referenceData": reference,
        },
        "lime": {
            "conditions": [
                {"featureName": item.feature, "condition": item.condition, "weight": item.weight}
                for item in result.contributions
            ],
            "randomSeed": result.random_seed,
            "numSamples": result.num_samples,
            "numFeatures": len(result.contributions),
            "kernelWidth": result.kernel_width,
            "discretizeContinuous": True,
            "featureSelection": "none",
            "distanceMetric": "euclidean",
            "intercept": result.local_intercept,
            "surrogateOutput": result.local_prediction,
            "modelOutput": result.model_probability,
            "localFidelityR2": result.local_fidelity,
        },
    }
    if not validator("LimeResponse").is_valid(response):
        raise ExplanationError("ENGINE_INVALID_RESPONSE")
    return response


def calculate_global_shap(
    request: dict,
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
    *,
    preprocessor: FlowPreprocessor | None = None,
) -> dict:
    """Compute a verified WIT-58 GlobalImportance response via WIT-15 TreeSHAP."""
    if not validator("GlobalInternalRequest").is_valid(request):
        raise ExplanationError("FEATURES_UNAVAILABLE")
    profile = _verify_approved_profile(
        model_version_id=request["modelVersionId"],
        model_version=request["modelVersion"],
        feature_schema_version=request["featureSchemaVersion"],
        provenance=request["provenance"],
        catalog_units=request["featureCatalog"],
        predictor=predictor,
        contract=contract,
    )
    manifest = predictor.manifest
    assert manifest is not None
    classes = profile["classes"]
    mapped = [manifest.label_mapping.get(label, label) for label in classes]
    target = request["targetClass"]
    target_class_index = int(request["targetClassIndex"])
    if mapped.count(target) != 1 or mapped.index(target) != target_class_index:
        raise ExplanationError("FEATURES_UNAVAILABLE")

    feature_names = manifest.feature_schema
    raw_observations = request["observations"]
    if (
        len(raw_observations) > request["requestedSampleSize"]
        or len(raw_observations) > request["populationSize"]
    ):
        raise ExplanationError("INVALID_EXPLANATION_REQUEST")
    candidates: list[GlobalObservationCandidate] = []
    expected_by_id: dict[str, dict] = {}
    for item in raw_observations:
        values = item["values"]
        if len(values) != len(feature_names) or any(
            isinstance(v, bool) or not math.isfinite(float(v)) for v in values
        ):
            raise ExplanationError("FEATURE_SCHEMA_INCOMPATIBLE")
        obs = ObservationInput(
            observation_id=item["observationId"],
            flow_index=int(item["flowIndex"]),
            features={name: float(val) for name, val in zip(feature_names, values, strict=True)},
        )
        expected = item["expectedPrediction"]
        expected_by_id[obs.observation_id] = expected
        candidates.append(
            GlobalObservationCandidate(
                observation=obs,
                predicted_class=str(expected["predictedClass"]),
                canonical_label=str(expected["canonicalLabel"]),
                malicious_probability=float(expected["maliciousProbability"]),
                confidence=float(expected["confidence"]) if expected["confidence"] is not None else None,
            )
        )

    batch = predictor.predict_observations(
        [item.observation for item in candidates],
        expected_model_version=manifest.model_version,
    )

    def close(actual: float, persisted: float) -> bool:
        return math.isfinite(actual) and abs(actual - persisted) <= 1e-8 + 1e-6 * abs(persisted)

    for pred in batch.predictions:
        expected = expected_by_id[pred.observation_id]
        if (
            pred.predicted_class != expected["predictedClass"]
            or pred.canonical_label != expected["canonicalLabel"]
            or not close(pred.malicious_probability, expected["maliciousProbability"])
            or (expected["confidence"] is not None and not close(pred.confidence, expected["confidence"]))
        ):
            raise ExplanationError("FEATURES_UNAVAILABLE")

    result = compute_global_shap_from_observations(
        predictor,
        candidates,
        scope=request["scope"],
        explained_class=target,
        target_class_index=target_class_index,
        requested_sample_size=len(candidates),
        strategy="ALL",
        seed=None,
        preprocessor=preprocessor,
        model_version_id=request["modelVersionId"],
        feature_schema_version=request["featureSchemaVersion"],
        provenance=request["provenance"],
        timeout_seconds=request["timeoutMs"] / 1000,
    )
    response = result.to_wit58_dict(
        analysis_id=request["analysisId"],
        model_version_id=request["modelVersionId"],
        feature_schema_version=request["featureSchemaVersion"],
        provenance=request["provenance"],
        duration_ms=0,
    )
    response["samplingDetails"].update({
        "populationSize": request["populationSize"],
        "strategy": request["samplingStrategy"],
        "seed": request["seed"],
    })
    if not validator("GlobalImportance").is_valid(response):
        raise ExplanationError("ENGINE_INVALID_RESPONSE")
    return response


async def run(request: dict) -> dict:
    # Reuse the same startup verification and preprocessing contract as inference.
    # A fresh process can be killed without interrupting the serving model.
    from app import main as engine

    async with AsyncExitStack() as stack:
        try:
            await stack.enter_async_context(engine.lifespan(engine.app))
        except RuntimeError as exc:
            raise ExplanationError("HISTORICAL_MODEL_UNAVAILABLE") from exc
        if engine.analysis_preprocessor is None:
            raise ExplanationError("HISTORICAL_MODEL_UNAVAILABLE")
        if isinstance(request, dict) and "observations" in request and "scope" in request:
            return calculate_global_shap(
                request,
                engine.predictor,
                engine.analysis_preprocessor.contract,
                preprocessor=engine.analysis_preprocessor,
            )
        method = request.get("method") if isinstance(request, dict) else None
        if method == "SHAP":
            return calculate_shap(
                request,
                engine.predictor,
                engine.analysis_preprocessor.contract,
                preprocessor=engine.analysis_preprocessor,
            )
        if method == "LIME":
            return calculate_lime(request, engine.predictor, engine.analysis_preprocessor.contract)
        raise ExplanationError("EXPLANATION_UNAVAILABLE")


def main() -> None:
    try:
        request = parse_json(sys.stdin.buffer.read(MAX_BODY_BYTES + 1))
        response = asyncio.run(run(request))
        envelope = {"response": response}
    except ExplanationError as exc:
        envelope = {"error": exc.code}
    except ModelNotReadyError:
        envelope = {"error": "HISTORICAL_MODEL_UNAVAILABLE"}
    except ClassificationError as exc:
        envelope = {"error": {
            "MODEL_VERSION_MISMATCH": "MODEL_VERSION_MISMATCH",
            "SCHEMA_MISMATCH": "FEATURE_SCHEMA_INCOMPATIBLE",
            "MODEL_COMPATIBILITY_ERROR": "FEATURE_SCHEMA_INCOMPATIBLE",
            "INVALID_REFERENCE": "EXPLANATION_UNAVAILABLE",
            "EXPLANATION_UNAVAILABLE": "EXPLANATION_UNAVAILABLE",
            "EXPLANATION_TIMEOUT": "EXPLANATION_TIMEOUT",
            "EXPLAINED_CLASS_MISMATCH": "FEATURES_UNAVAILABLE",
            "INVALID_OBSERVATIONS": "FEATURES_UNAVAILABLE",
            "ADDITIVITY_FAILED": "ENGINE_INVALID_RESPONSE",
            "EXPLANATION_FAILED": "ENGINE_INVALID_RESPONSE",
        }.get(exc.code, "ENGINE_INVALID_RESPONSE")}
    except Exception:
        envelope = {"error": "ENGINE_INVALID_RESPONSE"}
    sys.stdout.write(json.dumps(envelope, allow_nan=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
