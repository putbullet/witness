"""Global mean-absolute SHAP feature importance aggregation and bounded sampling (WIT-17)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
from time import monotonic
from typing import Any, Mapping, Sequence

import numpy as np

from app.services.explainer import (
    SHAP_FEATURE_PERTURBATION_WIRE,
    FlowShapExplanation,
    ShapTreeExplainerService,
)
from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
)
from app.services.preprocessing import FlowPreprocessor

GLOBAL_AGGREGATION_METHOD = "MEAN_ABSOLUTE_SHAP"
GLOBAL_IMPLEMENTATION_VERSION = "witness-shap-global-v1"
SUPPORTED_GLOBAL_SCOPES = frozenset({"ALL_FLOWS", "MALICIOUS_FLOWS"})
SUPPORTED_SAMPLING_STRATEGIES = frozenset({"AUTO", "ALL", "UNIFORM_DETERMINISTIC", "FIRST_N"})
DEFAULT_GLOBAL_SAMPLE_SIZE = 200
MAX_GLOBAL_SAMPLE_SIZE = 500


@dataclass(frozen=True)
class ShapExplanationRecord:
    """Normalized individual SHAP record eligible for WIT-17 global aggregation."""

    observation_id: str
    flow_index: int
    model_version: str
    feature_schema: tuple[str, ...]
    contributions: Mapping[str, float]
    explained_label: str
    target_class_index: int
    output_space: str = "RAW"
    shap_version: str = "unknown"
    feature_perturbation: str = SHAP_FEATURE_PERTURBATION_WIRE
    approximate: bool = False
    additivity_validated: bool = True
    feature_schema_version: str | None = None
    model_version_id: str | None = None
    reference_data: Mapping[str, Any] | None = None
    provenance: Mapping[str, Any] | None = None

    @classmethod
    def from_flow_explanation(
        cls,
        explanation: FlowShapExplanation,
        *,
        observation_id: str,
        flow_index: int,
        feature_schema_version: str | None = None,
        model_version_id: str | None = None,
        reference_data: Mapping[str, Any] | None = None,
        provenance: Mapping[str, Any] | None = None,
    ) -> "ShapExplanationRecord":
        if not explanation.model_version:
            raise ClassificationError(
                "MODEL_VERSION_MISMATCH",
                "Individual SHAP explanation is missing model_version for global aggregation.",
            )
        return cls(
            observation_id=observation_id,
            flow_index=flow_index,
            model_version=explanation.model_version,
            feature_schema=tuple(explanation.contributions.keys()),
            contributions=dict(explanation.contributions),
            explained_label=explanation.explained_label,
            target_class_index=explanation.target_class_index,
            output_space=explanation.output_space,
            shap_version=explanation.shap_version,
            feature_perturbation=explanation.feature_perturbation,
            approximate=explanation.approximate,
            additivity_validated=explanation.additivity_validated,
            feature_schema_version=feature_schema_version,
            model_version_id=model_version_id,
            reference_data=reference_data,
            provenance=provenance,
        )

    @classmethod
    def from_wit58_response(cls, response: Mapping[str, Any]) -> "ShapExplanationRecord":
        """Build a verified global-aggregation record from a WIT-58 ShapResponse payload."""
        if not isinstance(response, Mapping) or response.get("method") != "SHAP":
            raise ClassificationError(
                "INVALID_OBSERVATIONS",
                "Global aggregation accepts only WIT-58 SHAP explanation payloads.",
            )
        try:
            identity = response["identity"]
            shap_block = response["shap"]
            features = response["features"]
            calculation = response["calculation"]
            raw_contribs = shap_block["contributions"]
            if not isinstance(raw_contribs, Sequence) or isinstance(raw_contribs, (str, bytes)):
                raise TypeError("contributions must be a sequence")
            schema_names = tuple(str(item["name"]) for item in features)
            contrib_names = tuple(str(item["featureName"]) for item in raw_contribs)
            if contrib_names != schema_names:
                raise ClassificationError(
                    "SCHEMA_MISMATCH",
                    "SHAP contributions order does not match response feature list.",
                )
            contributions: dict[str, float] = {}
            for item in raw_contribs:
                val = item["value"]
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    raise ClassificationError(
                        "INVALID_OBSERVATIONS",
                        "SHAP contribution values must be finite numbers.",
                    )
                fval = float(val)
                if not math.isfinite(fval):
                    raise ClassificationError(
                        "INVALID_OBSERVATIONS",
                        "SHAP contribution values must be finite numbers.",
                    )
                contributions[str(item["featureName"])] = fval

            flow_idx = identity["flowIndex"]
            target_idx = identity["targetClassIndex"]
            if isinstance(flow_idx, bool) or not isinstance(flow_idx, int) or flow_idx < 0:
                raise ValueError("Invalid flowIndex")
            if isinstance(target_idx, bool) or not isinstance(target_idx, int) or target_idx < 0:
                raise ValueError("Invalid targetClassIndex")

            return cls(
                observation_id=str(identity["observationId"]),
                flow_index=flow_idx,
                model_version=str(identity["modelVersion"]),
                feature_schema=schema_names,
                contributions=contributions,
                explained_label=str(identity["targetClass"]),
                target_class_index=target_idx,
                output_space=str(response["outputSpace"]),
                shap_version=str(response["methodVersion"]),
                feature_perturbation=str(shap_block["featurePerturbation"]),
                approximate=bool(shap_block["approximate"]),
                additivity_validated=bool(shap_block["additivityValidated"]),
                feature_schema_version=str(identity["featureSchemaVersion"]),
                model_version_id=str(identity["modelVersionId"]),
                reference_data=calculation.get("referenceData"),
                provenance=response.get("provenance"),
            )
        except ClassificationError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise ClassificationError(
                "INVALID_OBSERVATIONS",
                "Invalid WIT-58 SHAP response structure for global aggregation.",
            ) from exc


@dataclass(frozen=True)
class GlobalObservationCandidate:
    """Eligible flow observation candidate paired with its predicted class metadata."""

    observation: ObservationInput
    predicted_class: str
    canonical_label: str | None = None
    malicious_probability: float | None = None
    confidence: float | None = None


@dataclass(frozen=True)
class GlobalSampleSelection:
    """Deterministic, bounded population selection and exclusion audit trail."""

    scope: str
    population_size: int
    eligible_size: int
    requested_sample_size: int
    sample_size: int
    strategy: str
    seed: int | None
    observation_set_sha256: str
    selected_indices: tuple[int, ...]
    included_observation_ids: tuple[str, ...]
    excluded_observations: tuple[Mapping[str, Any], ...]


@dataclass(frozen=True)
class GlobalFeatureImportanceEntry:
    """Single feature entry in descending global importance order."""

    feature_name: str
    value: float
    rank: int


@dataclass(frozen=True)
class GlobalImportanceResult:
    """Aggregated WIT-17 global SHAP feature importance with full provenance."""

    model_version: str
    feature_schema: tuple[str, ...]
    feature_schema_version: str | None
    model_version_id: str | None
    method: str
    shap_version: str
    output_space: str
    aggregation: str
    explained_label: str
    target_class_index: int
    scope: str
    population_size: int
    eligible_size: int
    requested_sample_size: int
    sample_size: int
    strategy: str
    seed: int | None
    observation_set_sha256: str
    included_observation_ids: tuple[str, ...]
    excluded_observations: tuple[Mapping[str, Any], ...]
    feature_perturbation: str
    approximate: bool
    importance: tuple[GlobalFeatureImportanceEntry, ...]
    reference_data: Mapping[str, Any] | None
    provenance: Mapping[str, Any] | None
    limitations: tuple[str, ...]

    def to_wit58_dict(
        self,
        *,
        analysis_id: str,
        model_version_id: str | None = None,
        feature_schema_version: str | None = None,
        provenance: Mapping[str, Any] | None = None,
        duration_ms: int = 0,
        computed_at: str | None = None,
    ) -> dict[str, Any]:
        """Serialize into the exact WIT-58 GlobalImportance JSON contract."""
        resolved_model_id = model_version_id or self.model_version_id
        resolved_schema_version = feature_schema_version or self.feature_schema_version
        resolved_provenance = provenance if provenance is not None else self.provenance
        if not resolved_model_id or not resolved_schema_version or resolved_provenance is None:
            raise ClassificationError(
                "MODEL_COMPATIBILITY_ERROR",
                "GlobalImportance serialization requires modelVersionId, featureSchemaVersion, and provenance.",
            )
        timestamp = computed_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        return {
            "contractVersion": "1.0.0",
            "analysisId": analysis_id,
            "modelVersionId": resolved_model_id,
            "modelVersion": self.model_version,
            "featureSchemaVersion": resolved_schema_version,
            "method": "SHAP",
            "methodVersion": self.shap_version,
            "outputSpace": self.output_space,
            "targetClass": self.explained_label,
            "targetClassIndex": self.target_class_index,
            "aggregation": GLOBAL_AGGREGATION_METHOD,
            "scope": self.scope,
            "sampleSize": self.sample_size,
            "samplingDetails": {
                "populationSize": self.population_size,
                "strategy": self.strategy,
                "seed": self.seed,
                "observationSetSha256": self.observation_set_sha256,
            },
            "importance": [
                {"featureName": entry.feature_name, "value": entry.value}
                for entry in self.importance
            ],
            "provenance": dict(resolved_provenance),
            "calculation": {
                "computedAt": timestamp,
                "durationMs": int(max(0, duration_ms)),
                "implementationVersion": GLOBAL_IMPLEMENTATION_VERSION,
                "referenceData": dict(self.reference_data) if self.reference_data is not None else None,
            },
        }


def compute_observation_set_digest(items: Sequence[tuple[int, str]]) -> str:
    """Compute canonical SHA-256 over the ordered (flow_index, observation_id) set."""
    canonical = json.dumps(
        [[int(flow_idx), str(obs_id)] for flow_idx, obs_id in items],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_seed(seed: int | None) -> int | None:
    if seed is None:
        return None
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2**32:
        raise ClassificationError(
            "INVALID_EXPLANATION_PARAMETERS",
            "Global sampling seed must be null or a 32-bit unsigned integer.",
        )
    return seed


def select_global_population(
    candidates: Sequence[GlobalObservationCandidate],
    *,
    scope: str = "ALL_FLOWS",
    requested_sample_size: int = DEFAULT_GLOBAL_SAMPLE_SIZE,
    strategy: str = "AUTO",
    seed: int | None = 42,
) -> tuple[tuple[GlobalObservationCandidate, ...], GlobalSampleSelection]:
    """Select a bounded, unique, deterministic observation sample for global importance."""
    if scope not in SUPPORTED_GLOBAL_SCOPES:
        raise ClassificationError(
            "INVALID_EXPLANATION_PARAMETERS",
            f"Unsupported global importance scope '{scope}'.",
        )
    if strategy not in SUPPORTED_SAMPLING_STRATEGIES:
        raise ClassificationError(
            "INVALID_EXPLANATION_PARAMETERS",
            f"Unsupported sampling strategy '{strategy}'.",
        )
    if (
        isinstance(requested_sample_size, bool)
        or not isinstance(requested_sample_size, int)
        or not 1 <= requested_sample_size <= MAX_GLOBAL_SAMPLE_SIZE
    ):
        raise ClassificationError(
            "INVALID_EXPLANATION_PARAMETERS",
            f"requestedSampleSize must be between 1 and {MAX_GLOBAL_SAMPLE_SIZE}.",
        )
    validated_seed = _validate_seed(seed)

    if not candidates:
        raise ClassificationError(
            "INVALID_OBSERVATIONS",
            "Cannot compute global feature importance for an empty observation population.",
        )

    seen_ids: set[str] = set()
    seen_flow_indices: set[int] = set()
    for item in candidates:
        obs_id = item.observation.observation_id
        flow_idx = item.observation.flow_index
        if not isinstance(obs_id, str) or not obs_id.strip():
            raise ClassificationError("INVALID_OBSERVATIONS", "Observation ID must be non-empty.")
        if isinstance(flow_idx, bool) or not isinstance(flow_idx, int) or flow_idx < 0:
            raise ClassificationError("INVALID_OBSERVATIONS", "Observation flowIndex must be non-negative.")
        if obs_id in seen_ids or flow_idx in seen_flow_indices:
            raise ClassificationError(
                "INVALID_OBSERVATIONS",
                f"Duplicate observation detected in global population ('{obs_id}', flow_index={flow_idx}).",
            )
        seen_ids.add(obs_id)
        seen_flow_indices.add(flow_idx)

    # Sort candidates deterministically so population digests and RNG picks are order-independent.
    ordered = sorted(
        candidates,
        key=lambda item: (item.observation.flow_index, item.observation.observation_id),
    )

    eligible: list[GlobalObservationCandidate] = []
    excluded: list[dict[str, Any]] = []
    for item in ordered:
        if scope == "MALICIOUS_FLOWS" and item.predicted_class != "MALICIOUS":
            excluded.append({
                "observationId": item.observation.observation_id,
                "flowIndex": item.observation.flow_index,
                "predictedClass": item.predicted_class,
                "reason": "EXCLUDED_BY_MALICIOUS_FLOWS_SCOPE",
            })
            continue
        eligible.append(item)

    if not eligible:
        raise ClassificationError(
            "FEATURES_UNAVAILABLE",
            f"No eligible observations match global scope '{scope}'.",
        )

    eligible_count = len(eligible)
    actual_size = min(eligible_count, requested_sample_size)

    if eligible_count <= requested_sample_size:
        chosen = list(eligible)
        resolved_strategy = "ALL"
        resolved_seed: int | None = None
    elif strategy == "FIRST_N" or (strategy == "AUTO" and validated_seed is None):
        chosen = eligible[:actual_size]
        resolved_strategy = "FIRST_N"
        resolved_seed = None
    else:
        if validated_seed is None:
            raise ClassificationError(
                "INVALID_EXPLANATION_PARAMETERS",
                "UNIFORM_DETERMINISTIC sampling requires a non-null integer seed.",
            )
        rng = np.random.Generator(np.random.PCG64(validated_seed))
        picked_positions = sorted(int(pos) for pos in rng.choice(eligible_count, size=actual_size, replace=False))
        chosen = [eligible[pos] for pos in picked_positions]
        resolved_strategy = "UNIFORM_DETERMINISTIC"
        resolved_seed = validated_seed

    digest = compute_observation_set_digest(
        [(item.observation.flow_index, item.observation.observation_id) for item in chosen]
    )
    selection = GlobalSampleSelection(
        scope=scope,
        population_size=len(ordered),
        eligible_size=eligible_count,
        requested_sample_size=requested_sample_size,
        sample_size=len(chosen),
        strategy=resolved_strategy,
        seed=resolved_seed,
        observation_set_sha256=digest,
        selected_indices=tuple(item.observation.flow_index for item in chosen),
        included_observation_ids=tuple(item.observation.observation_id for item in chosen),
        excluded_observations=tuple(excluded),
    )
    return tuple(chosen), selection


def _coerce_record(item: ShapExplanationRecord | Mapping[str, Any]) -> ShapExplanationRecord:
    if isinstance(item, ShapExplanationRecord):
        return item
    if isinstance(item, Mapping):
        return ShapExplanationRecord.from_wit58_response(item)
    raise ClassificationError(
        "INVALID_OBSERVATIONS",
        "Global aggregation inputs must be ShapExplanationRecord or WIT-58 SHAP response dicts.",
    )


def _validate_contributions(
    record: ShapExplanationRecord,
    expected_schema: tuple[str, ...],
) -> np.ndarray:
    if not isinstance(record.contributions, Mapping):
        raise ClassificationError("INVALID_OBSERVATIONS", "SHAP contributions must be a mapping.")
    if tuple(record.contributions.keys()) != expected_schema or record.feature_schema != expected_schema:
        raise ClassificationError(
            "SCHEMA_MISMATCH",
            "SHAP explanation feature names or ordering do not match the population schema.",
        )

    values = np.empty(len(expected_schema), dtype=np.float64)
    for idx, name in enumerate(expected_schema):
        raw = record.contributions[name]
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ClassificationError(
                "INVALID_OBSERVATIONS",
                f"SHAP contribution for '{name}' must be a finite numeric value.",
            )
        fval = float(raw)
        if not math.isfinite(fval):
            raise ClassificationError(
                "INVALID_OBSERVATIONS",
                f"SHAP contribution for '{name}' is non-finite.",
            )
        values[idx] = fval
    return values


def aggregate_global_shap_importance(
    explanations: Sequence[ShapExplanationRecord | Mapping[str, Any]],
    *,
    expected_model_version: str | None = None,
    expected_feature_schema: Sequence[str] | None = None,
    expected_explained_label: str | None = None,
    expected_target_class_index: int | None = None,
    scope: str = "ALL_FLOWS",
    selection: GlobalSampleSelection | None = None,
    requested_sample_size: int | None = None,
    population_size: int | None = None,
    strategy: str = "ALL",
    seed: int | None = None,
) -> GlobalImportanceResult:
    """Aggregate compatible SHAP records via mean absolute contribution (WIT-17)."""
    if scope not in SUPPORTED_GLOBAL_SCOPES:
        raise ClassificationError(
            "INVALID_EXPLANATION_PARAMETERS",
            f"Unsupported global importance scope '{scope}'.",
        )
    if not explanations:
        raise ClassificationError(
            "INVALID_OBSERVATIONS",
            "Cannot aggregate global feature importance from an empty SHAP population.",
        )

    records = [_coerce_record(item) for item in explanations]

    seen_ids: set[str] = set()
    seen_indices: set[int] = set()
    for rec in records:
        if not isinstance(rec.observation_id, str) or not rec.observation_id.strip():
            raise ClassificationError("INVALID_OBSERVATIONS", "Every SHAP record must define observation_id.")
        if isinstance(rec.flow_index, bool) or not isinstance(rec.flow_index, int) or rec.flow_index < 0:
            raise ClassificationError("INVALID_OBSERVATIONS", "Every SHAP record must define a valid flow_index.")
        if rec.observation_id in seen_ids or rec.flow_index in seen_indices:
            raise ClassificationError(
                "INVALID_OBSERVATIONS",
                f"Duplicate observation '{rec.observation_id}' rejected from global aggregation.",
            )
        seen_ids.add(rec.observation_id)
        seen_indices.add(rec.flow_index)

    first = records[0]
    schema = tuple(expected_feature_schema) if expected_feature_schema is not None else first.feature_schema
    if not schema or len(set(schema)) != len(schema) or any(not isinstance(c, str) or not c.strip() for c in schema):
        raise ClassificationError("SCHEMA_MISMATCH", "Feature schema for global importance must be non-empty and unique.")
    if len(schema) > 256:
        raise ClassificationError("SCHEMA_MISMATCH", "Feature schema exceeds 256 features.")

    target_model_version = expected_model_version or first.model_version
    if not target_model_version or not target_model_version.strip():
        raise ClassificationError("MODEL_VERSION_MISMATCH", "Model version is required for global aggregation.")

    target_label = expected_explained_label if expected_explained_label is not None else first.explained_label
    target_idx = expected_target_class_index if expected_target_class_index is not None else first.target_class_index

    matrix = np.empty((len(records), len(schema)), dtype=np.float64)
    for row_idx, rec in enumerate(records):
        if rec.model_version != target_model_version:
            raise ClassificationError(
                "MODEL_VERSION_MISMATCH",
                f"Mixed or unexpected model versions in global aggregation ('{rec.model_version}' != '{target_model_version}').",
            )
        if rec.model_version_id != first.model_version_id:
            raise ClassificationError(
                "MODEL_VERSION_MISMATCH",
                "Mixed modelVersionId values detected across global SHAP records.",
            )
        if rec.feature_schema_version != first.feature_schema_version:
            raise ClassificationError(
                "SCHEMA_MISMATCH",
                "Mixed featureSchemaVersion values detected across global SHAP records.",
            )
        if rec.output_space != "RAW":
            raise ClassificationError(
                "EXPLANATION_UNAVAILABLE",
                f"WIT-17 global importance requires RAW SHAP values, got '{rec.output_space}'.",
            )
        if rec.explained_label != target_label or rec.target_class_index != target_idx:
            raise ClassificationError(
                "EXPLAINED_CLASS_MISMATCH",
                f"Mixed explained classes in global aggregation ('{rec.explained_label}' vs '{target_label}').",
            )
        if rec.shap_version != first.shap_version or rec.feature_perturbation != first.feature_perturbation or rec.approximate != first.approximate:
            raise ClassificationError(
                "MODEL_COMPATIBILITY_ERROR",
                "Incompatible SHAP methodVersion, perturbation mode, or approximation flag across records.",
            )
        if rec.reference_data != first.reference_data or rec.provenance != first.provenance:
            raise ClassificationError(
                "MODEL_COMPATIBILITY_ERROR",
                "Incompatible referenceData or provenance metadata across global SHAP records.",
            )
        if not rec.additivity_validated:
            raise ClassificationError(
                "ADDITIVITY_FAILED",
                f"SHAP explanation '{rec.observation_id}' failed additivity validation.",
            )
        matrix[row_idx] = _validate_contributions(rec, schema)

    # GlobalImportance(feature_j) = (1/N) * sum(|SHAP_{i,j}|)
    abs_mean = np.mean(np.abs(matrix), axis=0)
    if not np.isfinite(abs_mean).all() or (abs_mean < 0.0).any():
        raise ClassificationError(
            "EXPLANATION_FAILED",
            "Global SHAP aggregation produced non-finite or negative values.",
        )

    ranked_indices = sorted(range(len(schema)), key=lambda idx: (-float(abs_mean[idx]), idx))
    importance_entries = tuple(
        GlobalFeatureImportanceEntry(
            feature_name=schema[idx],
            value=float(abs_mean[idx]),
            rank=rank_pos + 1,
        )
        for rank_pos, idx in enumerate(ranked_indices)
    )

    sample_count = len(records)
    if selection is not None:
        resolved_pop_size = selection.population_size
        resolved_eligible_size = selection.eligible_size
        resolved_req_size = selection.requested_sample_size
        resolved_strategy = selection.strategy
        resolved_seed = selection.seed
        resolved_digest = selection.observation_set_sha256
        resolved_ids = selection.included_observation_ids
        resolved_excluded = selection.excluded_observations
    else:
        resolved_pop_size = population_size if population_size is not None else sample_count
        if resolved_pop_size < sample_count:
            raise ClassificationError(
                "INVALID_EXPLANATION_PARAMETERS",
                "populationSize cannot be smaller than sampleSize.",
            )
        resolved_eligible_size = resolved_pop_size
        resolved_req_size = requested_sample_size if requested_sample_size is not None else sample_count
        resolved_strategy = strategy
        resolved_seed = _validate_seed(seed)
        canonical_pairs = sorted((rec.flow_index, rec.observation_id) for rec in records)
        resolved_digest = compute_observation_set_digest(canonical_pairs)
        resolved_ids = tuple(obs_id for _, obs_id in canonical_pairs)
        resolved_excluded = ()

    limitations = (
        f"Mean absolute TreeSHAP magnitudes in RAW log-odds units over {sample_count} sampled observations ({scope}); direction of effect is intentionally omitted.",
        "Aggregate feature importance describes model score sensitivity within this population and does not prove causal attack origin or replace per-flow analysis.",
    )

    return GlobalImportanceResult(
        model_version=target_model_version,
        feature_schema=schema,
        feature_schema_version=first.feature_schema_version,
        model_version_id=first.model_version_id,
        method="SHAP",
        shap_version=first.shap_version,
        output_space="RAW",
        aggregation=GLOBAL_AGGREGATION_METHOD,
        explained_label=target_label,
        target_class_index=target_idx,
        scope=scope,
        population_size=resolved_pop_size,
        eligible_size=resolved_eligible_size,
        requested_sample_size=resolved_req_size,
        sample_size=sample_count,
        strategy=resolved_strategy,
        seed=resolved_seed,
        observation_set_sha256=resolved_digest,
        included_observation_ids=resolved_ids,
        excluded_observations=resolved_excluded,
        feature_perturbation=first.feature_perturbation,
        approximate=first.approximate,
        importance=importance_entries,
        reference_data=first.reference_data,
        provenance=first.provenance,
        limitations=limitations,
    )


def compute_global_shap_from_observations(
    predictor: CatBoostPredictor,
    candidates: Sequence[GlobalObservationCandidate],
    *,
    scope: str = "ALL_FLOWS",
    explained_class: str = "MALICIOUS",
    target_class_index: int | None = None,
    requested_sample_size: int = DEFAULT_GLOBAL_SAMPLE_SIZE,
    strategy: str = "AUTO",
    seed: int | None = 42,
    preprocessor: FlowPreprocessor | None = None,
    model_version_id: str | None = None,
    feature_schema_version: str | None = None,
    provenance: Mapping[str, Any] | None = None,
    timeout_seconds: float | None = None,
) -> GlobalImportanceResult:
    """Select bounded observations and compute verified WIT-15 global SHAP importance."""
    manifest = predictor.manifest
    model = predictor.model
    if not predictor.is_ready or manifest is None or model is None:
        raise ModelNotReadyError("No validated classification model is loaded.")
    if timeout_seconds is not None and (
        not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 30
    ):
        raise ClassificationError(
            "INVALID_EXPLANATION_PARAMETERS",
            "Global SHAP timeout must be within (0, 30] seconds.",
        )

    deadline = (monotonic() + timeout_seconds) if timeout_seconds is not None else None

    chosen, selection = select_global_population(
        candidates,
        scope=scope,
        requested_sample_size=requested_sample_size,
        strategy=strategy,
        seed=seed,
    )

    shap_service = ShapTreeExplainerService.from_predictor(predictor)
    resolved_target_idx = shap_service._resolve_target_index(
        explained_label=explained_class,
        class_index=target_class_index,
    )
    require_class_match = scope == "MALICIOUS_FLOWS" and explained_class == "MALICIOUS"

    records: list[ShapExplanationRecord] = []
    for candidate in chosen:
        remaining_timeout: float | None = None
        if deadline is not None:
            remaining_timeout = deadline - monotonic()
            if remaining_timeout <= 0.0:
                raise ClassificationError("EXPLANATION_TIMEOUT", "Global SHAP calculation exceeded its time budget.")
        obs = candidate.observation
        explanation = shap_service.explain_observation(
            predictor,
            obs,
            expected_model_version=manifest.model_version,
            explained_class=explained_class,
            target_class_index=resolved_target_idx,
            preprocessor=preprocessor,
            timeout_seconds=remaining_timeout,
            require_predicted_class_match=require_class_match,
        )
        records.append(
            ShapExplanationRecord.from_flow_explanation(
                explanation,
                observation_id=obs.observation_id,
                flow_index=obs.flow_index,
                feature_schema_version=feature_schema_version or manifest.feature_schema_version,
                model_version_id=model_version_id,
                reference_data=None,
                provenance=provenance,
            )
        )

    return aggregate_global_shap_importance(
        records,
        expected_model_version=manifest.model_version,
        expected_feature_schema=manifest.feature_schema,
        expected_explained_label=explained_class,
        expected_target_class_index=resolved_target_idx,
        scope=scope,
        selection=selection,
    )
