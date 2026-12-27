"""FastAPI service for WITNESS capture validation, packet previews, and health."""

import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from struct import error as StructError
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel
from scapy.error import Scapy_Exception
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader

from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
)
from app.services.explanation_api import explain_global_request, explain_request
from app.services.explanation_contract import openapi_schema
from app.services.features_artifact import retain_features_artifact
from app.services.flow_extractor import EXTRACTOR_NAME, FlowExtractionError, _installed_extractor_version
from app.services.schemas import (
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    WITNESS_CAUSAL_WINDOW_FEATURES,
    WITNESS_STRUCTURAL_SCAN_FEATURES,
    WITNESS_TCP_TRANSPORT_FEATURES,
)
from app.services.limits import max_capture_packets
from app.services.preprocessing import (
    FeatureSchemaContract, FlowPreprocessor, PreprocessingError, prepare_capture_flows,
)

APP_VERSION = "0.1.0"
CAPTURES_PATH = Path("/data/captures")
RESULTS_PATH = Path("/data/results")
PREVIEW_LIMIT = 50
MAX_CAPTURE_PACKETS = max_capture_packets()
CAPTURE_KEY_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(pcap|pcapng)$"
)
PREVIEW_COLUMNS = [
    "Packet",
    "Timestamp (UTC)",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Length",
]
PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    132: "SCTP",
}
PARSER_VERSION = "scapy-" + version("scapy")

EXPECTED_DEPENDENCIES = {
    "fastapi": "0.165.1",
    "uvicorn": "0.55.0",
    "cicflowmeter": "0.5.0",
    "catboost": "1.2.10",
    "shap": "0.54.1",
    "lime": "0.2.0.1",
    "jsonschema": "4.26.0",
    "pandas": "2.2.3",
    "numpy": "2.3.4",
    "scikit-learn": "1.9.1",
    "pydantic": "2.12.5",
    "scapy": "2.6.1",
}

predictor = CatBoostPredictor()
analysis_preprocessor: FlowPreprocessor | None = None
model_logger = logging.getLogger("uvicorn.error")
internal_bearer = HTTPBearer(
    auto_error=False,
    scheme_name="InternalBearer",
    description="Shared internal Bearer token; only Spring Boot calls these routes.",
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global analysis_preprocessor
    analysis_preprocessor = None
    manifest_env = os.environ.get("WITNESS_MODEL_MANIFEST_PATH", "").strip()
    if manifest_env:
        model_logger.info("event=model_load_started")
        try:
            manifest = predictor.load_from_manifest(
                Path(manifest_env),
                trusted_dir=Path(os.environ.get("WITNESS_TRUSTED_MODEL_DIR", "/models")),
                expected_model_version=os.environ.get("WITNESS_EXPECTED_MODEL_VERSION", ""),
                expected_manifest_sha256=os.environ.get("WITNESS_EXPECTED_MANIFEST_SHA256", ""),
            )
            if (manifest.extractor_name == EXTRACTOR_NAME
                    and manifest.extractor_version == _installed_extractor_version()):
                manifest_feature_set = set(manifest.feature_schema)
                ordered_v1_2_known = (
                    CIC_UNSW_NB15_FEATURE_COLUMNS
                    + WITNESS_STRUCTURAL_SCAN_FEATURES
                    + WITNESS_TCP_TRANSPORT_FEATURES
                    + WITNESS_CAUSAL_WINDOW_FEATURES
                )
                if manifest_feature_set.issubset(set(CIC_UNSW_NB15_FEATURE_COLUMNS)):
                    excluded_columns = tuple(
                        col for col in CIC_UNSW_NB15_FEATURE_COLUMNS if col not in manifest_feature_set
                    )
                elif manifest_feature_set.issubset(set(ordered_v1_2_known)):
                    excluded_columns = tuple(
                        col for col in ordered_v1_2_known if col not in manifest_feature_set
                    )
                else:
                    excluded_columns = ()
                contract = FeatureSchemaContract(
                    schema_version=manifest.feature_schema_version or manifest.model_version,
                    feature_columns=manifest.feature_schema,
                    excluded_columns=excluded_columns,
                    strict_column_order=bool(manifest.feature_schema_version),
                    non_finite_policy=("IMPUTE_WITH_ARTIFACT" if manifest.preprocessing_artifact_path else "REJECT"),
                    preprocessing_version=manifest.preprocessing_version or "schema-contract-v1",
                )
                analysis_preprocessor = (
                    FlowPreprocessor.from_artifact_file(
                        contract, manifest.preprocessing_artifact_path,
                        expected_sha256=manifest.preprocessing_sha256,
                    ) if manifest.preprocessing_artifact_path else FlowPreprocessor(contract)
                )
        except (ClassificationError, PreprocessingError, ValueError) as exc:
            predictor.clear()
            analysis_preprocessor = None
            code = getattr(exc, "code", "MODEL_COMPATIBILITY_ERROR")
            model_logger.error("event=model_load_failed code=%s", code)
            raise RuntimeError(f"Model startup validation failed: {code}") from None
        model_logger.info(
            "event=model_load_success version=%s algorithm=%s integrity=verified compatibility=verified",
            manifest.model_version, manifest.algorithm,
        )
    else:
        predictor.clear()
        if os.environ.get("WITNESS_EXPECTED_MODEL_VERSION", "").strip() or os.environ.get("WITNESS_EXPECTED_MANIFEST_SHA256", "").strip():
            model_logger.error("event=model_load_failed code=MODEL_MANIFEST_MISSING")
            raise RuntimeError("Model startup validation failed: MODEL_MANIFEST_MISSING")
        model_logger.info("event=model_unconfigured readiness=false")
    yield
    analysis_preprocessor = None
    predictor.clear()


app = FastAPI(
    title="WITNESS AI Engine",
    description="Structural capture validation, packet previews, infrastructure health, and schema-validated classification.",
    version=APP_VERSION,
    lifespan=lifespan,
)


class ApiModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class PacketRow(ApiModel):
    packet_number: int
    timestamp: str | None
    source_ip: str | None
    destination_ip: str | None
    protocol: str | None
    length: int


class NumericStatistics(ApiModel):
    minimum: int | None
    maximum: int | None
    mean: float | None
    standard_deviation: float | None


class PreviewSummary(ApiModel):
    total_observations: int
    total_columns: int
    missing_values: int
    total_captured_bytes: int
    protocol_distribution: dict[str, int]
    packet_length: NumericStatistics


class CapturePreview(ApiModel):
    summary: PreviewSummary
    columns: list[str]
    rows: list[PacketRow]


class CaptureValidation(ApiModel):
    valid: bool
    parser_version: str
    packet_count: int | None
    error_code: str | None
    retryable: bool


class DependencyHealth(ApiModel):
    expected: str
    installed: str
    ok: bool


class StorageHealth(ApiModel):
    path: str
    readable: bool
    writable: bool | None = None


class HealthResponse(ApiModel):
    status: str
    service: str
    model_ready: bool
    model_version: str | None
    analysis_pipeline_ready: bool
    dependencies: dict[str, DependencyHealth]
    storage: dict[str, StorageHealth]


class ObservationPayload(ApiModel):
    observation_id: str = Field(description="Unique identifier within this batch.")
    flow_index: int = Field(description="Unique, zero-based flow index.")
    features: dict[str, float] = Field(
        description="Finite numeric values for exactly the loaded manifest's feature schema."
    )
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol_number: int | None = None
    flow_started_at: str | None = None


class ClassifyObservationsRequest(ApiModel):
    observations: list[ObservationPayload] = Field(
        description="Nonempty batch with unique observation IDs and flow indexes."
    )
    expected_model_version: str | None = Field(
        default=None,
        description="Optional to the engine; Spring Boot sends its selected model version.",
    )


class FeaturesArtifactObservation(ApiModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: str = Field(min_length=1, max_length=255)
    flow_index: int = Field(ge=0)
    prediction_id: str = Field(pattern=r"^[1-9][0-9]{0,18}$")
    predicted_class: str = Field(min_length=1, max_length=160)
    canonical_label: str = Field(pattern=r"^(BENIGN|MALICIOUS)$")
    malicious_probability: float = Field(ge=0.0, le=1.0)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    features: dict[str, float]


class FeaturesArtifactRequest(ApiModel):
    model_config = ConfigDict(extra="forbid")

    analysis_id: str = Field(min_length=1)
    model_version_id: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    observations: list[FeaturesArtifactObservation] = Field(min_length=1)


class FeaturesArtifactResponse(ApiModel):
    retained: bool
    storage_key: str | None = None
    size_bytes: int | None = None
    sha256: str | None = None
    reason: str | None = None


class PrepareCaptureRequest(ApiModel):
    expected_size_bytes: int = Field(gt=0)
    expected_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_model_version: str = Field(min_length=1)


class CaptureCoverage(ApiModel):
    total_packets: int
    supported_ipv4_transport_packets: int
    skipped_packets: int
    supported_ratio: float
    unsupported_traffic_present: bool
    skipped_by_protocol: dict[str, int]


class PreparedObservationsResponse(ApiModel):
    model_version: str
    total_observations: int
    observations: list[ObservationPayload]
    coverage: CaptureCoverage | None = None


class AnalysisReadinessResponse(ApiModel):
    analysis_pipeline_ready: bool
    model_version: str | None


class ObservationPredictionPayload(ApiModel):
    observation_id: str
    flow_index: int
    classification: str
    display_label: str
    canonical_label: str
    predicted_class: str
    malicious_probability: float = Field(
        description="Model output assigned to malicious classes; not a certainty."
    )
    confidence: float = Field(description="Score of the selected class.")
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol_number: int | None = None
    flow_started_at: str | None = None


class ClassificationBatchResponse(ApiModel):
    model_version: str
    algorithm: str
    total_observations: int
    normal_count: int
    suspicious_count: int
    complete: bool = Field(description="True only when all observations were classified.")
    predictions: list[ObservationPredictionPayload]


class CaptureReadFailure(Exception):
    def __init__(self, code: str, retryable: bool) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


class StrictCaptureStream:
    """Preserves Scapy parsing while rejecting short reads inside file structures."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        data = self._stream.read(size)
        if size > 0 and data and len(data) < size:
            raise CaptureReadFailure("MALFORMED_CAPTURE", False)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _dependency_status() -> dict[str, dict[str, str | bool]]:
    checks: dict[str, dict[str, str | bool]] = {}
    for package, expected in EXPECTED_DEPENDENCIES.items():
        try:
            installed = version(package)
        except PackageNotFoundError:
            installed = "missing"
        checks[package] = {
            "expected": expected,
            "installed": installed,
            "ok": installed == expected,
        }
    return checks


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["Health"],
    summary="Engine infrastructure health",
    description="Infrastructure readiness and model readiness are reported separately.",
    responses={503: {"model": HealthResponse, "description": "Engine infrastructure is unhealthy."}},
)
def health_check() -> JSONResponse:
    dependencies = _dependency_status()
    captures_readable = CAPTURES_PATH.is_dir() and os.access(CAPTURES_PATH, os.R_OK | os.X_OK)
    results_readable = RESULTS_PATH.is_dir() and os.access(RESULTS_PATH, os.R_OK | os.X_OK)
    results_writable = RESULTS_PATH.is_dir() and os.access(
        RESULTS_PATH, os.R_OK | os.W_OK | os.X_OK
    )
    healthy = (
        all(item["ok"] for item in dependencies.values())
        and captures_readable
        and results_readable
        and results_writable
    )

    payload: dict[str, Any] = {
        "status": "ok" if healthy else "unhealthy",
        "service": "witness-engine",
        "model_ready": predictor.is_ready,
        "model_version": predictor.manifest.model_version if predictor.manifest else None,
        "analysis_pipeline_ready": healthy and predictor.is_ready and analysis_preprocessor is not None,
        "dependencies": dependencies,
        "storage": {
            "captures": {"path": str(CAPTURES_PATH), "readable": captures_readable},
            "results": {
                "path": str(RESULTS_PATH),
                "readable": results_readable,
                "writable": results_writable,
            },
        },
    }
    return JSONResponse(payload, status_code=200 if healthy else 503)


@app.get(
    "/internal/captures/{storage_key}/preview",
    response_model=CapturePreview,
    tags=["Captures"],
    summary="Preview a validated capture",
    description="Reads a verified server-generated capture key; no browser access or packet payload.",
    dependencies=[Depends(internal_bearer)],
    responses={
        401: {"description": "Missing or invalid internal Bearer token."},
        404: {"description": "Invalid capture storage key."},
        422: {"description": "Capture size or contents are unavailable."},
        503: {"description": "Internal token not configured or capture storage unavailable."},
    },
)
def capture_preview(
    storage_key: str,
    expected_size_bytes: int = Query(gt=0),
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> CapturePreview:
    try:
        _require_internal_access(authorization)
        resolved_path = _resolve_capture_path(storage_key, expected_size_bytes)
    except CaptureReadFailure as failure:
        status_code = 404 if failure.code == "INVALID_STORAGE_KEY" else 422
        raise HTTPException(status_code=status_code, detail="Capture data is unavailable.") from failure

    rows: list[PacketRow] = []
    protocols: Counter[str] = Counter()
    packet_count = 0
    missing_values = 0
    captured_bytes = 0
    minimum_length: int | None = None
    maximum_length: int | None = None
    mean_length = 0.0
    squared_differences = 0.0

    try:
        with resolved_path.open("rb") as capture_stream:
            with PcapReader(StrictCaptureStream(capture_stream)) as reader:
                for packet in reader:
                    packet_count += 1
                    if packet_count > MAX_CAPTURE_PACKETS:
                        raise HTTPException(status_code=413, detail="Capture exceeds the packet processing limit.")
                    timestamp = _packet_timestamp(packet)
                    ipv4 = packet.getlayer(IP)
                    ipv6 = packet.getlayer(IPv6)
                    network = ipv4 if ipv4 is not None else ipv6
                    source_ip = str(network.src) if network is not None else None
                    destination_ip = str(network.dst) if network is not None else None
                    protocol = _packet_protocol(packet, ipv4, ipv6)
                    packet_length = len(packet)

                    missing_values += sum(
                        value is None
                        for value in (timestamp, source_ip, destination_ip, protocol)
                    )
                    if protocol is not None:
                        protocols[protocol] += 1

                    captured_bytes += packet_length
                    minimum_length = (
                        packet_length if minimum_length is None
                        else min(minimum_length, packet_length)
                    )
                    maximum_length = (
                        packet_length if maximum_length is None
                        else max(maximum_length, packet_length)
                    )
                    delta = packet_length - mean_length
                    mean_length += delta / packet_count
                    squared_differences += delta * (packet_length - mean_length)

                    if len(rows) < PREVIEW_LIMIT:
                        rows.append(PacketRow(
                            packet_number=packet_count,
                            timestamp=timestamp,
                            source_ip=source_ip,
                            destination_ip=destination_ip,
                            protocol=protocol,
                            length=packet_length,
                        ))
    except CaptureReadFailure as exception:
        raise HTTPException(status_code=422, detail="Capture data is unavailable.") from exception
    except (OSError, EOFError, ValueError, StructError, Scapy_Exception) as exception:
        raise HTTPException(status_code=422, detail="Capture data is unavailable.") from exception

    statistics = NumericStatistics(
        minimum=minimum_length,
        maximum=maximum_length,
        mean=mean_length if packet_count else None,
        standard_deviation=math.sqrt(squared_differences / packet_count) if packet_count else None,
    )
    return CapturePreview(
        summary=PreviewSummary(
            total_observations=packet_count,
            total_columns=len(PREVIEW_COLUMNS),
            missing_values=missing_values,
            total_captured_bytes=captured_bytes,
            protocol_distribution=dict(sorted(protocols.items())),
            packet_length=statistics,
        ),
        columns=PREVIEW_COLUMNS,
        rows=rows,
    )


@app.post(
    "/internal/captures/{storage_key}/validate",
    response_model=CaptureValidation,
    tags=["Captures"],
    summary="Validate a stored capture",
    description="Checks size, SHA-256 and complete PCAP/PCAPNG structure; invalid content is reported in the 200 response.",
    dependencies=[Depends(internal_bearer)],
    responses={
        401: {"description": "Missing or invalid internal Bearer token."},
        503: {"description": "Internal token not configured or capture storage unavailable."},
    },
)
def validate_capture(
    storage_key: str,
    expected_size_bytes: int = Query(ge=0),
    expected_sha256: str = Query(pattern=r"^[0-9a-f]{64}$"),
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> CaptureValidation:
    _require_internal_access(authorization)

    try:
        path = _resolve_capture_path(storage_key, expected_size_bytes)
    except CaptureReadFailure as failure:
        return _validation_failure_or_retry(failure)

    try:
        digest = hashlib.sha256()
        with path.open("rb") as capture_stream:
            for chunk in iter(lambda: capture_stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exception:
        raise HTTPException(
            status_code=503,
            detail={"code": "CAPTURE_FILE_UNAVAILABLE"},
        ) from exception

    if not hmac.compare_digest(digest.hexdigest(), expected_sha256):
        return CaptureValidation(
            valid=False,
            parser_version=PARSER_VERSION,
            packet_count=None,
            error_code="SHA256_MISMATCH",
            retryable=False,
        )

    if expected_size_bytes == 0:
        return CaptureValidation(
            valid=False,
            parser_version=PARSER_VERSION,
            packet_count=0,
            error_code="EMPTY_CAPTURE",
            retryable=False,
        )

    packet_count = 0
    try:
        with path.open("rb") as capture_stream:
            with PcapReader(StrictCaptureStream(capture_stream)) as reader:
                for packet in reader:
                    if len(packet) > getattr(packet, "wirelen", len(packet)):
                        return CaptureValidation(
                            valid=False,
                            parser_version=PARSER_VERSION,
                            packet_count=None,
                            error_code="MALFORMED_CAPTURE",
                            retryable=False,
                        )
                    packet_count += 1
                    if packet_count > MAX_CAPTURE_PACKETS:
                        return CaptureValidation(valid=False, parser_version=PARSER_VERSION,
                                                 packet_count=None, error_code="PACKET_LIMIT_EXCEEDED", retryable=False)
    except CaptureReadFailure as exception:
        if exception.retryable:
            raise HTTPException(
                status_code=503,
                detail={"code": exception.code},
            ) from exception
        return CaptureValidation(
            valid=False,
            parser_version=PARSER_VERSION,
            packet_count=None,
            error_code=exception.code,
            retryable=False,
        )
    except OSError as exception:
        raise HTTPException(
            status_code=503,
            detail={"code": "CAPTURE_FILE_UNAVAILABLE"},
        ) from exception
    except (EOFError, ValueError, StructError, Scapy_Exception) as exception:
        return CaptureValidation(
            valid=False,
            parser_version=PARSER_VERSION,
            packet_count=None,
            error_code="MALFORMED_CAPTURE",
            retryable=False,
        )

    if packet_count == 0:
        return CaptureValidation(
            valid=False,
            parser_version=PARSER_VERSION,
            packet_count=0,
            error_code="EMPTY_CAPTURE",
            retryable=False,
        )

    return CaptureValidation(
        valid=True,
        parser_version=PARSER_VERSION,
        packet_count=packet_count,
        error_code=None,
        retryable=False,
    )


@app.get(
    "/internal/analysis-readiness",
    response_model=AnalysisReadinessResponse,
    tags=["Health"],
    summary="Authenticated readiness for the analysis worker",
    dependencies=[Depends(internal_bearer)],
)
def analysis_readiness(
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> AnalysisReadinessResponse:
    _require_internal_access(authorization)
    health = health_check()
    payload = json.loads(health.body)
    return AnalysisReadinessResponse(
        analysis_pipeline_ready=health.status_code == 200 and payload["analysis_pipeline_ready"],
        model_version=payload["model_version"],
    )


@app.post(
    "/internal/captures/{storage_key}/observations",
    response_model=PreparedObservationsResponse,
    tags=["Captures"],
    summary="Verify a stored capture and prepare model-compatible flow observations",
    dependencies=[Depends(internal_bearer)],
    responses={401: {"description": "Missing or invalid internal Bearer token."},
               422: {"description": "Capture, feature schema or model version is invalid."},
               503: {"description": "Model, extractor or capture storage is unavailable."}},
)
def prepare_capture_observations(
    storage_key: str,
    request: PrepareCaptureRequest,
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> PreparedObservationsResponse:
    _require_internal_access(authorization)
    manifest = predictor.manifest
    if not predictor.is_ready or manifest is None or analysis_preprocessor is None:
        raise HTTPException(status_code=503, detail={"code": "MODEL_NOT_READY", "message": "Capture analysis is unavailable."})
    if request.expected_model_version != manifest.model_version:
        raise HTTPException(status_code=422, detail={"code": "MODEL_VERSION_MISMATCH", "message": "Selected model version differs from the loaded model."})
    try:
        prepared = prepare_capture_flows(
            CAPTURES_PATH, storage_key, request.expected_size_bytes,
            request.expected_sha256, analysis_preprocessor,
        )
    except FlowExtractionError as exc:
        status = 503 if exc.code in {"CAPTURE_FILE_UNAVAILABLE", "FLOW_EXTRACTION_TIMEOUT", "FLOW_EXTRACTION_FAILED"} else 422
        raise HTTPException(status_code=status, detail={"code": exc.code, "message": "Capture preparation failed."}) from exc
    except PreprocessingError as exc:
        raise HTTPException(status_code=422, detail={"code": exc.code, "message": "Capture features are incompatible with the model."}) from exc

    if (prepared.input_observation_count != prepared.output_observation_count
            or len(prepared.observations) != prepared.output_observation_count
            or len(prepared.features) != prepared.output_observation_count
            or prepared.output_observation_count == 0):
        raise HTTPException(status_code=422, detail={"code": "COUNT_MISMATCH", "message": "Capture preparation produced incomplete observations."})
    observations = [
        ObservationPayload(
            observation_id=meta.observation_id,
            flow_index=meta.flow_index,
            features={name: float(value) for name, value in row.items()},
            source_ip=meta.source_ip, destination_ip=meta.destination_ip,
            source_port=meta.source_port, destination_port=meta.destination_port,
            protocol_number=meta.protocol_number, flow_started_at=meta.flow_started_at,
        )
        for meta, (_, row) in zip(prepared.observations, prepared.features.iterrows(), strict=True)
    ]
    coverage_payload = (
        CaptureCoverage(**prepared.coverage)
        if prepared.coverage is not None
        else None
    )
    return PreparedObservationsResponse(
        model_version=manifest.model_version,
        total_observations=len(observations),
        observations=observations,
        coverage=coverage_payload,
    )


@app.post(
    "/internal/predictions/classify",
    response_model=ClassificationBatchResponse,
    tags=["Predictions"],
    summary="Classify prepared flow observations using the loaded verified model",
    description="Accepts prepared observations only. The batch is complete or fails; no raw capture or partial prediction is accepted.",
    dependencies=[Depends(internal_bearer)],
    responses={
        401: {"description": "Missing or invalid internal Bearer token."},
        422: {
            "description": "Invalid observations, incompatible feature schema or model version, or inference failure.",
            "content": {"application/json": {
                "example": {"detail": {
                    "code": "MODEL_VERSION_MISMATCH",
                    "message": "Expected model version differs from loaded model.",
                }}
            }},
        },
        503: {
            "description": "No validated model loaded or internal token not configured.",
            "content": {"application/json": {
                "example": {"detail": {
                    "code": "MODEL_NOT_READY",
                    "message": "No validated classification model is loaded.",
                }}
            }},
        },
    },
)
def classify_observations(
    request: ClassifyObservationsRequest,
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> ClassificationBatchResponse:
    _require_internal_access(authorization)

    observation_inputs = [
        ObservationInput(
            observation_id=item.observation_id,
            flow_index=item.flow_index,
            features=item.features,
            source_ip=item.source_ip,
            destination_ip=item.destination_ip,
            source_port=item.source_port,
            destination_port=item.destination_port,
            protocol_number=item.protocol_number,
            flow_started_at=item.flow_started_at,
        )
        for item in request.observations
    ]

    try:
        batch = predictor.predict_observations(
            observation_inputs,
            expected_model_version=request.expected_model_version,
        )
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=503,
            detail={"code": exc.code, "message": exc.message},
        ) from exc
    except ClassificationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    return ClassificationBatchResponse(
        model_version=batch.model_version,
        algorithm=batch.algorithm,
        total_observations=batch.total_observations,
        normal_count=batch.normal_count,
        suspicious_count=batch.suspicious_count,
        complete=batch.complete,
        predictions=[
            ObservationPredictionPayload(
                observation_id=pred.observation_id,
                flow_index=pred.flow_index,
                classification=pred.classification,
                display_label=pred.display_label,
                canonical_label=pred.canonical_label,
                predicted_class=pred.predicted_class,
                malicious_probability=pred.malicious_probability,
                confidence=pred.confidence,
                source_ip=pred.source_ip,
                destination_ip=pred.destination_ip,
                source_port=pred.source_port,
                destination_port=pred.destination_port,
                protocol_number=pred.protocol_number,
                flow_started_at=pred.flow_started_at,
            )
            for pred in batch.predictions
        ],
    )


@app.post(
    "/internal/explanations/features-artifact",
    response_model=FeaturesArtifactResponse,
    tags=["Explanations"],
    summary="Build and atomically write a WIT-58 FEATURES artifact for a completed analysis",
    dependencies=[Depends(internal_bearer)],
)
def build_features_artifact(
    request: FeaturesArtifactRequest,
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> FeaturesArtifactResponse:
    _require_internal_access(authorization)
    if analysis_preprocessor is None:
        return FeaturesArtifactResponse(retained=False, reason="PREPROCESSOR_UNAVAILABLE")
    result = retain_features_artifact(
        analysis_id=request.analysis_id,
        model_version_id=request.model_version_id,
        model_version=request.model_version,
        observations=[item.model_dump() for item in request.observations],
        predictor=predictor,
        contract=analysis_preprocessor.contract,
        results_root=RESULTS_PATH,
    )
    return FeaturesArtifactResponse(**result)


@app.post(
    "/internal/explanations/global",
    tags=["Explanations"],
    summary="Compute WIT-17 global SHAP feature importance for a verified population",
    dependencies=[Depends(internal_bearer)],
    response_class=JSONResponse,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": openapi_schema("GlobalInternalRequest")}},
        },
        "responses": {
            "200": {"description": "Complete WIT-58 GlobalImportance response", "content": {
                "application/json": {"schema": openapi_schema("GlobalImportance")}
            }},
            "422": {"description": "Invalid or incompatible request", "content": {
                "application/json": {"schema": {"oneOf": [
                    openapi_schema("InternalValidationError"), openapi_schema("InternalError")
                ]}}
            }},
            **{
                str(status): {"description": message, "content": {
                    "application/json": {"schema": openapi_schema("InternalError")}
                }}
                for status, message in [
                    (409, "Unavailable features"), (413, "Limit exceeded"), (429, "Busy"),
                    (500, "Invalid result"), (504, "Calculation timeout")
                ]
            },
            "401": {"description": "Internal authentication required", "content": {
                "application/json": {"schema": openapi_schema("InternalAuthenticationError")}
            }},
            "503": {"description": "Global explanation unavailable", "content": {
                "application/json": {"schema": {"oneOf": [
                    openapi_schema("InternalError"), openapi_schema("InternalAuthenticationError")
                ]}}
            }},
        },
    },
)
async def explain_global_importance(
    request: Request,
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> JSONResponse:
    _require_internal_access(authorization)
    return await explain_global_request(request, predictor)


@app.post(
    "/internal/explanations",
    tags=["Explanations"],
    summary="Explain a verified observation using SHAP or LIME",
    dependencies=[Depends(internal_bearer)],
    response_class=JSONResponse,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": openapi_schema("InternalRequest")}},
        },
        "responses": {
            "200": {"description": "Complete SHAP or LIME explanation", "content": {
                "application/json": {"schema": openapi_schema("ExplanationResponse")}
            }},
            "422": {"description": "Invalid or incompatible request", "content": {
                "application/json": {"schema": {"oneOf": [
                    openapi_schema("InternalValidationError"), openapi_schema("InternalError")
                ]}}
            }},
            **{
                str(status): {"description": message, "content": {
                    "application/json": {"schema": openapi_schema("InternalError")}
                }}
                for status, message in [
                    (409, "Unavailable features"), (413, "Limit exceeded"), (429, "Busy"),
                    (500, "Invalid result"), (504, "Calculation timeout")
                ]
            },
            "401": {"description": "Internal authentication required", "content": {
                "application/json": {"schema": openapi_schema("InternalAuthenticationError")}
            }},
            "503": {"description": "Explanation unavailable", "content": {
                "application/json": {"schema": {"oneOf": [
                    openapi_schema("InternalError"), openapi_schema("InternalAuthenticationError")
                ]}}
            }},
        },
    },
)
async def explain_observation(
    request: Request,
    authorization: str | None = Header(default=None, include_in_schema=False),
) -> JSONResponse:
    _require_internal_access(authorization)
    return await explain_request(request, predictor)


def _require_internal_access(authorization: str | None) -> None:
    configured_token = os.environ.get("WITNESS_ENGINE_INTERNAL_TOKEN", "")
    if not configured_token:
        raise HTTPException(status_code=503, detail="Internal service authentication is unavailable.")
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Internal service authentication is required.")
    supplied_token = authorization[len("Bearer "):]
    if not secrets.compare_digest(
        supplied_token.encode("utf-8"),
        configured_token.encode("utf-8"),
    ):
        raise HTTPException(status_code=401, detail="Internal service authentication is required.")


def _resolve_capture_path(storage_key: str, expected_size_bytes: int) -> Path:
    if not CAPTURE_KEY_PATTERN.fullmatch(storage_key):
        raise CaptureReadFailure("INVALID_STORAGE_KEY", False)

    try:
        root = CAPTURES_PATH.resolve(strict=True)
        path = root / storage_key
        if path.is_symlink():
            raise CaptureReadFailure("INVALID_STORAGE_KEY", False)
        resolved_path = path.resolve(strict=True)
        if resolved_path.parent != root or not resolved_path.is_file():
            raise CaptureReadFailure("INVALID_STORAGE_KEY", False)
        if resolved_path.stat().st_size != expected_size_bytes:
            raise CaptureReadFailure("FILE_SIZE_MISMATCH", False)
        return resolved_path
    except FileNotFoundError as exception:
        raise CaptureReadFailure("CAPTURE_FILE_UNAVAILABLE", True) from exception
    except OSError as exception:
        raise CaptureReadFailure("CAPTURE_FILE_UNAVAILABLE", True) from exception


def _validation_failure_or_retry(failure: CaptureReadFailure) -> CaptureValidation:
    if failure.retryable:
        raise HTTPException(
            status_code=503,
            detail={"code": failure.code},
        ) from failure
    return CaptureValidation(
        valid=False,
        parser_version=PARSER_VERSION,
        packet_count=None,
        error_code=failure.code,
        retryable=False,
    )


def _packet_timestamp(packet: Any) -> str | None:
    packet_time = getattr(packet, "time", None)
    if packet_time is None:
        return None
    try:
        return datetime.fromtimestamp(float(packet_time), timezone.utc).isoformat(
            timespec="milliseconds"
        )
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _packet_protocol(packet: Any, ipv4: Any, ipv6: Any) -> str | None:
    network = ipv4 if ipv4 is not None else ipv6
    if network is None:
        return "ARP" if packet.haslayer(ARP) else None

    protocol_number = int(network.proto if ipv4 is not None else network.nh)
    return PROTOCOL_NAMES.get(protocol_number, f"Other ({protocol_number})")
