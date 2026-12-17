"""Schema-validated, reproducible flow preprocessing for WIT-9 (US09).

Status note:
    The final production feature list and fitted preprocessing artifact depend on
    collective model/dataset approval (WIT-44) and dataset preparation/training
    (WIT-45 / WIT-46). This module implements the schema-contract-driven
    infrastructure so no feature schema is hardcoded before team validation.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from app.services.flow_extractor import (
    DEFAULT_TIMEOUT_SECONDS,
    extract_flows_from_capture,
    resolve_validated_capture_path,
)
from app.services.schemas import (
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    WITNESS_CAUSAL_WINDOW_FEATURES,
    WITNESS_STRUCTURAL_SCAN_FEATURES,
    WITNESS_TCP_TRANSPORT_FEATURES,
    WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS,
)

CICFLOWMETER_METADATA_COLUMNS: tuple[str, ...] = (
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "timestamp",
)

SUPPORTED_NON_FINITE_POLICIES = frozenset({"REJECT", "IMPUTE_WITH_ARTIFACT"})


class PreprocessingError(Exception):
    """Raised when flow CSV data fails validation or preprocessing."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class FeatureSchemaContract:
    """Explicit, versioned feature contract required by a validated model."""

    schema_version: str
    feature_columns: tuple[str, ...]
    metadata_columns: tuple[str, ...] = CICFLOWMETER_METADATA_COLUMNS
    excluded_columns: tuple[str, ...] = ()
    observation_id_column: str | None = None
    strict_column_order: bool = False
    non_finite_policy: str = "REJECT"
    preprocessing_version: str = "schema-contract-v1"

    def __post_init__(self) -> None:
        if not self.schema_version:
            raise ValueError("schema_version must not be empty")
        if not self.feature_columns:
            raise ValueError("feature_columns must not be empty")
        if len(set(self.feature_columns)) != len(self.feature_columns):
            raise ValueError("feature_columns must not contain duplicate column names")
        overlap = set(self.feature_columns) & set(self.metadata_columns)
        if overlap:
            raise ValueError(f"feature_columns overlap metadata_columns: {sorted(overlap)}")
        overlap_excluded = set(self.feature_columns) & set(self.excluded_columns)
        if overlap_excluded:
            raise ValueError(f"feature_columns overlap excluded_columns: {sorted(overlap_excluded)}")
        if self.observation_id_column is not None and self.observation_id_column in self.feature_columns:
            raise ValueError("observation_id_column cannot be listed as a model feature")
        if self.non_finite_policy not in SUPPORTED_NON_FINITE_POLICIES:
            raise ValueError(
                f"Unsupported non_finite_policy '{self.non_finite_policy}'. "
                f"Expected one of {sorted(SUPPORTED_NON_FINITE_POLICIES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "feature_columns": list(self.feature_columns),
            "metadata_columns": list(self.metadata_columns),
            "observation_id_column": self.observation_id_column,
            "strict_column_order": self.strict_column_order,
            "non_finite_policy": self.non_finite_policy,
            "preprocessing_version": self.preprocessing_version,
        }
        if self.excluded_columns:
            payload["excluded_columns"] = list(self.excluded_columns)
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FeatureSchemaContract":
        return cls(
            schema_version=str(raw["schema_version"]),
            feature_columns=tuple(str(c) for c in raw["feature_columns"]),
            metadata_columns=tuple(
                str(c) for c in raw.get("metadata_columns", CICFLOWMETER_METADATA_COLUMNS)
            ),
            excluded_columns=tuple(str(c) for c in raw.get("excluded_columns", ())),
            observation_id_column=(
                str(raw["observation_id_column"])
                if raw.get("observation_id_column") is not None
                else None
            ),
            strict_column_order=bool(raw.get("strict_column_order", False)),
            non_finite_policy=str(raw.get("non_finite_policy", "REJECT")),
            preprocessing_version=str(raw.get("preprocessing_version", "schema-contract-v1")),
        )

    @classmethod
    def from_json_file(cls, contract_path: Path) -> "FeatureSchemaContract":
        if not contract_path.is_file() or contract_path.is_symlink():
            raise PreprocessingError("INVALID_SCHEMA_CONFIG", "Schema contract file is unavailable.")
        try:
            raw = json.loads(contract_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise PreprocessingError("INVALID_SCHEMA_CONFIG", f"Invalid schema contract JSON: {exc}") from exc
        return cls.from_dict(raw)

    def contract_sha256(self) -> str:
        payload = json.dumps(self.to_dict(), sort_keys=True).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ObservationMetadata:
    """Observation identity and optional 5-tuple metadata aligned to each flow row."""

    observation_id: str
    flow_index: int
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol_number: int | None = None
    flow_started_at: str | None = None


@dataclass(frozen=True)
class PreparedDataset:
    """Reproducible, model-ready feature matrix paired with observation identities."""

    features: pd.DataFrame
    observations: list[ObservationMetadata]
    input_observation_count: int
    output_observation_count: int
    schema_version: str
    preprocessing_version: str
    preprocessing_sha256: str
    applied_operations: tuple[str, ...] = field(default_factory=tuple)
    coverage: dict[str, Any] | None = None


class FlowPreprocessor:
    """Validates and transforms flow CSV data using an explicit schema contract.

    Inference never fits transformers or invents defaults; optional fitted
    preprocessing artifacts must pass SHA-256 verification before loading.
    """

    def __init__(
        self,
        contract: FeatureSchemaContract,
        *,
        fitted_transformer: Any | None = None,
        artifact_sha256: str | None = None,
    ) -> None:
        if contract.non_finite_policy == "IMPUTE_WITH_ARTIFACT" and fitted_transformer is None:
            raise PreprocessingError(
                "INVALID_SCHEMA_CONFIG",
                "non_finite_policy='IMPUTE_WITH_ARTIFACT' requires a pre-fitted transformer artifact.",
            )
        if fitted_transformer is not None and not hasattr(fitted_transformer, "transform"):
            raise PreprocessingError(
                "INVALID_SCHEMA_CONFIG",
                "Fitted preprocessing artifact must expose a .transform() method.",
            )
        self.contract = contract
        self._fitted_transformer = fitted_transformer
        self._preprocessing_sha256 = artifact_sha256 or contract.contract_sha256()

    @classmethod
    def from_artifact_file(
        cls,
        contract: FeatureSchemaContract,
        artifact_path: Path,
        *,
        expected_sha256: str,
    ) -> "FlowPreprocessor":
        """Load a fitted preprocessing artifact after verifying its SHA-256 digest."""
        if not artifact_path.is_file() or artifact_path.is_symlink():
            raise PreprocessingError(
                "ARTIFACT_INTEGRITY_ERROR",
                "Preprocessing artifact file is unavailable.",
            )
        actual_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_sha256.lower()):
            raise PreprocessingError(
                "ARTIFACT_INTEGRITY_ERROR",
                "Preprocessing artifact SHA-256 verification failed.",
            )
        try:
            transformer = joblib.load(artifact_path)
        except Exception as exc:
            raise PreprocessingError(
                "ARTIFACT_INTEGRITY_ERROR",
                f"Preprocessing artifact could not be loaded: {exc}",
            ) from exc
        return cls(contract, fitted_transformer=transformer, artifact_sha256=actual_sha256)

    def prepare_from_csv(
        self,
        csv_path: Path,
        *,
        expected_flow_count: int | None = None,
    ) -> PreparedDataset:
        """Load a flow CSV from disk and prepare it according to the contract."""
        if not csv_path.is_file() or csv_path.is_symlink():
            raise PreprocessingError("CSV_UNAVAILABLE", "Flow CSV file is unavailable.")
        if csv_path.stat().st_size == 0:
            raise PreprocessingError("EMPTY_OBSERVATIONS", "Flow CSV file is empty.")
        try:
            dataframe = pd.read_csv(csv_path, low_memory=False)
        except Exception as exc:
            raise PreprocessingError("CSV_UNREADABLE", f"Flow CSV could not be parsed: {exc}") from exc
        return self.prepare_dataframe(dataframe, expected_flow_count=expected_flow_count)

    def prepare_dataframe(
        self,
        dataframe: pd.DataFrame,
        *,
        expected_flow_count: int | None = None,
        coverage: dict[str, Any] | None = None,
    ) -> PreparedDataset:
        """Validate schema, types, non-finite policy, and observation reconciliation."""
        input_count = len(dataframe)
        if expected_flow_count is not None and input_count != expected_flow_count:
            raise PreprocessingError(
                "COUNT_MISMATCH",
                f"Input observation count ({input_count}) does not match extracted flow count ({expected_flow_count}).",
            )
        if input_count == 0:
            raise PreprocessingError("EMPTY_OBSERVATIONS", "No flow observations are available to prepare.")

        columns = list(dataframe.columns)
        if len(set(columns)) != len(columns):
            raise PreprocessingError(
                "SCHEMA_DUPLICATE_COLUMNS",
                "Input flow CSV contains duplicate column names.",
            )

        expected_features = list(self.contract.feature_columns)
        allowed_metadata = set(self.contract.metadata_columns)
        excluded_columns = set(self.contract.excluded_columns)
        if self.contract.observation_id_column is not None:
            allowed_metadata.add(self.contract.observation_id_column)
        expected_feature_set = set(expected_features)

        missing = [col for col in expected_features if col not in columns]
        if missing:
            raise PreprocessingError(
                "SCHEMA_MISSING_COLUMNS",
                f"Missing {len(missing)} required feature column(s): {missing[:10]}",
            )

        unexpected = [
            col
            for col in columns
            if col not in expected_feature_set and col not in allowed_metadata and col not in excluded_columns
        ]
        if unexpected:
            raise PreprocessingError(
                "SCHEMA_UNEXPECTED_COLUMNS",
                f"Unexpected unmapped column(s) present: {unexpected[:10]}",
            )

        present_feature_order = [col for col in columns if col in expected_feature_set]
        operations: list[str] = []
        if present_feature_order != expected_features:
            if self.contract.strict_column_order:
                raise PreprocessingError(
                    "SCHEMA_INVALID_ORDER",
                    "Feature column order does not match the strict model schema contract.",
                )
            operations.append("explicit_column_reorder")

        feature_frame = dataframe[expected_features].copy()
        for col in expected_features:
            series = feature_frame[col]
            if pd.api.types.is_bool_dtype(series):
                raise PreprocessingError(
                    "SCHEMA_TYPE_ERROR",
                    f"Feature column '{col}' has boolean dtype; numeric values are required.",
                )
            try:
                converted = pd.to_numeric(series, errors="raise")
            except (TypeError, ValueError) as exc:
                raise PreprocessingError(
                    "SCHEMA_TYPE_ERROR",
                    f"Feature column '{col}' contains non-numeric values.",
                ) from exc
            feature_frame[col] = converted.astype(np.float64)

        values = feature_frame.to_numpy(dtype=np.float64, copy=False)
        nan_mask = np.isnan(values)
        inf_mask = np.isinf(values)

        if self.contract.non_finite_policy == "REJECT":
            if inf_mask.any():
                bad_cols = [
                    expected_features[idx]
                    for idx in range(len(expected_features))
                    if inf_mask[:, idx].any()
                ]
                raise PreprocessingError(
                    "NON_FINITE_VALUES",
                    f"Infinite values detected in feature column(s): {bad_cols[:10]}",
                )
            if nan_mask.any():
                bad_cols = [
                    expected_features[idx]
                    for idx in range(len(expected_features))
                    if nan_mask[:, idx].any()
                ]
                raise PreprocessingError(
                    "MISSING_VALUES",
                    f"Missing (NaN) values detected in feature column(s): {bad_cols[:10]}",
                )
        elif self.contract.non_finite_policy == "IMPUTE_WITH_ARTIFACT":
            if inf_mask.any():
                feature_frame = feature_frame.replace([np.inf, -np.inf], np.nan)
                operations.append("replace_inf_with_nan_for_fitted_imputer")

        if self._fitted_transformer is not None:
            transformed = self._fitted_transformer.transform(feature_frame)
            transformed_array = np.asarray(transformed, dtype=np.float64)
            if transformed_array.shape != (input_count, len(expected_features)):
                raise PreprocessingError(
                    "COUNT_MISMATCH",
                    "Fitted preprocessing artifact altered the observation or feature dimensions.",
                )
            if not np.isfinite(transformed_array).all():
                raise PreprocessingError(
                    "NON_FINITE_VALUES",
                    "Non-finite values remain after applying fitted preprocessing artifact.",
                )
            feature_frame = pd.DataFrame(
                transformed_array,
                columns=expected_features,
                index=range(input_count),
            )
            operations.append("apply_fitted_transformer_artifact")
        else:
            feature_frame = feature_frame.reset_index(drop=True)

        observations = _extract_observation_metadata(
            dataframe,
            self.contract.metadata_columns,
            observation_id_column=self.contract.observation_id_column,
        )
        output_count = len(feature_frame)
        if output_count != input_count or len(observations) != input_count:
            raise PreprocessingError(
                "COUNT_MISMATCH",
                f"Observation reconciliation failed (input={input_count}, prepared={output_count}, meta={len(observations)}).",
            )

        return PreparedDataset(
            features=feature_frame,
            observations=observations,
            input_observation_count=input_count,
            output_observation_count=output_count,
            schema_version=self.contract.schema_version,
            preprocessing_version=self.contract.preprocessing_version,
            preprocessing_sha256=self._preprocessing_sha256,
            applied_operations=tuple(operations),
            coverage=coverage,
        )


def prepare_capture_flows(
    captures_root: Path,
    storage_key: str,
    expected_size_bytes: int,
    expected_sha256: str,
    preprocessor: FlowPreprocessor,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> PreparedDataset:
    """Safely extract flows from an authorized capture and prepare model features atomically."""
    resolved_path = resolve_validated_capture_path(
        captures_root,
        storage_key,
        expected_size_bytes,
        expected_sha256,
    )
    contract_features = set(preprocessor.contract.feature_columns)
    v1_2_derived = set(
        WITNESS_STRUCTURAL_SCAN_FEATURES
        + WITNESS_TCP_TRANSPORT_FEATURES
        + WITNESS_CAUSAL_WINDOW_FEATURES
    )
    all_cic_unsw_supported = set(CIC_UNSW_NB15_FEATURE_COLUMNS) | set(
        WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS
    )
    if contract_features and contract_features & v1_2_derived and contract_features.issubset(all_cic_unsw_supported):
        feature_profile = "witness_v1_2"
    elif contract_features and contract_features.issubset(set(CIC_UNSW_NB15_FEATURE_COLUMNS)):
        feature_profile = "cic_unsw_nb15"
    else:
        feature_profile = "cicflowmeter_0_5_0"
    extracted = extract_flows_from_capture(
        resolved_path,
        timeout_seconds=timeout_seconds,
        require_non_empty=True,
        feature_profile=feature_profile,
    )
    return preprocessor.prepare_dataframe(
        extracted.dataframe,
        expected_flow_count=extracted.flow_count,
        coverage=extracted.coverage,
    )


def _extract_observation_metadata(
    dataframe: pd.DataFrame,
    metadata_columns: tuple[str, ...],
    *,
    observation_id_column: str | None = None,
) -> list[ObservationMetadata]:
    present = set(dataframe.columns) & set(metadata_columns)
    use_custom_id = observation_id_column is not None and observation_id_column in dataframe.columns
    observations: list[ObservationMetadata] = []
    for flow_index, (_, row) in enumerate(dataframe.iterrows()):
        obs_id = (
            str(row[observation_id_column]).strip()
            if use_custom_id and pd.notna(row[observation_id_column]) and str(row[observation_id_column]).strip()
            else f"flow-{flow_index:06d}"
        )
        src_ip = _valid_ip(row["src_ip"]) if "src_ip" in present else None
        dst_ip = _valid_ip(row["dst_ip"]) if "dst_ip" in present else None
        src_port = _valid_port(row["src_port"]) if "src_port" in present else None
        dst_port = _valid_port(row["dst_port"]) if "dst_port" in present else None
        proto = _valid_protocol(row["protocol"]) if "protocol" in present else None
        started_at = _valid_timestamp(row["timestamp"]) if "timestamp" in present else None
        observations.append(
            ObservationMetadata(
                observation_id=obs_id,
                flow_index=flow_index,
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=src_port,
                destination_port=dst_port,
                protocol_number=proto,
                flow_started_at=started_at,
            )
        )
    return observations


def _valid_ip(value: Any) -> str | None:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _valid_port(value: Any) -> int | None:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _valid_protocol(value: Any) -> int | None:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return None
    try:
        proto = int(value)
    except (TypeError, ValueError):
        return None
    return proto if 0 <= proto <= 255 else None


def _valid_timestamp(value: Any) -> str | None:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()
