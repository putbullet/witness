"""Shared WIT-58 wire validation and safe internal failure envelopes."""

from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, FormatChecker

MAX_BODY_BYTES = 256 * 1024
MAX_TIMEOUT_MS = 10_000

ERRORS = {
    "MODEL_VERSION_MISMATCH": (422, "Requested model does not match the loaded model."),
    "FEATURE_SCHEMA_INCOMPATIBLE": (422, "Explanation feature schema or provenance is incompatible."),
    "FEATURES_UNAVAILABLE": (409, "The persisted prediction could not be reproduced."),
    "HISTORICAL_MODEL_UNAVAILABLE": (503, "The requested model is unavailable."),
    "ENGINE_UNAVAILABLE": (503, "Explanation engine is unavailable."),
    "EXPLANATION_UNAVAILABLE": (503, "Explanation method or approved reference is unavailable."),
    "EXPLANATION_TIMEOUT": (504, "Explanation calculation exceeded its deadline."),
    "EXPLANATION_BUSY": (429, "Another explanation is in progress."),
    "EXPLANATION_LIMIT_EXCEEDED": (413, "Explanation request exceeds the configured limits."),
    "ENGINE_INVALID_RESPONSE": (500, "Explanation calculation returned an invalid result."),
}


class ExplanationError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        self.status, self.message = ERRORS[code]
        super().__init__(self.message)

    def body(self) -> dict:
        return {"detail": {"code": self.code, "message": self.message}}


def parse_json(payload: bytes) -> Any:
    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict:
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key.")
            result[key] = value
        return result

    def finite_number(raw: str) -> float:
        value = float(raw)
        if not math.isfinite(value):
            raise ValueError("Non-finite JSON number.")
        return value

    def finite_integer(raw: str) -> int:
        finite_number(raw)
        return int(raw)

    return json.loads(
        payload.decode("utf-8"),
        object_pairs_hook=unique_pairs,
        parse_float=finite_number,
        parse_int=finite_integer,
        parse_constant=finite_number,
    )


@lru_cache(maxsize=1)
def definitions() -> dict:
    engine_root = Path(__file__).resolve().parents[2]
    packaged = engine_root / "xai" / "schemas.json"
    schema_path = packaged if packaged.is_file() else engine_root.parent / "docs/api/xai/v1/schemas.json"
    return parse_json(schema_path.read_bytes())["definitions"]


@lru_cache(maxsize=None)
def validator(name: str) -> Draft7Validator:
    defs = definitions()
    if name == "GlobalInternalRequest":
        feature_catalog_item = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 160},
                "unit": {"type": "string", "minLength": 1, "maxLength": 80},
            },
            "required": ["name", "unit"],
        }
        obs_schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "observationId": {"type": "string", "minLength": 1, "maxLength": 255, "pattern": "\\S"},
                "flowIndex": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
                "values": {
                    "type": "array",
                    "items": {"type": "number"},
                    "minItems": 1,
                    "maxItems": 256,
                },
                "expectedPrediction": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "predictedClass": {"type": "string", "minLength": 1, "maxLength": 160},
                        "canonicalLabel": {"type": "string", "enum": ["BENIGN", "MALICIOUS"]},
                        "maliciousProbability": {"type": "number", "minimum": 0, "maximum": 1},
                        "confidence": {
                            "anyOf": [
                                {"type": "number", "minimum": 0, "maximum": 1},
                                {"type": "null"},
                            ]
                        },
                    },
                    "required": ["predictedClass", "canonicalLabel", "maliciousProbability", "confidence"],
                },
            },
            "required": ["observationId", "flowIndex", "values", "expectedPrediction"],
        }
        global_req_schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "contractVersion": {"type": "string", "enum": ["1.0.0"]},
                "analysisId": {"type": "string", "format": "uuid"},
                "modelVersionId": {"type": "string", "format": "uuid"},
                "modelVersion": {"type": "string", "minLength": 1, "maxLength": 80},
                "featureSchemaVersion": {"type": "string", "minLength": 1, "maxLength": 160},
                "method": {"type": "string", "enum": ["SHAP"]},
                "scope": {"type": "string", "enum": ["ALL_FLOWS", "MALICIOUS_FLOWS"]},
                "targetClass": {"type": "string", "minLength": 1, "maxLength": 160},
                "targetClassIndex": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
                "requestedSampleSize": {"type": "integer", "minimum": 1, "maximum": 500},
                "samplingStrategy": {
                    "type": "string",
                    "enum": ["AUTO", "ALL", "UNIFORM_DETERMINISTIC", "FIRST_N"],
                },
                "seed": {
                    "anyOf": [
                        {"type": "integer", "minimum": 0, "maximum": 4294967295},
                        {"type": "null"},
                    ]
                },
                "timeoutMs": {"type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_MS},
                "featureCatalog": {
                    "type": "array",
                    "items": feature_catalog_item,
                    "minItems": 1,
                    "maxItems": 256,
                },
                "provenance": {"$ref": "#/definitions/Provenance"},
                "observations": {
                    "type": "array",
                    "items": obs_schema,
                    "minItems": 1,
                    "maxItems": 500,
                },
            },
            "required": [
                "contractVersion", "analysisId", "modelVersionId", "modelVersion",
                "featureSchemaVersion", "method", "scope", "targetClass", "targetClassIndex",
                "requestedSampleSize", "samplingStrategy", "seed", "timeoutMs",
                "featureCatalog", "provenance", "observations",
            ],
        }
        return Draft7Validator(
            {**global_req_schema, "definitions": defs},
            format_checker=FormatChecker(),
        )
    return Draft7Validator(
        {"$ref": f"#/definitions/{name}", "definitions": defs},
        format_checker=FormatChecker(),
    )


def openapi_schema(name: str) -> dict:
    """Inline the shared, acyclic wire schema for FastAPI's generated OpenAPI."""
    defs = definitions()
    if name == "GlobalInternalRequest":
        base = validator("GlobalInternalRequest").schema
    else:
        base = defs[name]

    def expand(value: Any) -> Any:
        if isinstance(value, dict):
            if "$ref" in value:
                return expand(defs[value["$ref"].split("/")[-1]])
            return {key: expand(item) for key, item in value.items() if key != "definitions"}
        if isinstance(value, list):
            return [expand(item) for item in value]
        return value

    return expand(base)
