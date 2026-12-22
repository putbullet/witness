"""Bounded internal explanation transport shared by engine explanation methods."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from time import monotonic

from fastapi import Request
from fastapi.responses import JSONResponse

from app.services.explanation_contract import (
    MAX_BODY_BYTES,
    MAX_TIMEOUT_MS,
    ERRORS,
    ExplanationError,
    parse_json,
    validator,
)
from app.services.predictor import CatBoostPredictor

_admission = asyncio.Lock()


def invalid_request() -> JSONResponse:
    return JSONResponse(status_code=422, content={
        "detail": [{"loc": ["body"], "msg": "Invalid explanation request.", "type": "value_error"}],
    })


async def run_worker(
    payload: bytes,
    deadline: float,
    response_schema: str = "ExplanationResponse",
) -> dict:
    """Terminate and reap the isolated worker when its calculation budget expires."""
    if monotonic() >= deadline:
        raise ExplanationError("EXPLANATION_TIMEOUT")
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "app.services.explanation_worker",
            cwd=Path(__file__).resolve().parents[2],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError as exc:
        raise ExplanationError("ENGINE_UNAVAILABLE") from exc

    try:
        stdout, _ = await asyncio.wait_for(
            process.communicate(payload), timeout=max(0, deadline - monotonic())
        )
    except TimeoutError as exc:
        raise ExplanationError("EXPLANATION_TIMEOUT") from exc
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.communicate()

    if process.returncode != 0 or len(stdout) > MAX_BODY_BYTES:
        raise ExplanationError("ENGINE_INVALID_RESPONSE")
    try:
        outcome = parse_json(stdout)
        if set(outcome) == {"error"} and outcome["error"] in ERRORS:
            raise ExplanationError(outcome["error"])
        if set(outcome) != {"response"} or not validator(response_schema).is_valid(outcome["response"]):
            raise ValueError("Invalid worker envelope")
        return outcome["response"]
    except (ValueError, TypeError, KeyError) as exc:
        raise ExplanationError("ENGINE_INVALID_RESPONSE") from exc


async def _read_bounded_json_body(request: Request) -> tuple[bytes, Any] | JSONResponse:
    if (
        request.headers.get("content-encoding", "identity").lower() != "identity"
        or request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"
    ):
        return invalid_request()
    body = bytearray()
    async with asyncio.timeout(MAX_TIMEOUT_MS / 1000):
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY_BYTES:
                raise ExplanationError("EXPLANATION_LIMIT_EXCEEDED")
            body.extend(chunk)
    raw_bytes = bytes(body)
    try:
        return raw_bytes, parse_json(raw_bytes)
    except (ValueError, RecursionError):
        return invalid_request()


async def explain_request(request: Request, predictor: CatBoostPredictor) -> JSONResponse:
    started = monotonic()
    if _admission.locked():
        busy = ExplanationError("EXPLANATION_BUSY")
        return JSONResponse(status_code=busy.status, content=busy.body())

    async with _admission:
        try:
            parsed = await _read_bounded_json_body(request)
            if isinstance(parsed, JSONResponse):
                return parsed
            raw_bytes, payload = parsed
            if isinstance(payload, dict) and isinstance(payload.get("features"), list) and len(payload["features"]) > 256:
                raise ExplanationError("EXPLANATION_LIMIT_EXCEEDED")
            if not validator("InternalRequest").is_valid(payload):
                return invalid_request()
            deadline = started + payload["timeoutMs"] / 1000
            if not predictor.is_ready or predictor.manifest is None:
                raise ExplanationError("HISTORICAL_MODEL_UNAVAILABLE")
            if payload["identity"]["modelVersion"] != predictor.manifest.model_version:
                raise ExplanationError("MODEL_VERSION_MISMATCH")

            response = await run_worker(raw_bytes, deadline, response_schema="ExplanationResponse")
            duration_ms = int((monotonic() - started) * 1000)
            if monotonic() >= deadline:
                raise ExplanationError("EXPLANATION_TIMEOUT")
            response["calculation"]["durationMs"] = duration_ms
            if any(response[field] != payload[field] for field in (
                "contractVersion", "identity", "features", "method", "provenance"
            )):
                raise ExplanationError("ENGINE_INVALID_RESPONSE")
            result = JSONResponse(content=response)
            if len(result.body) > MAX_BODY_BYTES:
                raise ExplanationError("ENGINE_INVALID_RESPONSE")
            return result
        except TimeoutError:
            expired = ExplanationError("EXPLANATION_TIMEOUT")
            return JSONResponse(status_code=expired.status, content=expired.body())
        except ExplanationError as exc:
            return JSONResponse(status_code=exc.status, content=exc.body())


async def explain_global_request(request: Request, predictor: CatBoostPredictor) -> JSONResponse:
    """Handle authenticated internal WIT-17 global SHAP feature-importance requests."""
    started = monotonic()
    if _admission.locked():
        busy = ExplanationError("EXPLANATION_BUSY")
        return JSONResponse(status_code=busy.status, content=busy.body())

    async with _admission:
        try:
            parsed = await _read_bounded_json_body(request)
            if isinstance(parsed, JSONResponse):
                return parsed
            raw_bytes, payload = parsed
            if isinstance(payload, dict) and (
                (isinstance(payload.get("featureCatalog"), list) and len(payload["featureCatalog"]) > 256)
                or (isinstance(payload.get("observations"), list) and len(payload["observations"]) > 500)
            ):
                raise ExplanationError("EXPLANATION_LIMIT_EXCEEDED")
            if not validator("GlobalInternalRequest").is_valid(payload):
                return invalid_request()
            deadline = started + payload["timeoutMs"] / 1000
            if not predictor.is_ready or predictor.manifest is None:
                raise ExplanationError("HISTORICAL_MODEL_UNAVAILABLE")
            if payload["modelVersion"] != predictor.manifest.model_version:
                raise ExplanationError("MODEL_VERSION_MISMATCH")

            response = await run_worker(raw_bytes, deadline, response_schema="GlobalImportance")
            duration_ms = int((monotonic() - started) * 1000)
            if monotonic() >= deadline:
                raise ExplanationError("EXPLANATION_TIMEOUT")
            response["calculation"]["durationMs"] = duration_ms
            if any(response[field] != payload[field] for field in (
                "contractVersion", "analysisId", "modelVersionId", "modelVersion",
                "featureSchemaVersion", "method", "scope", "targetClass",
                "targetClassIndex", "provenance",
            )):
                raise ExplanationError("ENGINE_INVALID_RESPONSE")
            result = JSONResponse(content=response)
            if len(result.body) > MAX_BODY_BYTES:
                raise ExplanationError("ENGINE_INVALID_RESPONSE")
            return result
        except TimeoutError:
            expired = ExplanationError("EXPLANATION_TIMEOUT")
            return JSONResponse(status_code=expired.status, content=expired.body())
        except ExplanationError as exc:
            return JSONResponse(status_code=exc.status, content=exc.body())
