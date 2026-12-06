"""Infrastructure-only FastAPI application for the WITNESS AI engine."""

import os
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse

APP_VERSION = "0.1.0"
CAPTURES_PATH = Path(os.getenv("CAPTURE_STORAGE_PATH", "/data/captures"))
RESULTS_PATH = Path(os.getenv("RESULTS_STORAGE_PATH", "/data/results"))

EXPECTED_DEPENDENCIES = {
    "fastapi": "0.165.1",
    "uvicorn": "0.55.0",
    "cicflowmeter": "0.5.0",
    "catboost": "1.2.10",
    "shap": "0.54.1",
    "pandas": "2.2.3",
    "numpy": "2.3.4",
    "scikit-learn": "1.9.1",
    "pydantic": "2.12.5",
    "scapy": "2.6.1",
}

app = FastAPI(
    title="WITNESS AI Engine",
    description="Infrastructure health endpoint; analysis pipeline is not implemented.",
    version=APP_VERSION,
)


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


@app.get("/health", tags=["Health"], summary="Engine infrastructure health")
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
        "model_ready": False,
        "analysis_pipeline_ready": False,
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
