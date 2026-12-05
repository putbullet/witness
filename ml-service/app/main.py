"""FastAPI application entrypoint for the Genesis ML service."""

from fastapi import FastAPI

app = FastAPI(
    title="Genesis ML Service",
    description=(
        "Independent FastAPI service foundation for the Genesis "
        "Explainable AI (XAI) Network Intrusion Detection System."
    ),
    version="0.1.0",
)


@app.get("/health", tags=["Health"], summary="Service health check")
def health_check() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok"}
