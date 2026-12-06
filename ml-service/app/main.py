"""FastAPI application entrypoint for the WITNESS ML service."""

from fastapi import FastAPI

app = FastAPI(
    title="WITNESS ML Service",
    description=(
        "Independent FastAPI service foundation for the WITNESS "
        "Explainable AI (XAI) Network Intrusion Detection System."
    ),
    version="0.1.0",
)


@app.get("/health", tags=["Health"], summary="Service health check")
def health_check() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok"}
