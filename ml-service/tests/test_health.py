"""Automated tests for the Genesis ML service health endpoint."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient

# Ensure ml-service/ is importable when running `pytest` directly.
SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

from app.main import app  # noqa: E402

client = TestClient(app)


def test_health_check_returns_ok() -> None:
    """Verify GET /health returns HTTP 200 and the expected JSON payload."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
