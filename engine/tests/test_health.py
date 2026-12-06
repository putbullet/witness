"""Integration test for the canonical AI engine health endpoint."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.main import health_check


class HealthEndpointTests(unittest.TestCase):
    def test_health_endpoint_reports_infrastructure_without_a_model(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            captures = Path(directory) / "captures"
            results = Path(directory) / "results"
            captures.mkdir()
            results.mkdir()
            with (
                patch("app.main.CAPTURES_PATH", captures),
                patch("app.main.RESULTS_PATH", results),
            ):
                response = health_check()

        payload = json.loads(response.body)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(all(item["ok"] for item in payload["dependencies"].values()))
        self.assertFalse(payload["model_ready"])
        self.assertFalse(payload["analysis_pipeline_ready"])


if __name__ == "__main__":
    unittest.main()
