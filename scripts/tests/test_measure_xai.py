"""Synthetic HTTP tests for the WIT-49 measurement tool; not live XAI evidence."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import unittest
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from measure_xai import local_origin, measure, summarize  # noqa: E402

FIXTURES = ROOT / "docs" / "api" / "xai" / "v1" / "fixtures"
SHAP = json.loads((FIXTURES / "shap-success.json").read_text(encoding="utf-8"))
LIME = json.loads((FIXTURES / "lime-success.json").read_text(encoding="utf-8"))
ANALYSIS_ID = SHAP["identity"]["analysisId"]
CAPTURE_ID = "33333333-3333-4333-8333-333333333333"


class FixtureHandler(BaseHTTPRequestHandler):
    shap_status = 200
    lime_prediction_id = LIME["identity"]["predictionId"]
    explanation_calls = []
    stored = {}
    mutate_repeated_shap = False

    def log_message(self, *_args):
        pass

    def send_json(self, status, payload=None, cookie=False):
        raw = json.dumps(payload).encode("utf-8") if payload is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if cookie:
            self.send_header("Set-Cookie", "JSESSIONID=synthetic-session; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        return "JSESSIONID=synthetic-session" in self.headers.get("Cookie", "")

    def do_GET(self):
        if self.path == "/api/auth/csrf":
            self.send_json(200, {"headerName": "X-CSRF-TOKEN", "token": "synthetic-csrf"}, cookie=True)
        elif self.path == "/api/auth/me":
            self.send_json(200 if self.authorized() else 401, {"role": "USER"} if self.authorized() else {})
        elif self.path == f"/api/analyses/{ANALYSIS_ID}/results?page=0":
            if not self.authorized():
                self.send_json(401, {})
                return
            self.send_json(200, {"analysisId": ANALYSIS_ID, "captureId": CAPTURE_ID,
                                 "modelVersionId": SHAP["identity"]["modelVersionId"],
                                 "modelVersion": SHAP["identity"]["modelVersion"],
                                 "predictions": [{"observationId": "flow-000000", "flowIndex": 0,
                                                  "predictedClass": "ATTACK"}]})
        elif urlsplit(self.path).path == f"/api/analyses/{ANALYSIS_ID}/explanations":
            if not self.authorized():
                self.send_json(401, {})
                return
            parameters = parse_qs(urlsplit(self.path).query)
            method = parameters.get("method", [""])[0]
            self.send_json(200, self.stored[method]) if method in self.stored else self.send_json(204)
        else:
            self.send_json(404, {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if not self.authorized() or self.headers.get("X-CSRF-TOKEN") != "synthetic-csrf":
            self.send_json(403, {})
            return
        if self.path == "/api/auth/login":
            self.send_json(204)
            return
        if self.path == f"/api/analyses/{ANALYSIS_ID}/explanations":
            request = json.loads(body)
            self.explanation_calls.append(request["method"])
            if request["method"] in self.stored:
                payload = self.stored[request["method"]]
                if request["method"] == "SHAP" and self.mutate_repeated_shap:
                    payload = json.loads(json.dumps(payload))
                    payload["shap"]["contributions"][0]["value"] += 0.1
                self.send_json(200, payload)
                return
            if request["method"] == "SHAP":
                if self.shap_status != 200:
                    self.send_json(self.shap_status, {"code": "EXPLANATION_UNAVAILABLE"})
                else:
                    self.stored["SHAP"] = SHAP
                    self.send_json(200, SHAP)
            else:
                payload = json.loads(json.dumps(LIME))
                payload["identity"]["predictionId"] = self.lime_prediction_id
                self.stored["LIME"] = payload
                self.send_json(200, payload)
            return
        self.send_json(404, {})


class MeasureXaiTests(unittest.TestCase):
    def setUp(self):
        FixtureHandler.shap_status = 200
        FixtureHandler.lime_prediction_id = LIME["identity"]["predictionId"]
        FixtureHandler.explanation_calls = []
        FixtureHandler.stored = {}
        FixtureHandler.mutate_repeated_shap = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def run_measurement(self, **options):
        return measure(self.origin, ANALYSIS_ID, "flow-000000", SHAP["identity"]["modelVersion"],
                       "synthetic@example.test", "synthetic-password", runs=2, warmups=1, **options)

    def test_authenticated_requests_record_separate_shap_and_lime_timings(self):
        report = self.run_measurement()
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(FixtureHandler.explanation_calls, ["SHAP"] * 3 + ["LIME"] * 3)
        self.assertEqual(report["methods"]["SHAP"]["post"]["count"], 2)
        self.assertEqual(report["methods"]["LIME"]["total"]["count"], 2)
        self.assertIsNone(report["methods"]["SHAP"]["post"]["p95Ms"])
        self.assertEqual(report["methods"]["SHAP"]["featureCount"], 2)
        self.assertEqual(report["methods"]["SHAP"]["storedBefore"]["status"], "ABSENT")
        self.assertTrue(report["methods"]["SHAP"]["storedAfterFirstPost"]["matchesPost"])
        self.assertEqual(report["methods"]["SHAP"]["postPopulation"], "cache-first-posts")
        self.assertNotIn("synthetic-password", json.dumps(report))
        self.assertNotIn("synthetic-csrf", json.dumps(report))

    def test_unavailable_shap_is_reported_without_fabricated_success(self):
        FixtureHandler.shap_status = 503
        report = self.run_measurement()
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(report["methods"]["SHAP"]["httpStatus"], 503)
        self.assertEqual(report["methods"]["SHAP"]["code"], "EXPLANATION_UNAVAILABLE")
        self.assertEqual(report["methods"]["SHAP"]["samples"], [])
        self.assertEqual(report["methods"]["LIME"]["status"], "COMPLETE")

    def test_existing_snapshot_is_identified_before_measuring_cache_first_posts(self):
        FixtureHandler.stored = {"SHAP": SHAP, "LIME": LIME}
        report = self.run_measurement()
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["methods"]["SHAP"]["storedBefore"]["status"], "PRESENT")
        self.assertEqual(report["methods"]["LIME"]["storedBefore"]["status"], "PRESENT")
        self.assertTrue(report["methods"]["LIME"]["storedAfterFirstPost"]["matchesPost"])

    def test_changed_cached_values_are_not_reported_as_success(self):
        FixtureHandler.mutate_repeated_shap = True
        report = self.run_measurement()
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(report["methods"]["SHAP"]["status"], "INVALID_RESPONSE")
        self.assertEqual(report["methods"]["LIME"]["status"], "COMPLETE")

    def test_mismatched_prediction_is_never_reported_complete(self):
        FixtureHandler.lime_prediction_id = "43"
        self.assertEqual(self.run_measurement()["status"], "IDENTITY_MISMATCH")

    def test_percentile_requires_enough_samples_and_remote_credentials_are_rejected(self):
        self.assertEqual(summarize([{"time": value} for value in range(1, 21)], "time")["p95Ms"], 19)
        with self.assertRaises(ValueError):
            local_origin("https://example.com")


if __name__ == "__main__":
    unittest.main()
