"""Measure authenticated explanation requests against a local Witness stack.

This script never manufactures explanation values. Its JSON report contains only
request timings and limited response metadata, not credentials or feature vectors.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.cookiejar import CookieJar
import json
import math
import os
import re
import statistics
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, Request, build_opener

MAX_RESPONSE_BYTES = 256 * 1024
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class ApiError(Exception):
    def __init__(self, status: int, code: str = "HTTP_ERROR") -> None:
        self.status = status
        self.code = code
        super().__init__(f"HTTP {status}: {code}")


def local_origin(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Use a local HTTP(S) origin such as http://127.0.0.1:3000.")
    return value.rstrip("/")


def _error_code(raw: bytes) -> str:
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return "HTTP_ERROR"
        candidate = payload.get("code")
        for field in ("error", "detail"):
            if not candidate and isinstance(payload.get(field), dict):
                candidate = payload[field].get("code")
        if isinstance(candidate, str) and re.fullmatch(r"[A-Z_]{2,80}", candidate):
            return candidate
    except (ValueError, TypeError, AttributeError):
        pass
    return "HTTP_ERROR"


def request_json(opener, origin: str, path: str, timeout: float, *, method: str = "GET",
                 body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[object | None, int]:
    request = Request(f"{origin}{path}", data=body, method=method,
                      headers={"Accept": "application/json", "Cache-Control": "no-store", **(headers or {})})
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as error:
        try:
            code = _error_code(error.read(4096))
        finally:
            error.close()
        raise ApiError(error.code, code) from None
    with response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("The response exceeds the 256 KiB measurement limit.")
        if response.status == 204:
            return None, len(raw)
        if not response.headers.get("Content-Type", "").lower().startswith("application/json"):
            raise ValueError("The server did not return JSON.")
        return json.loads(raw), len(raw)


def csrf_headers(opener, origin: str, timeout: float) -> dict[str, str]:
    payload, _ = request_json(opener, origin, "/api/auth/csrf", timeout)
    if (not isinstance(payload, dict) or not isinstance(payload.get("headerName"), str)
            or not isinstance(payload.get("token"), str) or not payload["token"]):
        raise ValueError("The CSRF response is invalid.")
    return {payload["headerName"]: payload["token"]}


def authenticate(opener, origin: str, timeout: float, email: str, password: str) -> None:
    headers = csrf_headers(opener, origin, timeout)
    body = urlencode({"email": email, "password": password}).encode("utf-8")
    _, _ = request_json(opener, origin, "/api/auth/login", timeout, method="POST", body=body,
                        headers={**headers, "Content-Type": "application/x-www-form-urlencoded"})
    account, _ = request_json(opener, origin, "/api/auth/me", timeout)
    if not isinstance(account, dict) or account.get("role") != "USER":
        raise ValueError("An active USER session is required for this measurement.")


def reference_prediction(opener, origin: str, timeout: float, analysis_id: str,
                         observation_id: str, expected_model_version: str, page: int) -> tuple[dict, dict]:
    results, _ = request_json(opener, origin, f"/api/analyses/{analysis_id}/results?page={page}", timeout)
    if (not isinstance(results, dict) or str(results.get("analysisId", "")).lower() != analysis_id.lower()
            or results.get("modelVersion") != expected_model_version or not UUID.fullmatch(str(results.get("modelVersionId")))
            or not UUID.fullmatch(str(results.get("captureId"))) or not isinstance(results.get("predictions"), list)):
        raise ValueError("The completed analysis or expected model version does not match.")
    matches = [row for row in results["predictions"] if isinstance(row, dict) and row.get("observationId") == observation_id]
    if len(matches) != 1:
        raise ValueError("The observation is not unique on the selected results page.")
    row = matches[0]
    if not isinstance(row.get("flowIndex"), int) or not isinstance(row.get("predictedClass"), str):
        raise ValueError("The selected prediction has no detailed identity.")
    return results, row


def validate_explanation(payload: object, method: str, results: dict, row: dict) -> dict:
    if not isinstance(payload, dict) or payload.get("method") != method:
        raise ValueError("The explanation method does not match the request.")
    identity = payload.get("identity")
    if not isinstance(identity, dict) or any((
        str(identity.get("analysisId", "")).lower() != results["analysisId"].lower(),
        identity.get("observationId") != row["observationId"],
        identity.get("flowIndex") != row["flowIndex"],
        identity.get("predictedClass") != row["predictedClass"],
        identity.get("targetClass") != row["predictedClass"],
        str(identity.get("modelVersionId", "")).lower() != results["modelVersionId"].lower(),
        identity.get("modelVersion") != results["modelVersion"],
    )):
        raise ValueError("The explanation identity or model version does not match the saved prediction.")
    features = payload.get("features")
    values = payload.get("shap", {}).get("contributions") if method == "SHAP" else payload.get("lime", {}).get("conditions")
    if not isinstance(features, list) or not features or not isinstance(values, list) or not values:
        raise ValueError("The explanation has no feature values.")
    if method == "SHAP" and payload.get("outputSpace") != "RAW":
        raise ValueError("The SHAP output space is not RAW.")
    if method == "LIME" and payload.get("outputSpace") != "PROBABILITY":
        raise ValueError("The LIME output space is not PROBABILITY.")
    calculation = payload.get("calculation")
    duration = calculation.get("durationMs") if isinstance(calculation, dict) else None
    if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
        raise ValueError("The calculation duration is missing or invalid.")
    return {"identity": identity, "features": features, "provenance": payload.get("provenance"),
            "methodVersion": payload.get("methodVersion"), "outputSpace": payload["outputSpace"],
            "featureCount": len(features), "reportedCalculationMs": duration,
            "itemCount": len(values), "parameters": {
                "featurePerturbation": payload["shap"].get("featurePerturbation"),
                "approximate": payload["shap"].get("approximate"),
            } if method == "SHAP" else {
                "numSamples": payload["lime"].get("numSamples"),
                "numFeatures": payload["lime"].get("numFeatures"),
                "kernelWidth": payload["lime"].get("kernelWidth"),
                "randomSeed": payload["lime"].get("randomSeed"),
            }}


def same_prediction(shap: dict, lime: dict) -> bool:
    fields = ("analysisId", "predictionId", "observationId", "flowIndex", "modelVersionId",
              "modelVersion", "featureSchemaVersion", "predictedClass", "targetClass", "targetClassIndex")
    return (all(shap["identity"].get(field) == lime["identity"].get(field) for field in fields)
            and shap["features"] == lime["features"] and shap["provenance"] == lime["provenance"])


def summarize(samples: list[dict], field: str) -> dict:
    values = sorted(sample[field] for sample in samples)
    return {"count": len(values), "medianMs": round(statistics.median(values), 3),
            "minMs": round(values[0], 3), "maxMs": round(values[-1], 3),
            "p95Ms": round(values[(95 * len(values) + 99) // 100 - 1], 3) if len(values) >= 20 else None}


def measure(origin: str, analysis_id: str, observation_id: str, expected_model_version: str,
            email: str, password: str, *, runs: int = 5, warmups: int = 1, page: int = 0,
            timeout: float = 20, opener=None) -> dict:
    origin = local_origin(origin)
    if not UUID.fullmatch(analysis_id) or not observation_id or not expected_model_version:
        raise ValueError("A valid analysis ID, observation ID and expected model version are required.")
    if not 1 <= runs <= 100 or not 0 <= warmups <= 10 or page < 0 or timeout <= 0:
        raise ValueError("Runs, warmups, page or timeout is outside the supported range.")
    opener = opener or build_opener(HTTPCookieProcessor(CookieJar()), NoRedirect())
    authenticate(opener, origin, timeout, email, password)
    results, row = reference_prediction(opener, origin, timeout, analysis_id, observation_id, expected_model_version, page)
    report = {"kind": "LOCAL_HTTP_MEASUREMENT", "status": "UNAVAILABLE",
              "measuredAtUtc": datetime.now(timezone.utc).isoformat(),
              "context": {"origin": origin, "analysisId": results["analysisId"], "captureId": results["captureId"],
                          "observationId": observation_id, "flowIndex": row["flowIndex"],
                          "predictedClass": row["predictedClass"], "modelVersion": results["modelVersion"],
                          "modelVersionId": results["modelVersionId"], "runsRequested": runs,
                          "warmupsRequested": warmups, "page": page, "timeoutSeconds": timeout},
              "methods": {}}
    identities = {}
    for method in ("SHAP", "LIME"):
        samples = []
        first_payload = None
        method_report = {"status": "UNAVAILABLE", "samples": samples}
        report["methods"][method] = method_report
        stored_path = (f"/api/analyses/{analysis_id}/explanations?"
                       f"{urlencode({'observationId': observation_id, 'method': method})}")
        try:
            before_read = time.perf_counter_ns()
            previous, previous_bytes = request_json(opener, origin, stored_path, timeout)
            read_done = time.perf_counter_ns()
            if previous is not None:
                validate_explanation(previous, method, results, row)
            method_report["storedBefore"] = {"status": "PRESENT" if previous is not None else "ABSENT",
                                             "getMs": round((read_done - before_read) / 1e6, 3),
                                             "responseBytes": previous_bytes}
        except ApiError as error:
            method_report.update({"status": "HTTP_ERROR", "httpStatus": error.status, "code": error.code})
            continue
        except (ValueError, TypeError, KeyError, AttributeError):
            method_report["status"] = "INVALID_STORED_RESPONSE"
            continue
        except (URLError, TimeoutError):
            method_report["status"] = "TRANSPORT_ERROR"
            continue
        for index in range(warmups + runs):
            try:
                start = time.perf_counter_ns()
                headers = csrf_headers(opener, origin, timeout)
                before_post = time.perf_counter_ns()
                body = json.dumps({"observationId": observation_id, "method": method}).encode("utf-8")
                payload, response_bytes = request_json(opener, origin,
                    f"/api/analyses/{analysis_id}/explanations", timeout, method="POST", body=body,
                    headers={**headers, "Content-Type": "application/json"})
                end = time.perf_counter_ns()
                meta = validate_explanation(payload, method, results, row)
                identities[method] = meta
                timing = {"csrfMs": round((before_post - start) / 1e6, 3),
                          "postMs": round((end - before_post) / 1e6, 3),
                          "totalMs": round((end - start) / 1e6, 3),
                          "responseBytes": response_bytes,
                          "reportedCalculationMs": meta["reportedCalculationMs"]}
                if index == 0:
                    if previous is not None and payload != previous:
                        raise ValueError("POST changed a previously stored explanation.")
                    first_payload = payload
                    method_report["firstPost"] = timing
                    before_replay = time.perf_counter_ns()
                    replay, replay_bytes = request_json(opener, origin, stored_path, timeout)
                    replay_done = time.perf_counter_ns()
                    if replay is None or replay != payload:
                        raise ValueError("The stored explanation differs from the POST result.")
                    method_report["storedAfterFirstPost"] = {
                        "status": "PRESENT", "getMs": round((replay_done - before_replay) / 1e6, 3),
                        "responseBytes": replay_bytes, "matchesPost": True}
                elif payload != first_payload:
                    raise ValueError("A repeated POST changed the saved explanation.")
                if index >= warmups:
                    samples.append(timing)
            except ApiError as error:
                method_report.update({"status": "HTTP_ERROR", "httpStatus": error.status, "code": error.code})
                break
            except (ValueError, TypeError, KeyError, AttributeError):
                method_report.update({"status": "INVALID_RESPONSE"})
                break
            except (URLError, TimeoutError):
                method_report.update({"status": "TRANSPORT_ERROR"})
                break
        else:
            method_report.update({"status": "COMPLETE", "outputSpace": meta["outputSpace"],
                                  "methodVersion": meta["methodVersion"], "featureCount": meta["featureCount"],
                                  "itemCount": meta["itemCount"], "parameters": meta["parameters"],
                                  "postPopulation": "includes-first-post" if warmups == 0 else "cache-first-posts",
                                  "post": summarize(samples, "postMs"), "total": summarize(samples, "totalMs"),
                                  "reportedCalculation": summarize(samples, "reportedCalculationMs")})
    if all(result["status"] == "COMPLETE" for result in report["methods"].values()):
        report["status"] = "COMPLETE" if same_prediction(identities["SHAP"], identities["LIME"]) else "IDENTITY_MISMATCH"
    elif any(result["status"] == "COMPLETE" for result in report["methods"].values()):
        report["status"] = "PARTIAL"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:3000")
    parser.add_argument("--analysis-id", required=True)
    parser.add_argument("--observation-id", required=True)
    parser.add_argument("--expected-model-version", required=True)
    parser.add_argument("--page", type=int, default=0)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--output", help="Optional JSON report path; existing files are replaced.")
    args = parser.parse_args(argv)
    email = os.environ.get("WITNESS_TEST_EMAIL", "")
    password = os.environ.get("WITNESS_TEST_PASSWORD", "")
    if not email or not password:
        parser.error("Set WITNESS_TEST_EMAIL and WITNESS_TEST_PASSWORD for a disposable USER account.")
    try:
        report = measure(args.base_url, args.analysis_id, args.observation_id, args.expected_model_version,
                         email, password, runs=args.runs, warmups=args.warmups, page=args.page, timeout=args.timeout)
    except (ApiError, ValueError, TypeError, KeyError, AttributeError, URLError, TimeoutError) as error:
        report = {"kind": "LOCAL_HTTP_MEASUREMENT", "status": "SETUP_FAILED",
                  "code": error.code if isinstance(error, ApiError) else "INVALID_SETUP_OR_UNREACHABLE"}
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
