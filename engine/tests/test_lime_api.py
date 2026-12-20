"""WIT-18 engine integration using the registered model and test-only data."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

import pandas as pd
from app import main as engine
from app.services.explanation_api import _admission, run_worker
from app.services.explanation_contract import ExplanationError, validator
from app.services.predictor import ObservationInput


ROOT = Path(__file__).resolve().parents[1]
VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
MODEL = ROOT / "training/artifacts" / VERSION
FIXTURES = ROOT / "tests/fixtures/xai"
TOKEN = "wit18-isolated-test-token"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: dict | list) -> None:
    path.write_text(json.dumps(value, allow_nan=False), encoding="utf-8")


async def call(payload: dict | bytes, token: str = TOKEN) -> tuple[int, dict]:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    sent = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": "/internal/explanations",
        "root_path": "", "query_string": b"",
        "headers": [(b"content-type", b"application/json"),
                    (b"authorization", f"Bearer {token}".encode())],
        "client": ("127.0.0.1", 12345), "server": ("test", 80),
    }
    await engine.app(scope, receive, send)
    return sent[0]["status"], json.loads(b"".join(
        message.get("body", b"") for message in sent[1:]
    ))


class LimeApiTests(unittest.TestCase):
    def test_registered_model_and_wit57_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            model_dir = root / "model"
            shutil.copytree(MODEL, model_dir)
            manifest_path = model_dir / "manifest.json"
            profile_path = root / "profiles.json"
            catalog_path = root / "test-catalog.json"
            reference_path = root / "test-reference.csv"
            environment = {
                "WITNESS_MODEL_MANIFEST_PATH": str(manifest_path),
                "WITNESS_TRUSTED_MODEL_DIR": str(root),
                "WITNESS_EXPECTED_MODEL_VERSION": VERSION,
                "WITNESS_EXPECTED_MANIFEST_SHA256": digest(manifest_path),
                "WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN,
                "WITNESS_EXPLANATION_PROFILES_PATH": str(profile_path),
                "WITNESS_EXPLANATION_CATALOG_PATH": str(catalog_path),
                "WITNESS_EXPLANATION_PIPELINE_REVISION": "a" * 40,
                "WITNESS_LIME_REFERENCE_PATH": str(reference_path),
                "WITNESS_LIME_REFERENCE_ID": "synthetic-wit57-test",
            }

            async def check():
                async with engine.lifespan(engine.app):
                    manifest = engine.predictor.manifest
                    preprocessor = engine.analysis_preprocessor
                    assert manifest is not None and preprocessor is not None
                    contract = preprocessor.contract
                    classes = [str(label) for label in engine.predictor.model.classes_]
                    # A test-only normalized catalog; production normalization requires approval.
                    raw_catalog = json.loads((model_dir / "feature_catalog.json").read_text())
                    unit_mapping = {
                        "microseconds": "microsecond", "count": "packet", "bytes": "byte",
                        "ratio": "dimensionless", "binary {0,1}": "dimensionless",
                    }
                    overrides = {
                        "Fwd Segment Size Avg": "byte", "Bwd Segment Size Avg": "byte",
                        "Packet Length Variance": "byte_squared", "Flow Bytes/s": "byte_per_second",
                        "Flow Packets/s": "packet_per_second", "Fwd Packets/s": "packet_per_second",
                        "Bwd Packets/s": "packet_per_second",
                    }
                    catalog = [
                        {"name": item["name"], "unit": overrides[item["name"]]
                         if item["name"] in overrides else unit_mapping[item["unit"]]}
                        for item in raw_catalog
                    ]
                    write_json(catalog_path, catalog)
                    background = pd.read_csv(FIXTURES / "background_reference.csv")[list(manifest.feature_schema)]
                    prepared_background = preprocessor.prepare_dataframe(background).features
                    prepared_background.to_csv(reference_path, index=False)
                    reference = {
                        "id": "synthetic-wit57-test", "sha256": digest(reference_path),
                        "rowCount": len(prepared_background), "selection": "SYNTHETIC_FIXTURE_ONLY test rows",
                    }
                    provenance = {
                        "manifestSha256": digest(manifest_path), "artifactSha256": manifest.artifact_sha256,
                        "preprocessingSha256": manifest.preprocessing_sha256,
                        "preprocessingVersion": contract.preprocessing_version,
                        "extractorName": manifest.extractor_name, "extractorVersion": manifest.extractor_version,
                        "featureSchemaSha256": contract.contract_sha256(),
                        "featureCatalogSha256": digest(catalog_path), "pipelineRevision": "a" * 40,
                    }
                    model_id = "22222222-2222-4222-8222-222222222222"
                    write_json(profile_path, {"models": [{
                        "modelVersionId": model_id, "modelVersion": VERSION,
                        "featureSchemaVersion": contract.schema_version,
                        "decisionThreshold": manifest.decision_threshold, "classes": classes,
                        "features": catalog, "provenance": provenance, "references": [reference],
                    }]})
                    os.environ["WITNESS_EXPLANATION_PROFILES_SHA256"] = digest(profile_path)

                    for index, fixture in enumerate((
                        "normal/xai-normal-dns-01.json", "suspicious/xai-suspicious-syn-scan-01.json"
                    )):
                        fixture_data = json.loads((FIXTURES / fixture).read_text())
                        features = preprocessor.prepare_dataframe(
                            pd.DataFrame([fixture_data["features"]], columns=manifest.feature_schema)
                        ).features
                        observation = ObservationInput(fixture_data["observation_id"], index, features.iloc[0].to_dict())
                        prediction = engine.predictor.predict_observations([observation]).predictions[0]
                        self.assertEqual(prediction.canonical_label, fixture_data["canonical_label"])
                        mapped = [manifest.label_mapping.get(label, label) for label in classes]
                        target_index = mapped.index(prediction.predicted_class)
                        request = {
                            "contractVersion": "1.0.0", "method": "LIME", "timeoutMs": 10000,
                            "identity": {
                                "analysisId": "11111111-1111-4111-8111-111111111111",
                                "predictionId": str(index + 1), "observationId": observation.observation_id,
                                "flowIndex": index, "modelVersionId": model_id, "modelVersion": VERSION,
                                "featureSchemaVersion": contract.schema_version,
                                "predictedClass": prediction.predicted_class, "targetClass": prediction.predicted_class,
                                "targetClassIndex": target_index,
                            },
                            "features": [{**item, "value": observation.features[item["name"]]} for item in catalog],
                            "provenance": provenance,
                            "expectedPrediction": {
                                "canonicalLabel": prediction.canonical_label,
                                "maliciousProbability": prediction.malicious_probability,
                                "confidence": prediction.confidence,
                            },
                        }
                        status, result = await call(request)
                        self.assertEqual(status, 200, result)
                        self.assertTrue(validator("ExplanationResponse").is_valid(result))
                        self.assertEqual(result["identity"], request["identity"])
                        self.assertEqual(result["features"], request["features"])
                        self.assertEqual(result["calculation"]["referenceData"], reference)
                        self.assertEqual(len(result["lime"]["conditions"]), len(manifest.feature_schema))
                        actual = engine.predictor.predict_prepared_probabilities(
                            features, expected_model_version=VERSION
                        )[0, target_index]
                        self.assertAlmostEqual(result["lime"]["modelOutput"], actual)
                        self.assertLessEqual(result["calculation"]["durationMs"], 10000)

                    # Reject a changed score even when the persisted class still matches.
                    request["expectedPrediction"]["maliciousProbability"] = (
                        1.0 - request["expectedPrediction"]["maliciousProbability"]
                    )
                    status, result = await call(request)
                    self.assertEqual(status, 409, result)
                    self.assertEqual(result["detail"]["code"], "FEATURES_UNAVAILABLE")
                    request["expectedPrediction"]["maliciousProbability"] = prediction.malicious_probability
                    request["identity"]["targetClassIndex"] = 1 - target_index
                    status, result = await call(request)
                    self.assertEqual(status, 409, result)
                    self.assertEqual(result["detail"]["code"], "FEATURES_UNAVAILABLE")
                    request["identity"]["targetClassIndex"] = target_index
                    request["provenance"]["featureSchemaSha256"] = "0" * 64
                    status, result = await call(request)
                    self.assertEqual(status, 422, result)
                    self.assertEqual(result["detail"]["code"], "FEATURE_SCHEMA_INCOMPATIBLE")
                    request["provenance"]["featureSchemaSha256"] = contract.contract_sha256()
                    reference_path.write_bytes(b"tampered")
                    status, result = await call(request)
                    self.assertEqual(status, 503, result)
                    self.assertEqual(result["detail"]["code"], "EXPLANATION_UNAVAILABLE")

            with patch.dict(os.environ, environment):
                asyncio.run(check())

    def test_auth_and_invalid_body_are_rejected_before_calculation(self) -> None:
        async def check():
            self.assertEqual((await call({}, "wrong"))[0], 401)
            for body in (b'{"method":"LIME","method":"SHAP"}', b'{"value":1e999}', b'{}'):
                status, result = await call(body)
                self.assertEqual(status, 422)
                self.assertTrue(validator("InternalValidationError").is_valid(result))
            status, result = await call(b" " * (256 * 1024 + 1))
            self.assertEqual(status, 413)
            self.assertEqual(result["detail"]["code"], "EXPLANATION_LIMIT_EXCEEDED")
            async with _admission:
                status, result = await call({})
                self.assertEqual(status, 429)
                self.assertEqual(result["detail"]["code"], "EXPLANATION_BUSY")
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN}):
            asyncio.run(check())

    def test_deadline_kills_and_reaps_worker(self) -> None:
        async def check():
            original = asyncio.create_subprocess_exec
            processes = []

            async def slow_worker(*args, **kwargs):
                process = await original(sys.executable, "-c", "import time; time.sleep(60)", **kwargs)
                processes.append(process)
                return process

            with patch("app.services.explanation_api.asyncio.create_subprocess_exec", slow_worker):
                with self.assertRaises(ExplanationError) as expired:
                    await run_worker(b"{}", monotonic() + 0.15)
            self.assertEqual(expired.exception.code, "EXPLANATION_TIMEOUT")
            self.assertEqual(len(processes), 1)
            self.assertLess(processes[0].returncode, 0)

        asyncio.run(check())


if __name__ == "__main__":
    unittest.main()
