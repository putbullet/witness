"""Tests for CatBoost observation classification and optional SHAP explanation (WIT-11)."""

from __future__ import annotations

import hashlib
import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from catboost import CatBoostClassifier
from fastapi import HTTPException
import numpy as np
import pandas as pd

from app.main import (
    app,
    ClassifyObservationsRequest,
    ObservationPayload,
    classify_observations,
    health_check,
    lifespan,
    predictor as app_predictor,
)
from app.services.explainer import ShapTreeExplainerService
from app.services.lime_explainer import LimeExplanationService
from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
)


def _train_temp_model(
    directory: Path,
    *,
    multiclass: bool = False,
) -> Path:
    features = ["flow_duration", "tot_fwd_pkts", "flow_byts_s"]
    if multiclass:
        rows = [
            [1.0, 2.0, 100.0],
            [1.1, 3.0, 120.0],
            [0.9, 2.0, 95.0],
            [1.2, 2.0, 110.0],
            [0.01, 50.0, 9000.0],
            [0.02, 55.0, 9500.0],
            [0.01, 48.0, 8800.0],
            [0.015, 52.0, 9200.0],
            [0.5, 1.0, 50.0],
            [0.6, 1.0, 45.0],
            [0.55, 1.0, 55.0],
            [0.45, 1.0, 40.0],
        ]
        labels = [
            "BENIGN", "BENIGN", "BENIGN", "BENIGN",
            "DDoS", "DDoS", "DDoS", "DDoS",
            "PortScan", "PortScan", "PortScan", "PortScan",
        ]
    else:
        rows = [
            [1.0, 2.0, 100.0],
            [1.1, 3.0, 120.0],
            [0.9, 2.0, 95.0],
            [0.01, 50.0, 9000.0],
            [0.02, 55.0, 9500.0],
            [0.015, 52.0, 9200.0],
        ]
        labels = ["BENIGN", "BENIGN", "BENIGN", "MALICIOUS", "MALICIOUS", "MALICIOUS"]

    X = pd.DataFrame(rows, columns=features)
    model = CatBoostClassifier(iterations=20, depth=3, verbose=0, random_seed=42)
    model.fit(X, labels)

    artifact_path = directory / "test_model.cbm"
    model.save_model(str(artifact_path))
    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    manifest = {
        "model_version": "test-multiclass-0.1" if multiclass else "test-binary-0.1",
        "algorithm": "CATBOOST",
        "artifact_path": artifact_path.name,
        "artifact_sha256": sha256,
        "feature_schema": features,
        "benign_labels": ["BENIGN"],
        "label_mapping": {},
        "decision_threshold": 0.5,
    }
    manifest_path = directory / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path


def _load(predictor: CatBoostPredictor, manifest_path: Path, **overrides):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    options = {
        "trusted_dir": manifest_path.parent,
        "expected_model_version": manifest["model_version"],
        "expected_manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
    }
    options.update(overrides)
    return predictor.load_from_manifest(manifest_path, **options)


class PredictorTests(unittest.TestCase):
    internal_token = "test-engine-token"

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp_dir.name)
        app_predictor.clear()

    def tearDown(self) -> None:
        app_predictor.clear()
        self.temp_dir.cleanup()

    def classification_request(self) -> ClassifyObservationsRequest:
        return ClassifyObservationsRequest(observations=[ObservationPayload(
            observation_id="flow-000", flow_index=0,
            features={"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0},
        )])

    def test_refuses_to_predict_without_verified_loaded_model(self) -> None:
        # Classification is unavailable until a validated model is loaded.
        predictor = CatBoostPredictor()
        obs = [ObservationInput(observation_id="flow-000", flow_index=0, features={"a": 1.0})]
        with self.assertRaises(ModelNotReadyError):
            predictor.predict_observations(obs)

    def test_rejects_feature_schema_mismatch(self) -> None:
        # The manifest and trained model must agree on feature names and order.
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["feature_schema"] = ["wrong_col"]
        bad_manifest = self.dir / "bad_manifest.json"
        bad_manifest.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(ClassificationError) as bad_schema:
            _load(predictor, bad_manifest)
        self.assertEqual(bad_schema.exception.code, "SCHEMA_MISMATCH")

    def test_multiclass_maps_to_normal_suspicious_and_preserves_detailed_class_and_order(self) -> None:
        # Multiclass output keeps each detailed attack label on its original flow.
        manifest_path = _train_temp_model(self.dir, multiclass=True)
        predictor = CatBoostPredictor()
        _load(predictor, manifest_path)

        observations = [
            ObservationInput(
                observation_id="flow-000",
                flow_index=0,
                features={"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0},
                source_ip="192.0.2.10",
                destination_ip="198.51.100.20",
                source_port=50000,
                destination_port=443,
                protocol_number=6,
            ),
            ObservationInput(
                observation_id="flow-001",
                flow_index=1,
                features={"flow_duration": 0.01, "tot_fwd_pkts": 52.0, "flow_byts_s": 9200.0},
            ),
            ObservationInput(
                observation_id="flow-002",
                flow_index=2,
                features={"flow_duration": 0.55, "tot_fwd_pkts": 1.0, "flow_byts_s": 45.0},
            ),
        ]

        result = predictor.predict_observations(observations)
        self.assertTrue(result.complete)
        self.assertEqual(result.total_observations, 3)
        self.assertEqual(result.normal_count, 1)
        self.assertEqual(result.suspicious_count, 2)
        self.assertEqual([p.observation_id for p in result.predictions], ["flow-000", "flow-001", "flow-002"])
        self.assertEqual([p.flow_index for p in result.predictions], [0, 1, 2])

        self.assertEqual(result.predictions[0].classification, "normal")
        self.assertEqual(result.predictions[0].display_label, "Normal")
        self.assertEqual(result.predictions[0].canonical_label, "BENIGN")
        self.assertEqual(result.predictions[0].predicted_class, "BENIGN")
        self.assertEqual(result.predictions[0].source_ip, "192.0.2.10")

        self.assertEqual(result.predictions[1].classification, "suspicious")
        self.assertEqual(result.predictions[1].display_label, "Suspicious")
        self.assertEqual(result.predictions[1].canonical_label, "MALICIOUS")
        self.assertEqual(result.predictions[1].predicted_class, "DDoS")

        self.assertEqual(result.predictions[2].classification, "suspicious")
        self.assertEqual(result.predictions[2].canonical_label, "MALICIOUS")
        self.assertEqual(result.predictions[2].predicted_class, "PortScan")

    def test_rejects_partial_or_invalid_observation_batch(self) -> None:
        # A single invalid flow must reject the entire classification batch.
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        _load(predictor, manifest_path)

        bad_batch = [
            ObservationInput(
                observation_id="flow-000",
                flow_index=0,
                features={"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0},
            ),
            ObservationInput(
                observation_id="flow-001",
                flow_index=1,
                features={"flow_duration": float("nan"), "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0},
            ),
        ]
        with self.assertRaises(ClassificationError) as exc:
            predictor.predict_observations(bad_batch)
        self.assertEqual(exc.exception.code, "INVALID_OBSERVATIONS")

    def test_endpoint_requires_internal_bearer_token(self) -> None:
        # Unauthenticated callers must not reach internal classification.
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.internal_token}):
            with self.assertRaises(HTTPException) as unauth:
                classify_observations(self.classification_request(), authorization=None)
            self.assertEqual(unauth.exception.status_code, 401)

    def test_endpoint_returns_503_without_loaded_model(self) -> None:
        # An authenticated request still fails closed when no trusted model is ready.
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.internal_token}):
            with self.assertRaises(HTTPException) as not_ready:
                classify_observations(self.classification_request(), authorization=f"Bearer {self.internal_token}")
            self.assertEqual(not_ready.exception.status_code, 503)

    def test_endpoint_classifies_with_loaded_model(self) -> None:
        # A validated model makes the authenticated endpoint available.
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.internal_token}):
            manifest_path = _train_temp_model(self.dir, multiclass=False)
            _load(app_predictor, manifest_path)
            response = classify_observations(self.classification_request(), authorization=f"Bearer {self.internal_token}")
            self.assertTrue(response.complete)
            self.assertEqual(response.total_observations, 1)
            self.assertEqual(response.predictions[0].classification, "normal")

    def test_optional_shap_tree_explainer_is_additive(self) -> None:
        # Optional explanations must add up without changing classification.
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        manifest = _load(predictor, manifest_path)
        assert predictor.model is not None

        explainer = ShapTreeExplainerService(predictor.model, manifest.feature_schema)
        sample = pd.DataFrame(
            [[0.01, 50.0, 9000.0]],
            columns=list(manifest.feature_schema),
        )
        explanation = explainer.explain_row(sample, row_index=0, explained_label="MALICIOUS")
        self.assertTrue(explanation.is_complete)
        self.assertEqual(explanation.output_space, "RAW")
        self.assertEqual(set(explanation.contributions.keys()), set(manifest.feature_schema))
        self.assertAlmostEqual(
            explanation.base_value + sum(explanation.contributions.values()),
            explanation.model_output,
            places=5,
        )

    def test_binary_benign_attack_labels_and_backend_camel_case_contract(self) -> None:
        # Binary output must preserve the Spring Boot JSON response contract.
        features = ["flow_duration", "tot_fwd_pkts", "flow_byts_s"]
        X = pd.DataFrame(
            [
                [1.0, 2.0, 100.0],
                [1.2, 3.0, 110.0],
                [0.9, 2.0, 90.0],
                [0.01, 50.0, 9000.0],
                [0.02, 55.0, 9500.0],
                [0.015, 52.0, 9200.0],
            ],
            columns=features,
        )
        labels = ["BENIGN", "BENIGN", "BENIGN", "ATTACK", "ATTACK", "ATTACK"]
        model = CatBoostClassifier(iterations=20, depth=3, verbose=0, random_seed=42)
        model.fit(X, labels)
        artifact_path = self.dir / "benign_attack.cbm"
        model.save_model(str(artifact_path))
        manifest_path = self.dir / "benign_attack_manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "model_version": "binary-attack-v1",
                    "algorithm": "CATBOOST",
                    "artifact_path": artifact_path.name,
                    "artifact_sha256": hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
                    "feature_schema": features,
                    "benign_labels": ["BENIGN"],
                    "label_mapping": {},
                    "decision_threshold": 0.5,
                }
            ),
            encoding="utf-8",
        )

        _load(app_predictor, manifest_path)
        req = ClassifyObservationsRequest.model_validate(
            {
                "expectedModelVersion": "binary-attack-v1",
                "observations": [
                    {
                        "observationId": "obs-0",
                        "flowIndex": 0,
                        "features": {"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0},
                    },
                    {
                        "observationId": "obs-1",
                        "flowIndex": 1,
                        "features": {"flow_duration": 0.01, "tot_fwd_pkts": 52.0, "flow_byts_s": 9200.0},
                    },
                ],
            }
        )
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.internal_token}):
            response = classify_observations(req, authorization=f"Bearer {self.internal_token}")

        payload = response.model_dump(by_alias=True)
        self.assertEqual(payload["modelVersion"], "binary-attack-v1")
        self.assertEqual(payload["totalObservations"], 2)
        self.assertEqual(payload["normalCount"], 1)
        self.assertEqual(payload["suspiciousCount"], 1)
        self.assertTrue(payload["complete"])
        self.assertEqual(payload["predictions"][0]["canonicalLabel"], "BENIGN")
        self.assertEqual(payload["predictions"][0]["classification"], "normal")
        self.assertEqual(payload["predictions"][1]["canonicalLabel"], "MALICIOUS")
        self.assertEqual(payload["predictions"][1]["classification"], "suspicious")
        self.assertEqual(payload["predictions"][1]["predictedClass"], "ATTACK")

    def test_rejects_request_for_different_model_version(self) -> None:
        # A Spring Boot request cannot silently use a different loaded model.
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        _load(predictor, manifest_path)

        base_feat = {"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0}
        with self.assertRaises(ClassificationError) as ver_exc:
            predictor.predict_observations(
                [ObservationInput(observation_id="flow-0", flow_index=0, features=base_feat)],
                expected_model_version="other-version",
            )
        self.assertEqual(ver_exc.exception.code, "MODEL_VERSION_MISMATCH")

    def test_rejects_negative_flow_index(self) -> None:
        # Negative flow positions cannot identify a prepared observation.
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        _load(predictor, manifest_path)
        base_feat = {"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0}
        with self.assertRaises(ClassificationError) as neg_exc:
            predictor.predict_observations(
                [ObservationInput(observation_id="flow-0", flow_index=-1, features=base_feat)]
            )
        self.assertEqual(neg_exc.exception.code, "INVALID_OBSERVATIONS")

    def test_rejects_duplicate_flow_index(self) -> None:
        # Two predictions cannot share the same flow identity in one batch.
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        _load(predictor, manifest_path)
        base_feat = {"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0}
        with self.assertRaises(ClassificationError) as dup_idx_exc:
            predictor.predict_observations(
                [
                    ObservationInput(observation_id="flow-0", flow_index=0, features=base_feat),
                    ObservationInput(observation_id="flow-1", flow_index=0, features=base_feat),
                ]
            )
        self.assertEqual(dup_idx_exc.exception.code, "INVALID_OBSERVATIONS")


class ModelApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Train once, then give each security test its own copy to mutate.
        cls.fixture_dir = tempfile.TemporaryDirectory()
        fixture_path = _train_temp_model(Path(cls.fixture_dir.name))
        cls.fixture_manifest = fixture_path.read_bytes()
        cls.fixture_model = (fixture_path.parent / "test_model.cbm").read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fixture_dir.cleanup()

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.manifest_path = self.directory / "manifest.json"
        self.manifest_path.write_bytes(self.fixture_manifest)
        (self.directory / "test_model.cbm").write_bytes(self.fixture_model)
        self.original = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        app_predictor.clear()

    def tearDown(self) -> None:
        app_predictor.clear()
        self.temp_dir.cleanup()

    def load(self, *, digest: str | None = None, version: str = "test-binary-0.1"):
        return CatBoostPredictor().load_from_manifest(
            self.manifest_path,
            trusted_dir=self.directory,
            expected_model_version=version,
            expected_manifest_sha256=digest or hashlib.sha256(self.manifest_path.read_bytes()).hexdigest(),
        )

    def write_manifest(self, **changes) -> None:
        self.manifest_path.write_text(json.dumps({**self.original, **changes}), encoding="utf-8")

    def assert_rejected_before_load(self, code: str, **options) -> None:
        # Pre-load failures must never send an unapproved binary to CatBoost.
        with patch.object(CatBoostClassifier, "load_model") as loader:
            with self.assertRaises(ClassificationError) as failure:
                self.load(**options)
            self.assertEqual(failure.exception.code, code)
            loader.assert_not_called()

    def write_wit46_manifest(self) -> Path:
        preprocessor = self.directory / "preprocessor.joblib"
        preprocessor.write_bytes(b"verified but never deserialized by classification")
        self.write_manifest(
            extractor_name="cicflowmeter",
            extractor_version="0.5.0",
            preprocessing_version="median-imputer-v1",
            preprocessing_artifact_path=preprocessor.name,
            preprocessing_sha256=hashlib.sha256(preprocessor.read_bytes()).hexdigest(),
            target_mode="multiclass",
        )
        return preprocessor

    def test_approved_model_loads_and_reports_version_at_startup(self) -> None:
        # Startup readiness must expose only the approved model version.
        env = {
            "WITNESS_MODEL_MANIFEST_PATH": str(self.manifest_path),
            "WITNESS_TRUSTED_MODEL_DIR": str(self.directory),
            "WITNESS_EXPECTED_MODEL_VERSION": self.original["model_version"],
            "WITNESS_EXPECTED_MANIFEST_SHA256": hashlib.sha256(self.manifest_path.read_bytes()).hexdigest(),
            "WITNESS_ENGINE_INTERNAL_TOKEN": "test-token",
        }
        with patch.dict(os.environ, env):
            async def check() -> None:
                async with lifespan(app):
                    health = json.loads(health_check().body)
                    self.assertTrue(health["model_ready"])
                    self.assertEqual(health["model_version"], self.original["model_version"])
                    self.assertFalse(health["analysis_pipeline_ready"])
                    request = ClassifyObservationsRequest.model_validate({"expectedModelVersion": "wrong", "observations": [{
                        "observationId": "flow-1", "flowIndex": 0,
                        "features": {"flow_duration": 1, "tot_fwd_pkts": 2, "flow_byts_s": 100},
                    }]})
                    with self.assertRaises(HTTPException) as failure:
                        classify_observations(request, authorization="Bearer test-token")
                    self.assertEqual(failure.exception.status_code, 422)
                    self.assertEqual(failure.exception.detail["code"], "MODEL_VERSION_MISMATCH")
                    request.expected_model_version = self.original["model_version"]
                    response = classify_observations(request, authorization="Bearer test-token")
                    self.assertEqual(response.model_version, self.original["model_version"])
            asyncio.run(check())

    def test_unconfigured_startup_keeps_capture_service_and_rejects_classification(self) -> None:
        # Capture endpoints remain usable while classification is intentionally unavailable.
        env = {key: "" for key in (
            "WITNESS_MODEL_MANIFEST_PATH", "WITNESS_EXPECTED_MODEL_VERSION", "WITNESS_EXPECTED_MANIFEST_SHA256"
        )}
        env["WITNESS_ENGINE_INTERNAL_TOKEN"] = "test-token"
        with patch.dict(os.environ, env):
            async def check() -> None:
                async with lifespan(app):
                    self.assertFalse(json.loads(health_check().body)["model_ready"])
                    with self.assertRaises(HTTPException) as failure:
                        classify_observations(ClassifyObservationsRequest(observations=[]),
                                              authorization="Bearer test-token")
                    self.assertEqual(failure.exception.status_code, 503)
                    self.assertEqual(failure.exception.detail["code"], "MODEL_NOT_READY")
            asyncio.run(check())

    def test_invalid_configured_model_fails_startup(self) -> None:
        # A configured but unapproved model must never make the engine ready.
        with patch.dict(os.environ, {
            "WITNESS_MODEL_MANIFEST_PATH": str(self.manifest_path),
            "WITNESS_TRUSTED_MODEL_DIR": str(self.directory),
            "WITNESS_EXPECTED_MODEL_VERSION": "test-binary-0.1",
            "WITNESS_EXPECTED_MANIFEST_SHA256": "0" * 64,
        }):
            async def start() -> None:
                async with lifespan(app):
                    pass
            with self.assertRaisesRegex(RuntimeError, "MODEL_MANIFEST_UNTRUSTED"):
                asyncio.run(start())
        self.assertFalse(app_predictor.is_ready)

    def test_missing_manifest_is_rejected_before_loading(self) -> None:
        # A configured but absent manifest must fail explicitly.
        self.manifest_path = self.directory / "missing.json"
        self.assert_rejected_before_load("MODEL_MANIFEST_MISSING", digest="0" * 64)

    def test_malformed_manifest_json_is_rejected_before_loading(self) -> None:
        # A trusted digest does not make malformed JSON a valid manifest.
        self.manifest_path.write_text("{", encoding="utf-8")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_must_be_a_json_object(self) -> None:
        # An array cannot supply the named WIT-46 manifest fields.
        self.manifest_path.write_text("[]", encoding="utf-8")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_requires_the_feature_schema(self) -> None:
        # Missing required metadata cannot define a safe inference contract.
        without_schema = {key: value for key, value in self.original.items() if key != "feature_schema"}
        self.manifest_path.write_text(json.dumps(without_schema), encoding="utf-8")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_wrong_field_types(self) -> None:
        # Lists and mappings must keep their declared JSON types.
        for field, value in (("feature_schema", "bad"), ("label_mapping", [])):
            with self.subTest(field=field):
                self.write_manifest(**{field: value})
                self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_invalid_artifact_digest(self) -> None:
        # The artifact hash must be a complete SHA-256 digest.
        self.write_manifest(artifact_sha256="abc")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_invalid_thresholds(self) -> None:
        # Boolean and non-finite thresholds cannot define a decision boundary.
        for value in (True, float("nan")):
            with self.subTest(value=value):
                self.write_manifest(decision_threshold=value)
                self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_unsupported_algorithm(self) -> None:
        # Only the native CatBoost format is supported for classification.
        self.write_manifest(algorithm="PICKLE")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_duplicate_features(self) -> None:
        # Duplicate names would make the model's feature order ambiguous.
        self.write_manifest(feature_schema=["a", "a"])
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_requires_benign_labels(self) -> None:
        # Without a benign label the service cannot map model outputs safely.
        self.write_manifest(benign_labels=[])
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_artifact_path_traversal(self) -> None:
        # An approved manifest cannot direct loading outside its model directory.
        self.write_manifest(artifact_path="../test_model.cbm")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_manifest_rejects_unsupported_artifact_format(self) -> None:
        # Pickle and other formats must never reach CatBoost's loader.
        self.write_manifest(artifact_path="test_model.pkl")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")

    def test_unapproved_manifest_digest_is_rejected_before_loading(self) -> None:
        # The artifact's self-declared hash is not an independent approval.
        self.assert_rejected_before_load("MODEL_MANIFEST_UNTRUSTED", digest="0" * 64)

    def test_unexpected_deployment_version_is_rejected_before_loading(self) -> None:
        # Deployment approval must agree with the manifest's model version.
        self.assert_rejected_before_load("MODEL_VERSION_MISMATCH", version="other")

    def test_missing_artifact_is_rejected_before_loading(self) -> None:
        # A valid manifest cannot make a missing model available.
        self.write_manifest(artifact_path="missing.cbm")
        self.assert_rejected_before_load("MODEL_ARTIFACT_MISSING")

    def test_modified_artifact_is_rejected_before_loading(self) -> None:
        # Changed model bytes must fail the approved manifest's checksum.
        (self.directory / "test_model.cbm").write_bytes(b"tampered")
        self.assert_rejected_before_load("ARTIFACT_INTEGRITY_ERROR")

    def test_artifact_symlink_is_rejected_before_loading(self) -> None:
        # Symlinks could redirect loading outside the trusted model directory.
        (self.directory / "model-link.cbm").symlink_to(self.directory / "test_model.cbm")
        self.write_manifest(artifact_path="model-link.cbm")
        self.assert_rejected_before_load("ARTIFACT_INTEGRITY_ERROR")

    def test_manifest_symlink_is_rejected_before_loading(self) -> None:
        # The approval must identify a regular manifest file, not a redirect.
        link = self.directory / "manifest-link.json"
        link.symlink_to(self.manifest_path)
        self.manifest_path = link
        self.assert_rejected_before_load("ARTIFACT_INTEGRITY_ERROR")

    def test_invalid_catboost_binary_is_rejected(self) -> None:
        # A correct checksum alone does not make invalid CBM bytes loadable.
        artifact = self.directory / "test_model.cbm"
        artifact.write_bytes(b"invalid cbm")
        manifest = {**self.original, "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(ClassificationError) as failure:
            self.load()
        self.assertEqual(failure.exception.code, "MODEL_LOAD_FAILED")
        self.assertFalse(CatBoostPredictor().is_ready)

    def test_model_without_a_benign_output_class_is_rejected(self) -> None:
        # The model must provide both benign and malicious output classes.
        self.write_manifest(benign_labels=["UNKNOWN"])
        with self.assertRaises(ClassificationError) as failure:
            self.load()
        self.assertEqual(failure.exception.code, "MODEL_COMPATIBILITY_ERROR")

    def test_matching_wit46_metadata_loads(self) -> None:
        # The WIT-46 export format must remain compatible with inference.
        self.write_wit46_manifest()
        self.assertEqual(self.load().model_version, self.original["model_version"])

    def test_modified_preprocessor_is_rejected_before_loading(self) -> None:
        # Preprocessing bytes must match their approved manifest checksum.
        preprocessor = self.write_wit46_manifest()
        preprocessor.write_bytes(b"tampered")
        self.assert_rejected_before_load("ARTIFACT_INTEGRITY_ERROR")

    def test_incompatible_extractor_version_is_rejected(self) -> None:
        # Training and inference must agree on the extractor version.
        self.write_wit46_manifest()
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        manifest["extractor_version"] = "0.0.0"
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_rejected_before_load("MODEL_MANIFEST_INVALID")


class LimeExplanationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.manifest_path = _train_temp_model(Path(self.directory.name))
        self.predictor = CatBoostPredictor()
        self.manifest = _load(self.predictor, self.manifest_path)
        self.reference = pd.DataFrame(
            [
                [1.0, 2.0, 100.0],
                [1.1, 3.0, 120.0],
                [0.9, 2.0, 95.0],
                [0.01, 50.0, 9000.0],
                [0.02, 55.0, 9500.0],
                [0.015, 52.0, 9200.0],
            ],
            columns=self.manifest.feature_schema,
        )

    def service(self) -> LimeExplanationService:
        return LimeExplanationService(
            self.predictor,
            self.reference,
            reference_id="synthetic-wit18-v1",
            reference_model_version=self.manifest.model_version,
        )

    def observation(self, row: int) -> ObservationInput:
        return ObservationInput(f"flow-{row}", row, self.reference.iloc[row].to_dict())

    def test_explains_both_predicted_classes_reproducibly(self) -> None:
        service = self.service()
        for row in (0, 3):
            with self.subTest(row=row):
                observation = self.observation(row)
                prediction = self.predictor.predict_observations([observation]).predictions[0]
                options = {
                    "expected_model_version": self.manifest.model_version,
                    "explained_class": prediction.predicted_class,
                    "num_samples": 256,
                }
                explanation = service.explain_observation(observation, **options)
                repeated = service.explain_observation(observation, **options)
                self.assertEqual(explanation, repeated)
                self.assertEqual(explanation.observation_id, observation.observation_id)
                self.assertEqual(explanation.model_version, self.manifest.model_version)
                self.assertEqual(explanation.output_space, "PROBABILITY")
                self.assertEqual(explanation.explained_class, prediction.predicted_class)
                self.assertAlmostEqual(explanation.model_probability, prediction.confidence)
                self.assertEqual(
                    {item.feature for item in explanation.contributions},
                    set(self.manifest.feature_schema),
                )
                for item in explanation.contributions:
                    self.assertIn(item.feature, item.condition)
                    self.assertTrue(np.isfinite(item.weight))
                self.assertEqual(explanation.reference_id, "synthetic-wit18-v1")
                self.assertEqual(explanation.reference_row_count, len(self.reference))
                self.assertEqual(explanation.random_seed, 42)
                self.assertEqual(self.predictor.predict_observations([observation]).predictions[0], prediction)

    def test_rejects_wrong_class_and_version(self) -> None:
        service = self.service()
        with self.assertRaises(ClassificationError) as mismatched:
            service.explain_observation(
                self.observation(0), expected_model_version="different", explained_class="BENIGN"
            )
        self.assertEqual(mismatched.exception.code, "MODEL_VERSION_MISMATCH")
        with self.assertRaises(ClassificationError) as wrong_class:
            service.explain_observation(
                self.observation(0),
                expected_model_version=self.manifest.model_version,
                explained_class="unknown",
            )
        self.assertEqual(wrong_class.exception.code, "EXPLAINED_CLASS_MISMATCH")

    def test_multiclass_explains_the_mapped_attack_class(self) -> None:
        manifest_path = _train_temp_model(Path(self.directory.name), multiclass=True)
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_data["label_mapping"] = {"DDoS": "Denial of service"}
        manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")
        self.manifest = _load(self.predictor, manifest_path)
        self.reference.loc[len(self.reference)] = [0.5, 1.0, 50.0]
        self.reference.loc[len(self.reference)] = [0.6, 1.0, 45.0]
        observation = self.observation(3)
        prediction = self.predictor.predict_observations([observation]).predictions[0]
        self.assertEqual(prediction.predicted_class, "Denial of service")
        explanation = self.service().explain_observation(
            observation,
            expected_model_version=self.manifest.model_version,
            explained_class=prediction.predicted_class,
            num_samples=256,
        )
        self.assertEqual(explanation.explained_class, prediction.predicted_class)
        raw_classes = [str(label) for label in self.predictor.model.classes_]
        expected = self.predictor.predict_prepared_probabilities(
            self.reference.iloc[[3]], expected_model_version=self.manifest.model_version
        )[0, raw_classes.index("DDoS")]
        self.assertAlmostEqual(explanation.model_probability, expected)

    def test_rejects_invalid_background(self) -> None:
        with self.assertRaises(ClassificationError) as invalid:
            LimeExplanationService(
                self.predictor,
                self.reference.assign(flow_duration=np.nan),
                reference_id="synthetic",
                reference_model_version=self.manifest.model_version,
            )
        self.assertEqual(invalid.exception.code, "INVALID_REFERENCE")

    def test_deadline_fails_explicitly(self) -> None:
        with patch("app.services.lime_explainer.monotonic", side_effect=[0.0, 2.0]):
            with self.assertRaises(ClassificationError) as expired:
                self.service().explain_observation(
                    self.observation(0),
                    expected_model_version=self.manifest.model_version,
                    explained_class="BENIGN",
                    timeout_seconds=1.0,
                )
        self.assertEqual(expired.exception.code, "EXPLANATION_TIMEOUT")


if __name__ == "__main__":
    unittest.main()
