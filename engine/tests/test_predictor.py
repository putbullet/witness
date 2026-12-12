"""Tests for CatBoost observation classification and optional SHAP explanation (WIT-11)."""

from __future__ import annotations

import hashlib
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
    ClassifyObservationsRequest,
    ObservationPayload,
    classify_observations,
    predictor as app_predictor,
)
from app.services.explainer import ShapTreeExplainerService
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


class PredictorTests(unittest.TestCase):
    internal_token = "test-engine-token"

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp_dir.name)
        app_predictor.clear()

    def tearDown(self) -> None:
        app_predictor.clear()
        self.temp_dir.cleanup()

    def test_refuses_to_predict_without_verified_loaded_model(self) -> None:
        predictor = CatBoostPredictor()
        obs = [ObservationInput(observation_id="flow-000", flow_index=0, features={"a": 1.0})]
        with self.assertRaises(ModelNotReadyError):
            predictor.predict_observations(obs)

    def test_rejects_tampered_artifact_or_schema_mismatch(self) -> None:
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()

        artifact_path = self.dir / "test_model.cbm"
        original_bytes = artifact_path.read_bytes()
        artifact_path.write_bytes(original_bytes[:-4] + b"0000")
        with self.assertRaises(ClassificationError) as bad_sha:
            predictor.load_from_manifest(manifest_path)
        self.assertEqual(bad_sha.exception.code, "ARTIFACT_INTEGRITY_ERROR")

        artifact_path.write_bytes(original_bytes)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["feature_schema"] = ["wrong_col"]
        bad_manifest = self.dir / "bad_manifest.json"
        bad_manifest.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(ClassificationError) as bad_schema:
            predictor.load_from_manifest(bad_manifest)
        self.assertEqual(bad_schema.exception.code, "SCHEMA_MISMATCH")

    def test_multiclass_maps_to_normal_suspicious_and_preserves_detailed_class_and_order(self) -> None:
        manifest_path = _train_temp_model(self.dir, multiclass=True)
        predictor = CatBoostPredictor()
        predictor.load_from_manifest(manifest_path)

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
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        predictor.load_from_manifest(manifest_path)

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

    def test_endpoint_requires_auth_and_returns_503_when_model_not_ready(self) -> None:
        req = ClassifyObservationsRequest(
            observations=[
                ObservationPayload(
                    observation_id="flow-000",
                    flow_index=0,
                    features={"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0},
                )
            ]
        )
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.internal_token}):
            with self.assertRaises(HTTPException) as unauth:
                classify_observations(req, authorization=None)
            self.assertEqual(unauth.exception.status_code, 401)

            with self.assertRaises(HTTPException) as not_ready:
                classify_observations(req, authorization=f"Bearer {self.internal_token}")
            self.assertEqual(not_ready.exception.status_code, 503)

            manifest_path = _train_temp_model(self.dir, multiclass=False)
            app_predictor.load_from_manifest(manifest_path)
            response = classify_observations(req, authorization=f"Bearer {self.internal_token}")
            self.assertTrue(response.complete)
            self.assertEqual(response.total_observations, 1)
            self.assertEqual(response.predictions[0].classification, "normal")

    def test_optional_shap_tree_explainer_is_additive(self) -> None:
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        manifest = predictor.load_from_manifest(manifest_path)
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

        app_predictor.load_from_manifest(manifest_path)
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

    def test_rejects_duplicate_ids_negative_flow_index_and_version_mismatch(self) -> None:
        manifest_path = _train_temp_model(self.dir, multiclass=False)
        predictor = CatBoostPredictor()
        predictor.load_from_manifest(manifest_path)

        base_feat = {"flow_duration": 1.0, "tot_fwd_pkts": 2.0, "flow_byts_s": 100.0}
        with self.assertRaises(ClassificationError) as ver_exc:
            predictor.predict_observations(
                [ObservationInput(observation_id="flow-0", flow_index=0, features=base_feat)],
                expected_model_version="other-version",
            )
        self.assertEqual(ver_exc.exception.code, "MODEL_VERSION_MISMATCH")

        with self.assertRaises(ClassificationError) as neg_exc:
            predictor.predict_observations(
                [ObservationInput(observation_id="flow-0", flow_index=-1, features=base_feat)]
            )
        self.assertEqual(neg_exc.exception.code, "INVALID_OBSERVATIONS")

        with self.assertRaises(ClassificationError) as dup_idx_exc:
            predictor.predict_observations(
                [
                    ObservationInput(observation_id="flow-0", flow_index=0, features=base_feat),
                    ObservationInput(observation_id="flow-1", flow_index=0, features=base_feat),
                ]
            )
        self.assertEqual(dup_idx_exc.exception.code, "INVALID_OBSERVATIONS")


if __name__ == "__main__":
    unittest.main()
