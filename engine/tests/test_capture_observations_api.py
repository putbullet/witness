"""Capture preparation bridge used by WIT-14 before classification."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from catboost import CatBoostClassifier
from fastapi import HTTPException
import joblib
import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter
from sklearn.impute import SimpleImputer

from app.main import (
    app, ClassifyObservationsRequest, PrepareCaptureRequest, classify_observations,
    analysis_readiness, health_check, lifespan, prepare_capture_observations,
)
from app.services.flow_extractor import FlowExtractionError
from app.services.preprocessing import ObservationMetadata, PreparedDataset
from app.services.schemas import CICFLOWMETER_0_5_0_FEATURE_COLUMNS


class CaptureObservationsApiTests(unittest.TestCase):
    key = "12345678-1234-1234-1234-123456789abc.pcap"
    token = "test-service-token"
    model_version = "test-capture-v1"
    features = ("flow_duration", "tot_fwd_pkts", "flow_byts_s")

    @classmethod
    def setUpClass(cls) -> None:
        cls.model_dir = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.model_dir.name)
        training = pd.DataFrame(
            [[1, 2, 100], [1.1, 3, 120], [0.9, 2, 95],
             [0.01, 50, 9000], [0.02, 55, 9500], [0.015, 52, 9200]],
            columns=cls.features,
        )
        model = CatBoostClassifier(iterations=20, depth=3, verbose=False, random_seed=42)
        model.fit(training, ["BENIGN"] * 3 + ["MALICIOUS"] * 3)
        cls.artifact = cls.directory / "test_model.cbm"
        model.save_model(str(cls.artifact))
        manifest = {
            "model_version": cls.model_version,
            "algorithm": "CATBOOST",
            "artifact_path": cls.artifact.name,
            "artifact_sha256": hashlib.sha256(cls.artifact.read_bytes()).hexdigest(),
            "feature_schema": list(cls.features),
            "benign_labels": ["BENIGN"],
            "label_mapping": {},
            "decision_threshold": 0.5,
            "extractor_name": "cicflowmeter",
            "extractor_version": "0.5.0",
        }
        cls.manifest = cls.directory / "manifest.json"
        cls.manifest.write_text(json.dumps(manifest), encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.model_dir.cleanup()

    def test_prepared_capture_classifies_with_the_same_model_version(self) -> None:
        captures = self.directory / "captures"
        results = self.directory / "results"
        captures.mkdir(exist_ok=True)
        results.mkdir(exist_ok=True)
        prepared = PreparedDataset(
            features=pd.DataFrame([[1.0, 2.0, 100.0]], columns=self.features),
            observations=[ObservationMetadata("flow-000000", 0, "192.0.2.10", "198.51.100.20", 50000, 443, 6)],
            input_observation_count=1, output_observation_count=1,
            schema_version=self.model_version, preprocessing_version="schema-contract-v1",
            preprocessing_sha256="a" * 64,
        )
        environment = {
            "WITNESS_MODEL_MANIFEST_PATH": str(self.manifest),
            "WITNESS_TRUSTED_MODEL_DIR": str(self.directory),
            "WITNESS_EXPECTED_MODEL_VERSION": self.model_version,
            "WITNESS_EXPECTED_MANIFEST_SHA256": hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            "WITNESS_ENGINE_INTERNAL_TOKEN": self.token,
        }
        with (patch.dict(os.environ, environment), patch("app.main.CAPTURES_PATH", captures),
              patch("app.main.RESULTS_PATH", results),
              patch("app.main.prepare_capture_flows", return_value=prepared) as extract):
            async def check():
                async with lifespan(app):
                    self.assertTrue(json.loads(health_check().body)["analysis_pipeline_ready"])
                    self.assertTrue(analysis_readiness(authorization="Bearer " + self.token).analysis_pipeline_ready)
                    with self.assertRaises(HTTPException) as bad_token:
                        analysis_readiness(authorization="Bearer wrong")
                    self.assertEqual(bad_token.exception.status_code, 401)
                    request = PrepareCaptureRequest(
                        expected_size_bytes=100, expected_sha256="a" * 64,
                        expected_model_version=self.model_version,
                    )
                    with self.assertRaises(HTTPException) as unauthorized:
                        prepare_capture_observations(self.key, request, authorization=None)
                    self.assertEqual(unauthorized.exception.status_code, 401)
                    request.expected_model_version = "wrong-model"
                    with self.assertRaises(HTTPException) as mismatch:
                        prepare_capture_observations(self.key, request, authorization="Bearer " + self.token)
                    self.assertEqual(mismatch.exception.detail["code"], "MODEL_VERSION_MISMATCH")
                    request.expected_model_version = self.model_version
                    batch = prepare_capture_observations(self.key, request, authorization="Bearer " + self.token)
                    self.assertEqual(batch.total_observations, 1)
                    self.assertEqual(batch.observations[0].source_ip, "192.0.2.10")
                    self.assertEqual(batch.model_dump(by_alias=True)["observations"][0]["flowIndex"], 0)
                    extract.assert_called_once()
                    classified = classify_observations(
                        ClassifyObservationsRequest(observations=batch.observations,
                                                    expected_model_version=batch.model_version),
                        authorization="Bearer " + self.token,
                    )
                    self.assertTrue(classified.complete)
                    self.assertEqual(classified.total_observations, 1)
                    self.assertEqual(classified.predictions[0].observation_id, "flow-000000")
            asyncio.run(check())

    def test_capture_integrity_failure_never_returns_observations(self) -> None:
        # Extraction errors must not be mistaken for an empty successful batch.
        from app.main import predictor
        from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor
        from app.services.predictor import ModelManifest

        contract = FeatureSchemaContract(schema_version=self.model_version, feature_columns=self.features)
        manifest = ModelManifest(self.model_version, "CATBOOST", self.artifact,
                                 hashlib.sha256(self.artifact.read_bytes()).hexdigest(), self.features)
        request = PrepareCaptureRequest(expected_size_bytes=100, expected_sha256="a" * 64,
                                        expected_model_version=self.model_version)
        with (patch("app.main.analysis_preprocessor", FlowPreprocessor(contract)),
              patch.object(predictor, "_manifest", manifest),
              patch.object(predictor, "_model", object()),
              patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.token}),
              patch("app.main.prepare_capture_flows", side_effect=FlowExtractionError(
                  "SHA256_MISMATCH", "bad digest"))):
            with self.assertRaises(HTTPException) as failure:
                prepare_capture_observations(self.key, request, authorization="Bearer " + self.token)
            self.assertEqual(failure.exception.status_code, 422)
            self.assertEqual(failure.exception.detail["code"], "SHA256_MISMATCH")

    def test_real_pcap_flows_are_prepared_and_classified(self) -> None:
        """Exercise the HTTP handler's complete capture-to-model path with disposable artifacts."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            captures = root / "captures"
            results = root / "results"
            captures.mkdir()
            results.mkdir()
            capture = captures / self.key
            with PcapWriter(str(capture), sync=True) as writer:
                for timestamp in (1700000000.0, 1700000000.2):
                    packet = (Ether() / IP(src="192.0.2.10", dst="198.51.100.20")
                              / TCP(sport=51000, dport=443, flags="PA") / Raw(load=b"abc"))
                    packet.time = timestamp
                    writer.write(packet)

            columns = CICFLOWMETER_0_5_0_FEATURE_COLUMNS
            training = pd.DataFrame(
                [{name: float(index + 1) for name in columns} for index in range(6)],
                columns=columns,
            )
            imputer = SimpleImputer(strategy="median")
            imputer.fit(training)
            preprocessing_path = root / "preprocessor.joblib"
            joblib.dump(imputer, preprocessing_path)
            classifier = CatBoostClassifier(iterations=12, depth=2, verbose=False, random_seed=42)
            classifier.fit(training, ["BENIGN"] * 3 + ["MALICIOUS"] * 3)
            artifact = root / "model.cbm"
            classifier.save_model(str(artifact))
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "model_version": self.model_version,
                "algorithm": "CATBOOST",
                "artifact_path": artifact.name,
                "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "feature_schema": list(columns),
                "benign_labels": ["BENIGN"],
                "label_mapping": {},
                "decision_threshold": 0.5,
                "extractor_name": "cicflowmeter",
                "extractor_version": "0.5.0",
                "preprocessing_version": "median-imputer-v1",
                "preprocessing_artifact_path": preprocessing_path.name,
                "preprocessing_sha256": hashlib.sha256(preprocessing_path.read_bytes()).hexdigest(),
            }), encoding="utf-8")
            environment = {
                "WITNESS_MODEL_MANIFEST_PATH": str(manifest),
                "WITNESS_TRUSTED_MODEL_DIR": str(root),
                "WITNESS_EXPECTED_MODEL_VERSION": self.model_version,
                "WITNESS_EXPECTED_MANIFEST_SHA256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "WITNESS_ENGINE_INTERNAL_TOKEN": self.token,
            }
            with (patch.dict(os.environ, environment), patch("app.main.CAPTURES_PATH", captures),
                  patch("app.main.RESULTS_PATH", results)):
                async def check():
                    async with lifespan(app):
                        request = PrepareCaptureRequest(
                            expected_size_bytes=capture.stat().st_size,
                            expected_sha256=hashlib.sha256(capture.read_bytes()).hexdigest(),
                            expected_model_version=self.model_version,
                        )
                        prepared = prepare_capture_observations(
                            self.key, request, authorization="Bearer " + self.token)
                        self.assertEqual(prepared.total_observations, 1)
                        self.assertEqual(list(prepared.observations[0].features), list(columns))
                        response = classify_observations(
                            ClassifyObservationsRequest(
                                observations=prepared.observations,
                                expected_model_version=self.model_version,
                            ), authorization="Bearer " + self.token,
                        )
                        self.assertTrue(response.complete)
                        self.assertEqual(response.total_observations, 1)
                        self.assertEqual(response.predictions[0].observation_id, "flow-000000")
                asyncio.run(check())


if __name__ == "__main__":
    unittest.main()
