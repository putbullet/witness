"""WIT-47: exercise a reference flow CSV through the real engine pipeline.

The model is trained only for this test and is removed afterwards. This does not
replace the cross-service run with the approved model and a user-owned capture.
"""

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
import pandas as pd

from app import main as engine
from app.services.preprocessing import PreprocessingError


FIXTURES = Path(__file__).resolve().parent / "fixtures"
VALID_CSV = FIXTURES / "synthetic_flows_valid.csv"
FEATURES = (
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_byts_s", "flow_pkts_s",
)
MODEL_VERSION = "wit-47-disposable-model"
TOKEN = "wit-47-test-token"


class PipelineIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp_dir.name)
        (cls.root / "captures").mkdir()
        (cls.root / "results").mkdir()

        reference = pd.read_csv(VALID_CSV)[list(FEATURES)].astype(float)
        attack_examples = reference.copy()
        attack_examples["flow_byts_s"] *= 20
        training = pd.concat([reference, attack_examples], ignore_index=True)
        model = CatBoostClassifier(iterations=20, depth=3, verbose=False,
                                   random_seed=47, allow_writing_files=False)
        model.fit(training, ["BENIGN"] * 3 + ["MALICIOUS"] * 3)
        artifact = cls.root / "disposable.cbm"
        model.save_model(str(artifact))

        cls.manifest = cls.root / "manifest.json"
        cls.manifest.write_text(json.dumps({
            "model_version": MODEL_VERSION,
            "algorithm": "CATBOOST",
            "artifact_path": artifact.name,
            "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "feature_schema": list(FEATURES),
            "benign_labels": ["BENIGN"],
            "label_mapping": {},
            "decision_threshold": 0.5,
            "extractor_name": "cicflowmeter",
            "extractor_version": "0.5.0",
        }), encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp_dir.cleanup()

    def _environment(self, *, with_model: bool) -> dict[str, str]:
        return {
            "WITNESS_MODEL_MANIFEST_PATH": str(self.manifest) if with_model else "",
            "WITNESS_TRUSTED_MODEL_DIR": str(self.root),
            "WITNESS_EXPECTED_MODEL_VERSION": MODEL_VERSION if with_model else "",
            "WITNESS_EXPECTED_MANIFEST_SHA256": (
                hashlib.sha256(self.manifest.read_bytes()).hexdigest() if with_model else ""
            ),
            "WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN,
        }

    @staticmethod
    def _request(prepared) -> engine.ClassifyObservationsRequest:
        observations = [
            engine.ObservationPayload(
                observation_id=metadata.observation_id,
                flow_index=metadata.flow_index,
                features={name: float(value) for name, value in row.items()},
                source_ip=metadata.source_ip,
                destination_ip=metadata.destination_ip,
                source_port=metadata.source_port,
                destination_port=metadata.destination_port,
                protocol_number=metadata.protocol_number,
                flow_started_at=metadata.flow_started_at,
            )
            for metadata, (_, row) in zip(
                prepared.observations, prepared.features.iterrows(), strict=True
            )
        ]
        return engine.ClassifyObservationsRequest(
            observations=observations, expected_model_version=MODEL_VERSION,
        )

    def test_reference_csv_has_reproducible_predictions_and_reconciled_totals(self) -> None:
        with (patch.dict(os.environ, self._environment(with_model=True)),
              patch("app.main.CAPTURES_PATH", self.root / "captures"),
              patch("app.main.RESULTS_PATH", self.root / "results")):
            async def check():
                async with engine.lifespan(engine.app):
                    self.assertTrue(json.loads(engine.health_check().body)["analysis_pipeline_ready"])
                    preprocessor = engine.analysis_preprocessor
                    self.assertIsNotNone(preprocessor)

                    responses = []
                    for _ in range(2):
                        prepared = preprocessor.prepare_from_csv(VALID_CSV, expected_flow_count=3)
                        self.assertEqual(prepared.input_observation_count, 3)
                        self.assertEqual(prepared.output_observation_count, 3)
                        response = engine.classify_observations(
                            self._request(prepared), authorization="Bearer " + TOKEN,
                        )
                        responses.append(response.model_dump(mode="json", by_alias=True))

                    self.assertEqual(responses[0], responses[1])
                    result = responses[0]
                    self.assertTrue(result["complete"])
                    self.assertEqual(result["modelVersion"], MODEL_VERSION)
                    self.assertEqual(result["totalObservations"], 3)
                    self.assertEqual(result["normalCount"] + result["suspiciousCount"], 3)
                    self.assertEqual([row["observationId"] for row in result["predictions"]],
                                     ["flow-000000", "flow-000001", "flow-000002"])
                    self.assertEqual([row["flowIndex"] for row in result["predictions"]],
                                     [0, 1, 2])
                    self.assertEqual(result["predictions"][0]["sourceIp"], "192.0.2.10")
                    self.assertEqual(result["predictions"][2]["protocolNumber"], 17)
                    self.assertTrue(all(row["classification"] in {"normal", "suspicious"}
                                        and 0 <= row["maliciousProbability"] <= 1
                                        for row in result["predictions"]))

            asyncio.run(check())

    def test_invalid_reference_formats_are_rejected_before_classification(self) -> None:
        with (patch.dict(os.environ, self._environment(with_model=True)),
              patch("app.main.CAPTURES_PATH", self.root / "captures"),
              patch("app.main.RESULTS_PATH", self.root / "results")):
            async def check():
                async with engine.lifespan(engine.app):
                    preprocessor = engine.analysis_preprocessor
                    for name, code in (
                        ("synthetic_flows_missing_values.csv", "MISSING_VALUES"),
                        ("synthetic_flows_incompatible_columns.csv", "SCHEMA_MISSING_COLUMNS"),
                    ):
                        with self.subTest(csv=name):
                            with self.assertRaises(PreprocessingError) as failure:
                                preprocessor.prepare_from_csv(FIXTURES / name)
                            self.assertEqual(failure.exception.code, code)

            asyncio.run(check())

    def test_service_without_model_reports_unavailable_instead_of_results(self) -> None:
        with (patch.dict(os.environ, self._environment(with_model=False)),
              patch("app.main.CAPTURES_PATH", self.root / "captures"),
              patch("app.main.RESULTS_PATH", self.root / "results")):
            async def check():
                async with engine.lifespan(engine.app):
                    readiness = engine.analysis_readiness(authorization="Bearer " + TOKEN)
                    self.assertFalse(readiness.analysis_pipeline_ready)
                    with self.assertRaises(HTTPException) as failure:
                        engine.classify_observations(
                            engine.ClassifyObservationsRequest(observations=[
                                engine.ObservationPayload(
                                    observation_id="flow-000000", flow_index=0,
                                    features={name: 1.0 for name in FEATURES},
                                )
                            ], expected_model_version=MODEL_VERSION),
                            authorization="Bearer " + TOKEN,
                        )
                    self.assertEqual(failure.exception.status_code, 503)
                    self.assertEqual(failure.exception.detail["code"], "MODEL_NOT_READY")

            asyncio.run(check())


if __name__ == "__main__":
    unittest.main()
