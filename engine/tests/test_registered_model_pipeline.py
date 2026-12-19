"""Exercise the committed model with the same reference PCAP and flow CSV."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from app import main as engine


ENGINE_ROOT = Path(__file__).resolve().parents[1]
VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
MANIFEST = ENGINE_ROOT / "training" / "artifacts" / VERSION / "manifest.json"
CANONICAL_MANIFEST_SHA256 = "a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b"
CAPTURE = ENGINE_ROOT / "tests" / "fixtures" / "witness_v1_2_reference.pcap"
CSV = ENGINE_ROOT / "tests" / "fixtures" / "witness_v1_2_reference.csv"
CAPTURE_SHA256 = "bfabb89db36b35066a78738d2e50e39974b5d7c22ab60cd55b3afa7b8b508d41"
CSV_SHA256 = "d98f0444b3dce5735f413c3e0af1a5d03a5ea7328a6bee1b0a3164887ed5f92e"
TOKEN = "registered-model-pipeline-test"


class RegisteredModelPipelineTests(unittest.TestCase):
    def test_capture_and_reference_csv_produce_the_same_predictions(self) -> None:
        manifest_bytes = MANIFEST.read_bytes()
        self.assertEqual(
            hashlib.sha256(manifest_bytes.replace(b"\r\n", b"\n")).hexdigest(),
            CANONICAL_MANIFEST_SHA256,
        )
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        self.assertEqual(hashlib.sha256(CAPTURE.read_bytes()).hexdigest(), CAPTURE_SHA256)
        self.assertEqual(
            hashlib.sha256(CSV.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
            CSV_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="witness_registered_model_") as directory:
            root = Path(directory)
            captures = root / "captures"
            captures.mkdir()
            results = root / "results"
            results.mkdir()
            storage_key = "00000000-0000-4000-8000-000000000001.pcap"
            shutil.copyfile(CAPTURE, captures / storage_key)
            environment = {
                "WITNESS_MODEL_MANIFEST_PATH": str(MANIFEST),
                "WITNESS_TRUSTED_MODEL_DIR": str(MANIFEST.parent),
                "WITNESS_EXPECTED_MODEL_VERSION": VERSION,
                "WITNESS_EXPECTED_MANIFEST_SHA256": manifest_sha256,
                "WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN,
            }
            with (patch.dict(os.environ, environment),
                  patch("app.main.CAPTURES_PATH", captures),
                  patch("app.main.RESULTS_PATH", results)):
                async def check() -> None:
                    async with engine.lifespan(engine.app):
                        health = json.loads(engine.health_check().body)
                        self.assertTrue(health["analysis_pipeline_ready"])
                        self.assertEqual(health["model_version"], VERSION)

                        request = engine.PrepareCaptureRequest(
                            expected_size_bytes=CAPTURE.stat().st_size,
                            expected_sha256=CAPTURE_SHA256,
                            expected_model_version=VERSION,
                        )
                        batch = engine.prepare_capture_observations(
                            storage_key, request, authorization="Bearer " + TOKEN,
                        )
                        self.assertEqual(batch.total_observations, 2)
                        pcap_result = engine.classify_observations(
                            engine.ClassifyObservationsRequest(
                                observations=batch.observations,
                                expected_model_version=VERSION,
                            ),
                            authorization="Bearer " + TOKEN,
                        )

                        prepared = engine.analysis_preprocessor.prepare_from_csv(
                            CSV, expected_flow_count=2,
                        )
                        csv_observations = [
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
                            for metadata, row in zip(
                                prepared.observations,
                                prepared.features.to_dict(orient="records"),
                                strict=True,
                            )
                        ]
                        csv_result = engine.classify_observations(
                            engine.ClassifyObservationsRequest(
                                observations=csv_observations,
                                expected_model_version=VERSION,
                            ),
                            authorization="Bearer " + TOKEN,
                        )
                        self.assertEqual(
                            pcap_result.model_dump(mode="json", by_alias=True),
                            csv_result.model_dump(mode="json", by_alias=True),
                        )
                        self.assertTrue(pcap_result.complete)
                        self.assertEqual(pcap_result.normal_count, 1)
                        self.assertEqual(pcap_result.suspicious_count, 1)
                        self.assertEqual(
                            [prediction.observation_id for prediction in pcap_result.predictions],
                            ["flow-000000", "flow-000001"],
                        )

                asyncio.run(check())
