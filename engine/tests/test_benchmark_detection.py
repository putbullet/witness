"""Checks that the WIT-56 benchmark reports a real, complete CSV run."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import joblib
import pandas as pd
from sklearn.impute import SimpleImputer

from app.services.preprocessing import PreprocessingError
from benchmarks.benchmark_detection import (
    SYNTHETIC_FEATURES,
    create_synthetic_model,
    run_benchmark,
)


FIXTURES = Path(__file__).resolve().parent / "fixtures"


class DetectionBenchmarkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.manifest = create_synthetic_model(self.directory)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def approval(self) -> dict[str, str]:
        return {
            "expected_manifest_sha256": hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            "expected_model_version": "synthetic-benchmark-only",
        }

    def test_reports_file_size_observation_count_and_real_timing_samples(self) -> None:
        csv_path = FIXTURES / "synthetic_flows_valid.csv"
        report = run_benchmark(
            csv_path, self.manifest, model_kind="synthetic_test_only", warmups=1, runs=3,
            **self.approval(),
        )

        self.assertEqual(report["input"]["bytes"], csv_path.stat().st_size)
        self.assertEqual(report["input"]["observations"], 3)
        self.assertEqual(report["input"]["sha256"], hashlib.sha256(csv_path.read_bytes()).hexdigest())
        self.assertEqual(report["results"]["normal"] + report["results"]["suspicious"], 3)
        self.assertEqual(len(report["timings_ms"]["samples"]), 3)
        self.assertGreater(report["timings_ms"]["median_total"], 0)
        self.assertGreaterEqual(report["timings_ms"]["p95_total"], report["timings_ms"]["median_total"])

    def test_rejects_invalid_csv_without_reporting_a_successful_measurement(self) -> None:
        with self.assertRaises(PreprocessingError) as error:
            run_benchmark(
                FIXTURES / "synthetic_flows_incompatible_columns.csv",
                self.manifest,
                model_kind="synthetic_test_only",
                **self.approval(),
                warmups=0,
                runs=1,
            )
        self.assertEqual(error.exception.code, "SCHEMA_MISSING_COLUMNS")

    def test_uses_verified_fitted_preprocessor_when_manifest_requires_it(self) -> None:
        frame = pd.read_csv(FIXTURES / "synthetic_flows_valid.csv")
        imputer = SimpleImputer(strategy="median").fit(frame[list(SYNTHETIC_FEATURES)])
        artifact = self.directory / "preprocessor.joblib"
        joblib.dump(imputer, artifact)
        metadata = json.loads(self.manifest.read_text(encoding="utf-8"))
        metadata.update(
            {
                "preprocessing_artifact_path": artifact.name,
                "preprocessing_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "preprocessing_version": "median-imputer-v1",
            }
        )
        self.manifest.write_text(json.dumps(metadata), encoding="utf-8")

        report = run_benchmark(
            FIXTURES / "synthetic_flows_missing_values.csv",
            self.manifest,
            model_kind="synthetic_test_only",
            **self.approval(),
            warmups=0,
            runs=1,
        )
        self.assertEqual(report["input"]["observations"], 3)


if __name__ == "__main__":
    unittest.main()
