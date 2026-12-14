"""Measure CSV preparation and CatBoost classification for WIT-56.

The synthetic model option is a reproducible harness check, never a validated
intrusion detector. Supply a validated manifest to measure the selected model.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Sequence

import catboost
import pandas as pd
from catboost import CatBoostClassifier

from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelNotReadyError,
    ObservationInput,
)
from app.services.preprocessing import (
    FeatureSchemaContract,
    FlowPreprocessor,
    PreparedDataset,
    PreprocessingError,
)


SYNTHETIC_FEATURES = (
    "flow_duration",
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "flow_byts_s",
    "flow_pkts_s",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_synthetic_model(directory: Path) -> Path:
    """Create a tiny disposable model for checking the measurement harness."""
    frame = pd.DataFrame(
        [
            [1.0, 2, 1, 100, 5],
            [1.1, 3, 1, 120, 6],
            [0.9, 2, 1, 95, 4],
            [0.01, 50, 40, 9000, 100],
            [0.02, 55, 42, 9500, 110],
            [0.015, 52, 38, 9200, 105],
        ],
        columns=SYNTHETIC_FEATURES,
    )
    labels = ["BENIGN"] * 3 + ["MALICIOUS"] * 3
    model = CatBoostClassifier(
        iterations=60, depth=2, learning_rate=0.1, l2_leaf_reg=1,
        thread_count=1, verbose=False, random_seed=42,
        allow_writing_files=False,
    )
    model.fit(frame, labels)
    artifact = directory / "synthetic-benchmark.cbm"
    model.save_model(str(artifact))
    manifest = directory / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "model_version": "synthetic-benchmark-only",
                "algorithm": "CATBOOST",
                "artifact_path": artifact.name,
                "artifact_sha256": _sha256_file(artifact),
                "feature_schema": list(SYNTHETIC_FEATURES),
                "benign_labels": ["BENIGN"],
                "label_mapping": {},
                "decision_threshold": 0.5,
            }
        ),
        encoding="utf-8",
    )
    return manifest


def _preprocessor_from_manifest(manifest_path: Path, feature_columns: tuple[str, ...]) -> FlowPreprocessor:
    metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
    artifact_name = metadata.get("preprocessing_artifact_path")
    artifact_sha256 = metadata.get("preprocessing_sha256")
    if bool(artifact_name) != bool(artifact_sha256):
        raise ValueError("Manifest must provide both preprocessing artifact path and SHA-256.")
    contract = FeatureSchemaContract(
        schema_version=str(metadata.get("schema_version", metadata["model_version"])),
        feature_columns=feature_columns,
        non_finite_policy="IMPUTE_WITH_ARTIFACT" if artifact_name else "REJECT",
        preprocessing_version=str(metadata.get("preprocessing_version", "schema-contract-v1")),
    )
    if artifact_name:
        artifact = Path(artifact_name)
        if not artifact.is_absolute():
            artifact = manifest_path.parent / artifact
        return FlowPreprocessor.from_artifact_file(
            contract, artifact, expected_sha256=str(artifact_sha256)
        )
    return FlowPreprocessor(contract)


def _observations(prepared: PreparedDataset) -> list[ObservationInput]:
    rows = prepared.features.to_dict(orient="records")
    return [
        ObservationInput(
            observation_id=metadata.observation_id,
            flow_index=metadata.flow_index,
            features=features,
            source_ip=metadata.source_ip,
            destination_ip=metadata.destination_ip,
            source_port=metadata.source_port,
            destination_port=metadata.destination_port,
            protocol_number=metadata.protocol_number,
            flow_started_at=metadata.flow_started_at,
        )
        for metadata, features in zip(prepared.observations, rows, strict=True)
    ]


def _percentile_95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, (95 * len(ordered) + 99) // 100 - 1)]


def run_benchmark(
    csv_path: Path,
    manifest_path: Path,
    *,
    model_kind: str,
    expected_manifest_sha256: str,
    expected_model_version: str,
    warmups: int = 3,
    runs: int = 30,
) -> dict[str, object]:
    """Time the same full CSV preparation and prediction path on each run."""
    if warmups < 0 or runs < 1:
        raise ValueError("warmups must be non-negative and runs must be positive")

    predictor = CatBoostPredictor()
    manifest = predictor.load_from_manifest(
        manifest_path, trusted_dir=manifest_path.parent.resolve(),
        expected_model_version=expected_model_version,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    preprocessor = _preprocessor_from_manifest(manifest_path, manifest.feature_schema)
    csv_bytes = csv_path.stat().st_size
    csv_sha256 = _sha256_file(csv_path)
    samples: list[dict[str, float]] = []
    last_result = None

    for index in range(warmups + runs):
        started = time.perf_counter_ns()
        prepared = preprocessor.prepare_from_csv(csv_path)
        observations = _observations(prepared)
        prepared_at = time.perf_counter_ns()
        result = predictor.predict_observations(observations)
        finished = time.perf_counter_ns()
        if (
            not result.complete
            or result.total_observations != prepared.output_observation_count
            or result.total_observations != result.normal_count + result.suspicious_count
        ):
            raise ValueError("Incomplete or inconsistent classification; measurement discarded.")
        last_result = result
        if index >= warmups:
            samples.append(
                {
                    "preparation": round((prepared_at - started) / 1_000_000, 3),
                    "classification": round((finished - prepared_at) / 1_000_000, 3),
                    "total": round((finished - started) / 1_000_000, 3),
                }
            )

    assert last_result is not None
    totals = [sample["total"] for sample in samples]
    return {
        "scope": "engine_csv_preparation_and_classification_in_process",
        "model_kind": model_kind,
        "model_version": manifest.model_version,
        "input": {
            "file": csv_path.name,
            "bytes": csv_bytes,
            "sha256": csv_sha256,
            "observations": last_result.total_observations,
        },
        "results": {
            "normal": last_result.normal_count,
            "suspicious": last_result.suspicious_count,
        },
        "environment": {
            "python": platform.python_version(),
            "architecture": platform.machine(),
            "catboost": catboost.__version__,
            "pandas": pd.__version__,
        },
        "timings_ms": {
            "warmups": warmups,
            "runs": runs,
            "samples": samples,
            "median_total": round(statistics.median(totals), 3),
            "p95_total": round(_percentile_95(totals), 3),
            "median_preparation": round(statistics.median(s["preparation"] for s in samples), 3),
            "median_classification": round(statistics.median(s["classification"] for s in samples), 3),
        },
        "excluded": [
            "model training and loading",
            "PCAP extraction",
            "HTTP and container networking",
            "Spring Boot processing and PostgreSQL persistence",
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure WITNESS CSV detection stages (WIT-56)")
    parser.add_argument("--csv", required=True, type=Path, help="Reference flow CSV")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--manifest", type=Path, help="Versioned model manifest")
    source.add_argument(
        "--synthetic-model", action="store_true",
        help="Train a disposable test-only model outside the timed region",
    )
    parser.add_argument("--warmups", type=int, default=3)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--expected-manifest-sha256", help="Independently approved manifest digest")
    parser.add_argument("--expected-model-version", help="Independently approved model version")
    args = parser.parse_args(argv)

    if args.synthetic_model:
        with tempfile.TemporaryDirectory(prefix="witness_benchmark_") as directory:
            manifest_path = create_synthetic_model(Path(directory))
            report = run_benchmark(
                args.csv, manifest_path, model_kind="synthetic_test_only",
                expected_manifest_sha256=_sha256_file(manifest_path),
                expected_model_version="synthetic-benchmark-only",
                warmups=args.warmups, runs=args.runs,
            )
    else:
        if not args.expected_manifest_sha256 or not args.expected_model_version:
            parser.error("--manifest requires --expected-manifest-sha256 and --expected-model-version")
        report = run_benchmark(
            args.csv, args.manifest, model_kind="provided_manifest",
            expected_manifest_sha256=args.expected_manifest_sha256,
            expected_model_version=args.expected_model_version,
            warmups=args.warmups, runs=args.runs,
        )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, PreprocessingError, ClassificationError, ModelNotReadyError) as error:
        print(f"Benchmark failed: {error}", file=sys.stderr)
        raise SystemExit(2) from error
