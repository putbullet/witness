"""Generate reviewed XAI provisioning artifacts for WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.

Builds inside the approved artifact directory (without modifying the frozen
model binary, preprocessor, or manifest):
1. ``xai_feature_catalog.json``: 58 model features in exact schema order with
   WIT-58 normalized wire units (microsecond, packet, byte, byte_per_second,
   packet_per_second, byte_squared, dimensionless).
2. ``xai_lime_reference.csv``: stratified sample strictly from the leakage-free
   training split (never validation or test splits), transformed through the
   approved v1.2.0 preprocessor.
3. ``xai_explanation_profiles.json``: WIT-67/WIT-58 model explanation profile
   matching PostgreSQL registry metadata and runtime provenance digests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import uuid

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_ROOT = REPO_ROOT / "engine"
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.predictor import CatBoostPredictor
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor
from app.services.schemas import (
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    WITNESS_CAUSAL_WINDOW_FEATURES,
    WITNESS_STRUCTURAL_SCAN_FEATURES,
    WITNESS_TCP_TRANSPORT_FEATURES,
)
from training.evaluate_wit48_reliability import load_clean_corpus_splits

APPROVED_VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
DEFAULT_ARTIFACT_DIR = ENGINE_ROOT / "training" / "artifacts" / APPROVED_VERSION
DEFAULT_PIPELINE_REVISION = "c674884750ab03e98ebf40628da63647322e36e0"
LIME_REFERENCE_ID = "witness-v1-2-0-train-stratified-300"
LIME_SAMPLE_PER_CLASS = 150

# Exact WIT-58 wire unit mapping (aligned with docs/api/xai/v1/README.md and frontend glossary).
WIRE_UNITS: dict[str, str] = {
    "Flow Duration": "microsecond",
    "Total Fwd Packet": "packet",
    "Total Bwd packets": "packet",
    "Total Length of Fwd Packet": "byte",
    "Total Length of Bwd Packet": "byte",
    "Fwd Packet Length Max": "byte",
    "Fwd Packet Length Min": "byte",
    "Fwd Packet Length Mean": "byte",
    "Fwd Packet Length Std": "byte",
    "Bwd Packet Length Max": "byte",
    "Bwd Packet Length Min": "byte",
    "Bwd Packet Length Mean": "byte",
    "Bwd Packet Length Std": "byte",
    "Flow Bytes/s": "byte_per_second",
    "Flow Packets/s": "packet_per_second",
    "Flow IAT Mean": "microsecond",
    "Flow IAT Std": "microsecond",
    "Flow IAT Max": "microsecond",
    "Flow IAT Min": "microsecond",
    "Fwd IAT Total": "microsecond",
    "Fwd IAT Mean": "microsecond",
    "Fwd IAT Std": "microsecond",
    "Fwd IAT Max": "microsecond",
    "Fwd IAT Min": "microsecond",
    "Bwd IAT Total": "microsecond",
    "Bwd IAT Mean": "microsecond",
    "Bwd IAT Std": "microsecond",
    "Bwd IAT Max": "microsecond",
    "Bwd IAT Min": "microsecond",
    "Fwd Packets/s": "packet_per_second",
    "Bwd Packets/s": "packet_per_second",
    "Packet Length Min": "byte",
    "Packet Length Max": "byte",
    "Packet Length Mean": "byte",
    "Packet Length Std": "byte",
    "Packet Length Variance": "byte_squared",
    "Down/Up Ratio": "dimensionless",
    "Average Packet Size": "byte",
    "Fwd Segment Size Avg": "byte",
    "Bwd Segment Size Avg": "byte",
    "Fwd Act Data Pkts": "packet",
    "Active Mean": "microsecond",
    "Active Std": "microsecond",
    "Active Max": "microsecond",
    "Active Min": "microsecond",
    "Idle Mean": "microsecond",
    "Idle Std": "microsecond",
    "Idle Max": "microsecond",
    "Idle Min": "microsecond",
    "is_single_packet": "dimensionless",
    "has_bwd_response": "dimensionless",
    "bwd_fwd_pkt_ratio": "dimensionless",
    "zero_payload_flow": "dimensionless",
    "is_tcp": "dimensionless",
    "tcp_syn_only": "dimensionless",
    "tcp_has_rst": "dimensionless",
    "tcp_has_fin": "dimensionless",
    "tcp_syn_ack_ratio": "dimensionless",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_feature_schema_contract(artifact_dir: Path) -> tuple[CatBoostPredictor, FeatureSchemaContract, bytes]:
    manifest_path = artifact_dir / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = sha256_bytes(manifest_bytes)
    manifest_raw = json.loads(manifest_bytes.decode("utf-8"))

    predictor = CatBoostPredictor()
    manifest = predictor.load_from_manifest(
        manifest_path,
        trusted_dir=artifact_dir,
        expected_model_version=str(manifest_raw["model_version"]),
        expected_manifest_sha256=manifest_sha256,
    )
    manifest_feature_set = set(manifest.feature_schema)
    ordered_v1_2_known = (
        CIC_UNSW_NB15_FEATURE_COLUMNS
        + WITNESS_STRUCTURAL_SCAN_FEATURES
        + WITNESS_TCP_TRANSPORT_FEATURES
        + WITNESS_CAUSAL_WINDOW_FEATURES
    )
    excluded_columns = tuple(
        col for col in ordered_v1_2_known if col not in manifest_feature_set
    )
    contract = FeatureSchemaContract(
        schema_version=manifest.feature_schema_version or manifest.model_version,
        feature_columns=manifest.feature_schema,
        excluded_columns=excluded_columns,
        strict_column_order=bool(manifest.feature_schema_version),
        non_finite_policy="IMPUTE_WITH_ARTIFACT" if manifest.preprocessing_artifact_path else "REJECT",
        preprocessing_version=manifest.preprocessing_version or "schema-contract-v1",
    )
    return predictor, contract, manifest_bytes


def build_xai_catalog(artifact_dir: Path, feature_schema: tuple[str, ...]) -> tuple[list[dict[str, str]], str]:
    raw_catalog_path = artifact_dir / "feature_catalog.json"
    raw_entries = {item["name"]: item for item in json.loads(raw_catalog_path.read_text(encoding="utf-8"))}

    catalog: list[dict[str, str]] = []
    for name in feature_schema:
        if name not in WIRE_UNITS:
            raise KeyError(f"Missing WIT-58 wire unit for feature: {name}")
        raw_entry = raw_entries.get(name, {})
        catalog.append(
            {
                "name": name,
                "unit": WIRE_UNITS[name],
                "dtype": str(raw_entry.get("dtype", "float64")),
                "group": str(raw_entry.get("group", "witness_v1_2")),
                "definition": str(raw_entry.get("definition", name)),
            }
        )

    out_path = artifact_dir / "xai_feature_catalog.json"
    encoded = (json.dumps(catalog, indent=2) + "\n").encode("utf-8")
    out_path.write_bytes(encoded)
    return catalog, sha256_bytes(encoded)


def build_lime_reference(
    artifact_dir: Path,
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
    corpus_path: Path | None,
) -> tuple[Path, str, int]:
    manifest = predictor.manifest
    assert manifest is not None
    assert manifest.preprocessing_artifact_path is not None

    out_path = artifact_dir / "xai_lime_reference.csv"
    if corpus_path is None:
        if not out_path.is_file():
            raise FileNotFoundError(
                f"Corpus CSV is required to create {out_path}; pass --corpus."
            )
        frame = pd.read_csv(out_path, float_precision="round_trip")
        return out_path, sha256_bytes(out_path.read_bytes()), len(frame)
    if not corpus_path.is_file():
        raise FileNotFoundError(f"Corpus CSV not found at {corpus_path}.")

    preprocessor = FlowPreprocessor.from_artifact_file(
        contract,
        manifest.preprocessing_artifact_path,
        expected_sha256=manifest.preprocessing_sha256,
    )
    splits = load_clean_corpus_splits(corpus_path, manifest.feature_schema)
    train_df = splits[0]
    benign = train_df[train_df["Label"] == "BENIGN"].sample(
        n=LIME_SAMPLE_PER_CLASS, random_state=42
    )
    attack = train_df[train_df["Label"] == "ATTACK"].sample(
        n=LIME_SAMPLE_PER_CLASS, random_state=42
    )
    sampled = pd.concat([benign, attack], ignore_index=True)
    sampled = sampled.sample(frac=1.0, random_state=42).reset_index(drop=True)
    prepared = preprocessor.prepare_dataframe(sampled[list(manifest.feature_schema)]).features
    prepared = prepared[list(manifest.feature_schema)]
    csv_bytes = prepared.to_csv(index=False, lineterminator="\n").encode("utf-8")
    out_path.write_bytes(csv_bytes)
    return out_path, sha256_bytes(csv_bytes), len(prepared)


def build_profiles(
    artifact_dir: Path,
    predictor: CatBoostPredictor,
    contract: FeatureSchemaContract,
    manifest_bytes: bytes,
    catalog: list[dict[str, str]],
    catalog_sha256: str,
    ref_sha256: str,
    ref_row_count: int,
    pipeline_revision: str,
) -> tuple[Path, str]:
    manifest = predictor.manifest
    model = predictor.model
    assert manifest is not None and model is not None

    model_uuid = str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"witness:model:{manifest.model_version}:{manifest.artifact_sha256}")
    )
    manifest_raw = json.loads(manifest_bytes.decode("utf-8"))
    calibration_metrics = manifest_raw.get("calibration_metrics")
    calibration_method = (
        manifest.calibration_method
        or (calibration_metrics.get("method") if isinstance(calibration_metrics, dict) else None)
        or "none"
    )
    # Match scripts/register_model.py extractor_config representation exactly.
    extractor_config = {
        "profile": "witness_v1_2",
        "timing_units": "microseconds",
        "packet_length": "l4_payload_bytes",
        "header_length": "l4_transport_bytes",
        "target_mode": manifest.target_mode,
        "feature_schema_version": manifest.feature_schema_version,
        "calibration_method": calibration_method,
    }
    profile = {
        "modelVersionId": model_uuid,
        "modelVersion": manifest.model_version,
        "featureSchemaVersion": contract.schema_version,
        "extractorConfig": extractor_config,
        "decisionThreshold": manifest.decision_threshold,
        "classes": [str(c) for c in model.classes_],
        "features": [{"name": item["name"], "unit": item["unit"]} for item in catalog],
        "provenance": {
            "manifestSha256": sha256_bytes(manifest_bytes),
            "artifactSha256": manifest.artifact_sha256,
            "preprocessingSha256": manifest.preprocessing_sha256,
            "preprocessingVersion": contract.preprocessing_version,
            "extractorName": manifest.extractor_name,
            "extractorVersion": manifest.extractor_version,
            "featureSchemaSha256": contract.contract_sha256(),
            "featureCatalogSha256": catalog_sha256,
            "pipelineRevision": pipeline_revision,
        },
        "references": [
            {
                "id": LIME_REFERENCE_ID,
                "sha256": ref_sha256,
                "rowCount": ref_row_count,
                "selection": (
                    f"Stratified {LIME_SAMPLE_PER_CLASS} BENIGN + {LIME_SAMPLE_PER_CLASS} ATTACK rows "
                    "from leakage-free v1.2.0 training split (seed=42); zero test overlap"
                ),
            }
        ],
    }
    out_path = artifact_dir / "xai_explanation_profiles.json"
    encoded = (json.dumps({"models": [profile]}, indent=2) + "\n").encode("utf-8")
    out_path.write_bytes(encoded)
    return out_path, sha256_bytes(encoded)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build WITNESS v1.2.0 XAI provisioning files.")
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument(
        "--corpus",
        type=Path,
        help="Leakage-free training corpus CSV; existing LIME reference is reused if omitted.",
    )
    parser.add_argument("--pipeline-revision", default=DEFAULT_PIPELINE_REVISION)
    args = parser.parse_args()

    predictor, contract, manifest_bytes = build_feature_schema_contract(args.artifact_dir)
    catalog, catalog_sha256 = build_xai_catalog(args.artifact_dir, predictor.manifest.feature_schema)
    ref_path, ref_sha256, ref_rows = build_lime_reference(
        args.artifact_dir, predictor, contract, args.corpus
    )
    profiles_path, profiles_sha256 = build_profiles(
        args.artifact_dir,
        predictor,
        contract,
        manifest_bytes,
        catalog,
        catalog_sha256,
        ref_sha256,
        ref_rows,
        args.pipeline_revision,
    )
    print(json.dumps({
        "catalogPath": f"/models/{APPROVED_VERSION}/xai_feature_catalog.json",
        "catalogSha256": catalog_sha256,
        "limeReferenceId": LIME_REFERENCE_ID,
        "limeReferencePath": f"/models/{APPROVED_VERSION}/{ref_path.name}",
        "limeReferenceSha256": ref_sha256,
        "limeReferenceRows": ref_rows,
        "profilesPath": f"/models/{APPROVED_VERSION}/{profiles_path.name}",
        "profilesSha256": profiles_sha256,
        "pipelineRevision": args.pipeline_revision,
        "featureSchemaSha256": contract.contract_sha256(),
    }, indent=2))


if __name__ == "__main__":
    main()
