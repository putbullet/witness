"""Register a trained and evaluated WIT-46 model version into WITNESS PostgreSQL."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid


def _sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_registration_sql(version_dir: Path) -> tuple[str, dict[str, str]]:
    manifest_path = version_dir / "manifest.json"
    eval_path = version_dir / "evaluation_report.json"
    if not manifest_path.is_file() or not eval_path.is_file():
        raise FileNotFoundError(f"Expected manifest.json and evaluation_report.json inside {version_dir}")

    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    report = json.loads(eval_path.read_text(encoding="utf-8"))

    version = str(manifest["model_version"])
    algorithm = str(manifest["algorithm"])
    artifact_key = f"{version}/{manifest['artifact_path']}"
    artifact_sha256 = str(manifest["artifact_sha256"])
    extractor_name = str(manifest.get("extractor_name") or "cicflowmeter")
    extractor_version = str(manifest.get("extractor_version") or "0.5.0")
    preprocessing_version = str(manifest.get("preprocessing_version") or "median-imputer-v1")
    preprocessing_sha256 = str(manifest["preprocessing_sha256"])
    training_dataset = str(manifest["training_dataset"])
    training_dataset_version = str(manifest["training_dataset_version"])
    decision_threshold = float(manifest["decision_threshold"])

    extractor_config = {
        "profile": ("witness_v1_2" if manifest.get("feature_schema_version") else "cic_unsw_nb15"),
        "timing_units": "microseconds",
        "packet_length": "l4_payload_bytes",
        "header_length": "l4_transport_bytes",
        "target_mode": manifest.get("target_mode", "multiclass"),
        "feature_schema_version": manifest.get("feature_schema_version"),
        "calibration_method": manifest.get("calibration_method", "none"),
    }
    feature_schema = {
        "fields": list(manifest["feature_schema"]),
        "benign_labels": list(manifest["benign_labels"]),
        "label_mapping": dict(manifest.get("label_mapping", {})),
    }

    model_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"witness:model:{version}:{artifact_sha256}"))
    eval_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"witness:eval:{version}:{report['evaluated_at']}"))

    roc_auc_sql = "NULL" if report.get("roc_auc") is None else repr(float(report["roc_auc"]))
    pr_auc_sql = "NULL" if report.get("pr_auc") is None else repr(float(report["pr_auc"]))

    sql = f"""BEGIN;
UPDATE model_versions SET active = false WHERE active = true AND version <> {_sql_literal(version)};

INSERT INTO model_versions (
    id, version, algorithm, artifact_key, artifact_sha256,
    extractor_name, extractor_version, extractor_config, feature_schema,
    preprocessing_version, preprocessing_sha256,
    training_dataset, training_dataset_version,
    decision_threshold, active, created_at
) VALUES (
    {_sql_literal(model_uuid)}::uuid,
    {_sql_literal(version)},
    {_sql_literal(algorithm)},
    {_sql_literal(artifact_key)},
    {_sql_literal(artifact_sha256)},
    {_sql_literal(extractor_name)},
    {_sql_literal(extractor_version)},
    {_sql_literal(json.dumps(extractor_config))}::jsonb,
    {_sql_literal(json.dumps(feature_schema))}::jsonb,
    {_sql_literal(preprocessing_version)},
    {_sql_literal(preprocessing_sha256)},
    {_sql_literal(training_dataset)},
    {_sql_literal(training_dataset_version)},
    {decision_threshold},
    true,
    NOW()
)
ON CONFLICT (version) DO UPDATE SET
    algorithm = EXCLUDED.algorithm,
    artifact_key = EXCLUDED.artifact_key,
    artifact_sha256 = EXCLUDED.artifact_sha256,
    extractor_name = EXCLUDED.extractor_name,
    extractor_version = EXCLUDED.extractor_version,
    extractor_config = EXCLUDED.extractor_config,
    feature_schema = EXCLUDED.feature_schema,
    preprocessing_version = EXCLUDED.preprocessing_version,
    preprocessing_sha256 = EXCLUDED.preprocessing_sha256,
    training_dataset = EXCLUDED.training_dataset,
    training_dataset_version = EXCLUDED.training_dataset_version,
    decision_threshold = EXCLUDED.decision_threshold,
    active = true;

DELETE FROM model_evaluations
WHERE model_version_id = (SELECT id FROM model_versions WHERE version = {_sql_literal(version)});

INSERT INTO model_evaluations (
    id, model_version_id, dataset_name, dataset_version, split_strategy,
    protocol, decision_threshold,
    true_positive, true_negative, false_positive, false_negative,
    roc_auc, pr_auc, evaluated_at
) VALUES (
    {_sql_literal(eval_uuid)}::uuid,
    (SELECT id FROM model_versions WHERE version = {_sql_literal(version)}),
    {_sql_literal(str(report['dataset_name']))},
    {_sql_literal(str(report['dataset_version']))},
    {_sql_literal(str(report['split_strategy']))},
    {_sql_literal(json.dumps(report.get('protocol', {})))}::jsonb,
    {float(report['decision_threshold'])},
    {int(report['true_positive'])},
    {int(report['true_negative'])},
    {int(report['false_positive'])},
    {int(report['false_negative'])},
    {roc_auc_sql},
    {pr_auc_sql},
    {_sql_literal(str(report['evaluated_at']))}::timestamptz
);
COMMIT;
"""
    env_summary = {
        "WITNESS_MODEL_MANIFEST_PATH": f"/models/{version}/manifest.json",
        "WITNESS_EXPECTED_MODEL_VERSION": version,
        "WITNESS_EXPECTED_MANIFEST_SHA256": manifest_sha256,
    }
    return sql, env_summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Register an evaluated WIT-46 model into PostgreSQL.")
    parser.add_argument("--version-dir", type=Path, required=True, help="Path to versioned artifact directory.")
    parser.add_argument("--apply-docker", action="store_true", help="Execute SQL inside running Compose db container.")
    parser.add_argument("--db-name", default="witness")
    parser.add_argument("--db-user", default="witness")
    args = parser.parse_args(argv)

    sql, env_summary = build_registration_sql(args.version_dir)
    if args.apply_docker:
        completed = subprocess.run(
            ["docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-U", args.db_user, "-d", args.db_name],
            input=sql,
            text=True,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            sys.stderr.write(completed.stderr or completed.stdout)
            return completed.returncode
        print(completed.stdout)
    else:
        print(sql)

    print(json.dumps(env_summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
