# WIT-46 (T12) — Reproducible Model Training & Evaluation Scaffold

Current integration uses the already approved, committed CatBoost v1.2.0 bundle;
see [the integrated validation report](../../docs/testing/final-integrated-validation-2026-12-19.md).
The scaffold status below records the earlier training guard and historical
prerequisites, not the current artifact inventory. No retraining is needed here.

## Historical scaffold status

> **Status: BLOCKED (Pending WIT-45 & Collective WIT-44 Team Approval)**
>
> This directory provides a **reproducible training, sampling, and evaluation scaffold** only.
> No production model has been trained, evaluated, or versioned because:
> 1. **WIT-44 (T10)** model/dataset/schema/extractor decisions are pending collective team validation.
> 2. **WIT-45 (T11)** formal dataset & experimental protocol validation (assigned to Yassine) is not yet complete.

## Files

- `config.yaml`: Template configuration marked `BLOCKED_PENDING_WIT_44_AND_WIT_45` with explicit `null` dataset placeholders (never bypassed).
- `train.py`: Deterministic CatBoost training pipeline supporting:
  - Unified CSV or split `Data.csv` + `Label.csv` + `Readme.txt` label mapping with strict row-count alignment checks.
  - Leakage-free splitting (`group_column` or `feature_hash_group` so identical duplicate feature rows never cross train/val/test partitions).
  - Train-only preprocessing fit (`SimpleImputer`), binary (`BENIGN` / `ATTACK`) or multiclass target modes, artifact & preprocessing SHA-256 export, and `manifest.json` generation.
  - Strict execution guard refusing to run unless `status == "READY_FOR_TRAINING"`.
- `evaluate.py`: Computes confusion-matrix counts (`true_positive`, `true_negative`, `false_positive`, `false_negative`), `roc_auc`, `pr_auc`, per-class precision/recall/F1, false-positive rate per 1,000 benign flows, and exports a `model_evaluations`-aligned JSON report with documented limitations.
- `sample.py`: Generates deterministic stratified local samples (`dataset/CIC-UNSW-NB15/samples/`) for development and smoke tests only (excluded from Git and never used to claim final model performance).

## What Remains Blocked

- Yassine's formal **WIT-45** validation of `CIC-UNSW-NB15`, duplicate-handling policy, and splitting protocol.
- Collective **WIT-44** approval of extractor parity (Java CICFlowMeter vs. Python `cicflowmeter==0.5.0`) and binary vs. multiclass target taxonomy.
- Running official training, validation-fold threshold calibration, test-set evaluation, and registering `model_versions` + `model_evaluations` records.

## Deploying an approved artifact

After independent evaluation and approval, place the complete version directory
under `engine/training/artifacts/<version>/` (or another host directory set by
`WITNESS_MODEL_HOST_DIR`). Its existing WIT-46 `manifest.json` must contain
`model_version`, `algorithm: CATBOOST`, a sibling `.cbm` `artifact_path`,
`artifact_sha256`, ordered `feature_schema`, `benign_labels`, `label_mapping`,
and a finite `decision_threshold` in `[0, 1]`. WIT-46 also exports extractor,
target mode and preprocessing metadata, a hashed `.joblib` file, and
`evaluation_report.json`. Keep these files outside Git.

From the repository root, after reviewing the evaluation and recording the
approved version, calculate the manifest digest from its exact bytes:

```sh
sha256sum engine/training/artifacts/<version>/manifest.json
```

Set these values in `.env` (replace the example values with approved ones):

```dotenv
WITNESS_MODEL_HOST_DIR=./engine/training/artifacts
WITNESS_MODEL_MANIFEST_PATH=/models/<version>/manifest.json
WITNESS_EXPECTED_MODEL_VERSION=<version>
WITNESS_EXPECTED_MANIFEST_SHA256=<64-character-sha256-from-sha256sum>
```

Run `docker compose -f compose.yml config`, then
`docker compose -f compose.yml up -d --build engine`. Compose mounts the host
directory at `/models:ro,z`; `z` supports Fedora SELinux shared labeling.
Ensure directories are searchable and files readable by UID 10001. The mount
is read-only inside the container. Inspect `docker compose logs engine` and
`GET /health` for `model_ready` and `model_version`. A verified model does not
mean the PCAP analysis pipeline is ready.

To replace a model, stage a new immutable version directory, review its
evaluation, calculate its manifest digest, update the three approval values,
and recreate the engine. If any check fails, engine startup aborts with a
specific code (`MODEL_MANIFEST_MISSING`, `MODEL_MANIFEST_UNTRUSTED`,
`MODEL_MANIFEST_INVALID`, `MODEL_ARTIFACT_MISSING`, `ARTIFACT_INTEGRITY_ERROR`,
`MODEL_VERSION_MISMATCH`, `SCHEMA_MISMATCH`, `MODEL_COMPATIBILITY_ERROR`, or
`MODEL_LOAD_FAILED`). Check file permissions, SHA-256 values, dependency and
feature versions, and the training export. Do not edit an approved artifact in
place. Leaving the approval values empty intentionally runs capture endpoints
without classification readiness.
