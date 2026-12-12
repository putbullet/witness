# WIT-46 (T12) — Reproducible Model Training & Evaluation Scaffold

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
