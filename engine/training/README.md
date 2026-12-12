# WIT-46 (T12) — Reproducible Model Training & Evaluation Scaffold

> **Status: BLOCKED (Pending WIT-45 & Collective WIT-44 Team Approval)**
>
> This directory provides a **reproducible training and evaluation scaffold** only.
> No production model has been trained, evaluated, or versioned because:
> 1. **WIT-44 (T10)** model/dataset/schema decisions are pending collective team validation.
> 2. **WIT-45 (T11)** prepared dataset artifacts (assigned to another teammate) are not yet available.

## Files

- `config.yaml`: Template configuration marked `BLOCKED_PENDING_WIT_44_AND_WIT_45` with explicit `null` dataset placeholders (no invented paths or unvalidated schema).
- `train.py`: Deterministic CatBoost training pipeline supporting group-aware leakage-free splits, train-only preprocessing fit (`SimpleImputer`), artifact & preprocessing SHA-256 export, and manifest generation aligned with `model_versions`.
- `evaluate.py`: Computes confusion-matrix counts (`true_positive`, `true_negative`, `false_positive`, `false_negative`), `roc_auc`, `pr_auc`, per-class precision/recall/F1, false-positive rate per 1,000 benign flows, and exports a `model_evaluations`-aligned JSON report with documented limitations.

## What Remains Blocked

- Binding the approved dataset path, dataset version, and provenance checksums from **WIT-45**.
- Confirming the approved feature list (e.g. `dst_port`/`protocol`/`cwr_flag_count` policy) and binary vs. multi-class target taxonomy from **WIT-44**.
- Running actual training, threshold calibration on the validation fold, test-set evaluation, and cross-dataset generalization benchmarking.
- Versioning the validated `.cbm` model artifact and registering `model_versions` + `model_evaluations` records.
