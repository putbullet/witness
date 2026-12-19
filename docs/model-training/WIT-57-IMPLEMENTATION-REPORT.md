# WIT-57 (T23) — Finalize CatBoost Training & Prepare XAI Reference Fixtures: Implementation Report

**Date:** 2026-12-19  
**Branch:** `feature/WIT-57-catboost-training-xai-fixtures` (based on `main` at `f90fbd0`)  
**Scope Boundary:** Strictly limited to WIT-57 verification, train–serve compatibility auditing, XAI reference fixture delivery, reference pipeline verification, and documentation. **No functionality from `WIT-15`, `WIT-18`, `WIT-48`, frontend views, or Spring Boot explanation endpoints was implemented.**

---

## 1. Initial State Audit (Artifacts & Training Pipeline)

### Model Artifacts Found
- **Tracked on `main` (`PR #41`, `PR #42`):** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` under `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/`:
  - Model binary: `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm` (`457,104` bytes, SHA-256 `12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221`)
  - Preprocessor artifact: `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0-preprocessor.joblib` (`2,247` bytes, `median-imputer-v1`, SHA-256 `29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a`)
  - Manifest: `manifest.json` (Windows CRLF checkout SHA-256 `84890e2b9843fb191c9a9f3101008babea4a1953bc32e420c13499183cc5b677`; Linux/Git canonical LF SHA-256 `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b`)
  - Feature catalog & schema: `feature_catalog.json` (`witness-scan-no-win-58-v1`, `58` strictly ordered features)
  - Evaluation reports: `evaluation_report.json`, `validation_report.json`, `metrics.json`, `classification_report.json`, `confusion_matrix.csv`, `training_config.json`
- **Local untracked earlier baselines (excluded by `.gitignore`, preserved intact):** `v1.0.0` (`3,473,752` B, multiclass 76-col CSV) and `v1.1.0` (`506,160` B, binary 53-col CSV). Neither is used in production.

### Artifact Readiness Distinction (Important)
1. **Exists & loads safely via WIT-55 checks:** **Yes** — verified in this session via `CatBoostPredictor.load_from_manifest(...)` and live `uvicorn` HTTP `/health` (`model_ready: true`, `analysis_pipeline_ready: true`).
2. **Evaluated:** **Yes** — internal scenario-disjoint held-out test (`28,823` flows), validation (`40,338` flows), and independent 20-capture external validation campaign (`353,824` flow-labelled flows in `WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md`).
3. **Training vs. reuse decision:** **Reused `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`** rather than retraining. `engine/training/config.yaml` intentionally remains at `status: BLOCKED_PENDING_WIT_44_AND_WIT_45` (guard untouched), and `witness_v1_2_config.json` (`READY_FOR_TRAINING`) produced the committed `v1.2.0` artifact which resolves the single-packet SYN scan, zero-duration rate, Subflow mismatch, LAN discovery FP, and SHAP binary polarity issues.
4. **Formal collective team / OB live DB check status:** `.env` locally pins `v1.2.0` (`WITNESS_MODEL_*`), and AA previously verified Compose/PostgreSQL persistence on `2026-12-18` (`docs/testing/wit-14-persistence-validation.md`, `docs/testing/wit-47-pipeline-integration.md`), **but** Docker Desktop is currently stopped on this workstation so live `witness-db-1` PostgreSQL consistency could not be queried in *this* session and still warrants team/OB sign-off alongside CI.

---

## 2. XAI Reference Fixtures Delivered (Phase D)

Created under `engine/tests/fixtures/xai/` for immediate use by **SE (Soulaimane)**, **OB (Othmane)**, **YM (Yassine)**, and **AA (Amine)** in `WIT-15`, `WIT-18`, and `WIT-48`:

- `engine/tests/fixtures/xai/README.md` — full schema, units, non-production boundary, and Python usage snippets.
- `engine/tests/fixtures/xai/manifest.json` — fixture metadata, feature list (`witness-scan-no-win-58-v1`), target model reference, canonical SHA-256 checksums, and explicit `"provenance": "SYNTHETIC_FIXTURE_ONLY"`, `"is_production_model_data": false`.
- **Normal reference fixtures (`normal/`):**
  - `xai-normal-dns-01` (`normal/xai-normal-dns-01.json`) — synthetic 2-packet UDP DNS flow (`192.0.2.10:54000 -> 192.0.2.53:53`).
  - `xai-normal-https-02` (`normal/xai-normal-https-02.json`) — synthetic 11-packet TCP TLS/HTTPS handshake & teardown (`192.0.2.20:51200 -> 198.51.100.40:443`).
- **Suspicious reference fixtures (`suspicious/`):**
  - `xai-suspicious-syn-scan-01` (`suspicious/xai-suspicious-syn-scan-01.json`) — synthetic single-packet unanswered TCP SYN scan (`198.51.100.99:58777 -> 203.0.113.10:22`).
  - `xai-suspicious-rst-probe-02` (`suspicious/xai-suspicious-rst-probe-02.json`) — synthetic multi-packet TCP SYN probe terminated by `RST+ACK` (`198.51.100.77:49100 -> 203.0.113.44:8080`).
- **Balanced LIME/SHAP background matrix:** `engine/tests/fixtures/xai/background_reference.csv` (`8` rows: `4 BENIGN`, `4 MALICIOUS`, exact `58`-feature `witness-scan-no-win-58-v1` columns + metadata).
- **Automated validation (`engine/tests/test_xai_fixtures.py`):** Verified all `3` test cases (`OK`), confirming checksums, ID uniqueness, strict 58-column order/types, `FlowPreprocessor` + `ShapTreeExplainerService` additivity using an isolated synthetic fixture test model, and schema/label alignment against `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`.

---

## 3. Reused Model Evaluation Summary (`v1.2.0`)

Values directly verified in `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/evaluation_report.json` and `validation_report.json` (`dataset_version: "1.2.0"`, `seed: 30`, `split_strategy: "group_shuffle_split(group_id)"`, `decision_threshold: 0.54`, `calibration_method: "none"`):

| Partition | Rows (`ATTACK` / `BENIGN`) | Accuracy | Precision | Recall | F1 | Macro F1 | Balanced Acc | ROC-AUC | PR-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Validation** (`3` groups) | `40,338` (`1,643` / `38,695`) | `0.78209` | `0.14009` | `0.84662` | `0.24041` | `0.55660` | `0.81299` | `0.93119` | `0.70351` | `0.22065` |
| **Test** (`5` groups, untouched during threshold tuning) | `28,823` (`25,712` / `3,111`) | `0.84689` | `0.99930` | `0.82895` | `0.90619` | `0.74503` | `0.91206` | `0.92322` | `0.99060` | `0.00482` (`4.82 / 1,000`) |

- **Test confusion matrix (`["ATTACK", "BENIGN"]`):** `TP = 21,314`, `FN = 4,398`, `FP = 15`, `TN = 3,096`.
- **Class imbalance impact:** Validation is `95.9%` `BENIGN` (`38,695 / 40,338`), causing lower attack precision (`0.14009`) despite `0.93119` ROC-AUC; held-out test is `89.2%` `ATTACK` (`25,712 / 28,823`), elevating attack precision (`0.99930`) while `BENIGN` recall remains `0.99518` (`3,096 / 3,111`). Accuracy alone is insufficient under group-split imbalance, so Macro F1, Balanced Accuracy, ROC-AUC, PR-AUC, and FPR are reported explicitly alongside external PCAP validation (`WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md`).

---

## 4. FastAPI, PostgreSQL & Reference PCAP Verification

- **FastAPI ASGI HTTP verification (`uvicorn` subprocess, `engine/.venv/Scripts/python.exe`):**
  - `GET /health` -> `200`: `{"status": "ok", "model_ready": true, "model_version": "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0", "analysis_pipeline_ready": true}`, all 10 locked packages `ok: true`.
  - `POST /internal/captures/{key}/validate` (`witness_v1_2_reference.pcap`, `1006` B) -> `200`: `valid: true`, `parserVersion: "scapy-2.6.1"`, `packetCount: 12`.
  - `POST /internal/captures/{key}/observations` -> `200`: `totalObservations: 2`, `coverage.totalPackets: 12`, `supportedIpv4TransportPackets: 12`, `skippedPackets: 0`, `supportedRatio: 1.0`.
  - `POST /internal/predictions/classify` -> `200`: `modelVersion: "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"`, `normalCount: 1`, `suspiciousCount: 1`:
    - `flow-000000`: `MALICIOUS`, `maliciousProbability = 0.773945`, `confidence = 0.773945`
    - `flow-000001`: `BENIGN`, `maliciousProbability = 0.007173`, `confidence = 0.992827`
- **Registered pipeline parity test (`test_registered_model_pipeline.py`):** Fixed Windows CRLF vs Linux LF hash check on `witness_v1_2_reference.csv` (`d98f0444...`) matching commit `49c891e` for `manifest.json`; verified identical predictions from PCAP and CSV (`OK`, `1.666s`).
- **PostgreSQL consistency (`scripts/register_model.py` + Docker status):**
  - `scripts/register_model.py --version-dir engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` outputs valid `model_versions` / `model_evaluations` upsert SQL matching `.env` (`WITNESS_MODEL_MANIFEST_PATH`, `WITNESS_EXPECTED_MODEL_VERSION`, and Windows CRLF `WITNESS_EXPECTED_MANIFEST_SHA256=84890e2b...`).
  - Live PostgreSQL container check **blocked in this session** because Docker Desktop daemon (`dockerDesktopLinuxEngine`) was stopped (`witness-db-1` not running). Prior live validation by AA is recorded in `docs/testing/wit-14-persistence-validation.md`; live container parity still requires OB/team verification when Compose is started.

---

## 5. Acceptance Criteria & Blockers Matrix

| Acceptance Criterion | Status | Evidence / Blocker |
|---|---|---|
| 1. Existing CatBoost artifact & manifest verified | **VERIFIED** | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` manifest, SHA-256, preprocessor SHA-256, and feature schema verified in code & tests. |
| 2. Train–serve semantic compatibility audited & documented | **VERIFIED** | `docs/model-training/WIT-57-TRAIN-SERVE-COMPATIBILITY.md` + `test_registered_model_pipeline.py` (`OK`). |
| 3. Leakage-free dataset & training protocol verified | **VERIFIED (with local corpus caveat)** | `split_leakage_free` (`group_id`), `train.py` median-imputer fit on train only, external captures disjoint; `witness_v1_2_config.json` `source_path` requires regenerating `corpus_v1_2_scan58_clean.csv` via `prepare_v1_2_corpus.py`. |
| 4. Normal & suspicious XAI reference fixtures delivered | **VERIFIED** | `engine/tests/fixtures/xai/` (`4` JSON fixtures + `8`-row CSV + `manifest.json` + `README.md`) + `test_xai_fixtures.py` (`3/3` `OK`). |
| 5. FastAPI approved artifact loading & reference PCAP inference | **VERIFIED** | `uvicorn` live HTTP `/health` + `/validate` + `/observations` + `/classify` (`200 OK`) & `test_registered_model_pipeline.py` (`OK`). |
| 6. Live PostgreSQL + Compose OB coordination | **BLOCKED (Infra / External)** | `scripts/register_model.py` dry-run & `.env` match verified; live `witness-db-1` / `witness-backend-1` check blocked because Docker Desktop daemon is stopped, and formal OB/team review on PR & DB consistency remains open. |
| 7. CI Linux engine suite (`ubuntu-latest`) | **NOT VERIFIED YET (pending PR)** | Windows run verified `99` passed, `2` non-admin Windows symlink `OSError` (`WinError 1314`) in `test_predictor.py` (`test_artifact_symlink_is_rejected_before_loading`, `test_manifest_symlink_is_rejected_before_loading`); GitHub Actions CI will run full Linux suite on PR push. |
