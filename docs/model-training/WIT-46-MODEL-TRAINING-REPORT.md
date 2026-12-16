# WIT-46 — CatBoost Model Training, Evaluation, Registration & Verification Report

## A. Model Identity

| Item | Baseline (`v1.0.0`, Preserved) | Production Release (`v1.1.0`, Active) |
|---|---|---|
| Model Name | `witness-catboost` | `witness-catboost` |
| Model Version | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` |
| Algorithm | `CatBoostClassifier` (`MultiClass`, 10 classes) | `CatBoostClassifier` (`Logloss`, Binary `BENIGN`/`ATTACK`) |
| Dataset | `CIC-UNSW-NB15` (`1.0.0`) | `CIC-UNSW-NB15` + `CIC-IDS2017` + `CSE-CIC-IDS2018` (`1.1.0`) |
| Trained At (UTC) | Saved in `v1.0.0/manifest.json` | `2026-12-16T21:53:11.852630+00:00` |
| Artifact Path | `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0/` | `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0/` |
| Artifact SHA-256 | `9674567d57a64fe5d24446aee4cb809ebcc3f9371cdd8780144ccfcc55fe2b09` (`3,473,752` B) | `1d866cb03808145398db8ae8ccb40fd1b81b234834f846284365c3c225244def` (`506,160` B) |
| Manifest SHA-256 | `9beff0f761fc6bd009897c9164529ea2fb52dcac7f6d451ab3a007a3d53a40cc` | `05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1` |

## B. Dataset Information

- **Primary approved project dataset (`v1.0.0`):**
  - Files in `Dataset/CIC-UNSW-NB15/raw/`: `Data.csv` (`196,247,534` B, SHA-256 `60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a`), `Label.csv` (`895,836` B, SHA-256 `5b2fcf31dc2d03ac6a07f8791858e55d86306f05442c3a4528bcc67301956a56`), `Readme.txt` (`111` B).
  - Row count: `447,915` observations x `76` flow features (`439,006` after excluding 497 conflicting exact feature-hash groups / `8,909` rows in `v1.0.0`).
- **Cross-domain generalization corpus (`v1.1.0`, `1,315,356` deduplicated flows, `combined_v1_1_corpus.csv` SHA-256 `5e8b079cf2124868398052e6b47746a16c3bda4404d3b84cd70237972f86208a`):**
  - `CIC-UNSW-NB15`: `440,088` rows (`357,620` Benign / `82,468` Attack; `7,827` binary-conflicting rows removed).
  - `CIC-IDS2017` (`GeneratedLabelledFlows.zip` SHA-256 `7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a`): `427,146` rows (`279,861` Benign / `147,285` Attack; `12,457` conflicting removed) across all 8 capture days.
  - `CSE-CIC-IDS2018` (`Friday-02-03-2018.csv`, `Friday-16-02-2018.csv`, `Thursday-01-03-2018.csv`): `448,122` rows (`192,344` Benign / `255,778` Attack; `41,878` conflicting removed).
  - Data validation: negative durations, int32-overflow header lengths, duplicate CSV header rows, and `Infinity`/`NaN` flow rates filtered prior to split.

## C. Feature Schema

- `v1.0.0` used all `76` numeric features of `CIC_UNSW_NB15_FEATURE_COLUMNS`.
- `v1.1.0` uses `53` debiased numeric features (`CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS`) validated identically in [train.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/train.py) and [preprocessing.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/preprocessing.py):
  - Explicitly excluded `23` features (`CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS`): `5` OS/TCP-stack fingerprint features (`Fwd Seg Size Min`, `FWD Init Win Bytes`, `Bwd Init Win Bytes`, `Fwd Header Length`, `Bwd Header Length`), `12` TCP flag count columns mismatched between CICFlowMeter-V3 (`CIC-IDS2017`) and V4, and `6` bulk average columns.
  - Missing/non-finite handling: `SimpleImputer(strategy="median")` (`IMPUTE_WITH_ARTIFACT`) fitted on training fold only and verified at startup by `preprocessing_sha256`.
  - PCAP extraction: [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py) extracts all `76` columns + `6` metadata columns using `start_us` 120s timeout segmentation and L4 payload lengths; `FeatureSchemaContract.excluded_columns` drops only the `23` explicitly excluded columns while preserving strict `SCHEMA_UNEXPECTED_COLUMNS` checks on unknown columns.

## D. Training Configuration

- **`v1.0.0`:** Train `287,626` / Val `64,378` / Test `87,002` (`feature_hash_group_split`, seed `42`), `iterations=600`, `depth=6`, `lr=0.08`, `auto_class_weights=SqrtBalanced`, training duration `619.475s`.
- **`v1.1.0`:** Train `864,479` / Val `204,638` / Test `246,239` (`group_shuffle_split(group_id)` keeping exact 76-feature hashes disjoint across splits, `test_size=0.2`, `validation_size=0.144`, seed `42`), `iterations=800` (`best_iteration=115`), `depth=8`, `learning_rate=0.07`, `l2_leaf_reg=5.0`, `early_stopping_rounds=50`, per-`(dataset_source, is_attack)` `sqrt` sample weights, `decision_threshold=0.54` (selected on validation fold), training duration `28.38s`.
- Software versions: Python `3.12.10` / Docker `3.12.16`, `catboost==1.2.10`, `pandas==2.2.3`, `numpy==2.3.4`, `scikit-learn==1.9.1`, `shap==0.54.1`, `cicflowmeter==0.5.0`, `scapy==2.6.1`, `fastapi==0.165.1`.

## E. Evaluation Results

### 1. In-Distribution Test Results (`v1.0.0` vs `v1.1.0`)

| Metric | `v1.0.0` Val (`64,378`) | `v1.0.0` Test (`87,002`) | `v1.1.0` Val (`204,638`) | `v1.1.0` Test (`246,239`) |
|---|---:|---:|---:|---:|
| Accuracy | 0.98009 | 0.98039 | 0.94719 | 0.93950 |
| Precision (Binary Attack) | 0.90562 | 0.90562 | 0.95671 | 0.93780 |
| Recall (Binary Attack) | 0.99926 | 0.99920 | 0.91325 | 0.87448 |
| F1 Score | 0.95014 | 0.95011 | 0.93447 | 0.90504 |
| Macro F1 | 0.57835 | 0.58496 | 0.94512 | 0.93032 |
| Weighted F1 | 0.93082 | 0.93304 | 0.94699 | 0.93894 |
| Balanced Accuracy | — | 0.64631 | 0.94213 | 0.92298 |
| ROC-AUC | 0.99618 | 0.99614 | 0.98685 | 0.98459 |
| PR-AUC | 0.97856 | 0.97904 | 0.98012 | 0.97046 |

- `v1.1.0` Test Confusion Matrix (`246,239` flows): `TP=70,986`, `TN=160,356`, `FP=4,708`, `FN=10,189` (`FPR/1000 = 28.52`, `FNR = 12.55%`, inference `0.0405s` total = `0.000164 ms/flow` = `6.09M flows/s` vectorized).
- No significant overfitting observed (`validation` vs `test` accuracy delta `0.77%`).

## F. Model Registration & Integrity

- Configured `.env` with `WITNESS_MODEL_MANIFEST_PATH=/models/WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0/manifest.json`, `WITNESS_EXPECTED_MODEL_VERSION=WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0`, `WITNESS_EXPECTED_MANIFEST_SHA256=05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1`.
- Registered in PostgreSQL via [register_model.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/scripts/register_model.py) (`model_versions` + `model_evaluations`, preserving `v1.0.0`).
- Docker Compose mounts `./engine/training/artifacts:/models:ro`; `witness-engine-1` startup logs verify manifest, artifact SHA-256, preprocessor SHA-256, version pin, and schema compatibility.

## G. External PCAP (`CTU-IDSEVAL-6`) Verification Results (`v1.1.0`)

Details and root-cause analysis are documented in [EXTERNAL-PCAP-MISCLASSIFICATION-INVESTIGATION.md](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/docs/model-training/EXTERNAL-PCAP-MISCLASSIFICATION-INVESTIGATION.md). Summary across 6 captures (`261,005` labelled flows):
- `benign-user-traffic-1.pcap` (`2,511` flows): `TN=805/894 (90.04%)`, `FP=89`, inference `3.71ms`.
- `malware-1.pcap` (`3,978` flows): `TP=3,523/3,531 (99.77%)`, `TN=40/40 (100%)`, inference `7.91ms`.
- `malware-2.pcap` (`125,174` flows): `TP=59,528/123,185 (48.32%)`, `TN=8/8 (100%)`, inference `21.19ms`.
- `portscan-1/2/3.pcap` (`1,999` / `200` / `131,148` 1-pkt SYN probes): `TP=1`, `1`, `1` (`mean_mal_prob = 0.364`; out-of-distribution limitation).

## H. Application & Test Verification

- Docker Compose (`witness-engine-1`, `witness-backend-1`, `witness-db-1`, `witness-frontend-1`): all healthy; FastAPI `/health` confirms `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` active and ready; Spring Boot confirmed `/internal/analysis-readiness` `200 OK`.
- Engine unit & integration suite inside Linux Docker container: **`Ran 89 tests in 13.260s — OK`**.
- Frontend Vitest suite: **`12 test files, 106 tests passed`**.
- Live browser UI verification (`http://localhost:3000/`) could not be driven automatically because Chrome remote debugging (`DevToolsActivePort`) was unavailable and user account credentials are not stored in plaintext.

## I. Git Changes

- Branch: `feature/WIT-46-train-register-model` (uncommitted working changes ready for review; no `.env`, raw CSVs, PCAPs, or `.cbm` artifacts tracked).
- Key modified/added source files: [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py), [predictor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/predictor.py), [preprocessing.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/preprocessing.py), [schemas.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/schemas.py), [main.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/main.py), [train.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/train.py), [evaluate.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/evaluate.py), [prepare_multidataset_corpus.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/prepare_multidataset_corpus.py), [cic_unsw_nb15_config.json](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/cic_unsw_v1_1_config.json), [register_model.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/scripts/register_model.py), [test_external_generalization_fixes.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/tests/test_external_generalization_fixes.py).
