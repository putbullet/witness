# WIT-64 (T30) — Model Evaluation Reproducibility Report

**Date:** 2026-12-27  
**Branch:** `feature/WIT-64-model-evaluation-reproducibility` (based on `main` at `c674884`)  
**Verifier Script:** [verify_wit64_reproducibility.py](../../engine/training/verify_wit64_reproducibility.py)  
**Test Suite:** [test_wit64_reproducibility.py](../../engine/tests/test_wit64_reproducibility.py)  
**Evidence Output:** [wit-64-reproducibility.json](evidence/wit-64-reproducibility.json)

---

## 1. Objective & Protocol

Verify that the published evaluation results of the approved model **`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`** are deterministically reproducible using the official evaluation function (`training/evaluate.py:evaluate_classifier`), frozen preprocessor, and exact held-out split without retraining, test fitting, threshold tuning, or label changes.

### Official Artifact & Split Identity

| Property | Verified Value |
|---|---|
| **Model Version** | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` |
| **Artifact SHA-256** | `12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221` (`457,104` B) |
| **Preprocessor SHA-256** | `29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a` (`median-imputer-v1`) |
| **Manifest SHA-256** | `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` (LF) / `84890e2b9843fb191c9a9f3101008babea4a1953bc32e420c13499183cc5b677` (Windows CRLF) |
| **Clean Corpus** | `corpus_v1_2_scan58_clean.csv` (`156,203` flows, SHA-256 `32731cbf8747aa4f96d298af4a31d00a9f26d7f36bd0511de96bfa8305e88561`) |
| **Feature Schema** | `witness-scan-no-win-58-v1` (`58` strictly ordered features) |
| **Split Protocol** | `group_shuffle_split(group_id)`, `random_seed = 30`, `test_size = 0.18`, `validation_size = 0.12` |
| **Class Order / Positive Class** | `class_to_index = {"ATTACK": 0, "BENIGN": 1}` (`ATTACK` mapped to `MALICIOUS`, threshold `0.54`, `calibration_method = "none"`) |
| **Held-Out Test Groups (`28,823`)** | `ctu13_botnet_43` (`25,000`), `iot23_malware_21_1` (`2,048`), `ustc_bittorrent` (`1,191`), `ustc_outlook` (`583`), `ws_discovery_mdns_npc` (`1`) |

---

## 2. Published vs. Independently Reproduced Results

All scalar metrics, confusion matrix counts (`["ATTACK", "BENIGN"]`), and per-class metrics on **both** `test` (`28,823` flows) and `validation` (`40,338` flows) matched `evaluation_report.json` and `validation_report.json` with **`abs_diff = 0.0`**, **`rel_diff = 0.0`** (tolerance `1e-12`).

### Held-Out Test Comparison (`n = 28,823`)

| Metric | Published (`evaluation_report.json` / `WIT-57`) | Reproduced (`evaluate_classifier`) | Abs Diff | Rel Diff | Status |
|---|---:|---:|---:|---:|---|
| `TP / FN / FP / TN` | `21,314 / 4,398 / 15 / 3,096` | `21,314 / 4,398 / 15 / 3,096` | `0` | `0.0` | **Independently Reproduced** |
| **Accuracy** | `0.8468931061999098` | `0.8468931061999098` | `0.0` | `0.0` | **Independently Reproduced** |
| **Precision (`ATTACK`)** | `0.9992967321487177` | `0.9992967321487177` | `0.0` | `0.0` | **Independently Reproduced** |
| **Recall (`ATTACK`)** | `0.8289514623522091` | `0.8289514623522091` | `0.0` | `0.0` | **Independently Reproduced** |
| **F1 Score (`ATTACK`)** | `0.9061882187878659` | `0.9061882187878659` | `0.0` | `0.0` | **Independently Reproduced** |
| **Macro F1** | `0.745031874599025` | `0.745031874599025` | `0.0` | `0.0` | **Independently Reproduced** |
| **Weighted F1** | `0.8713995162397977` | `0.8713995162397977` | `0.0` | `0.0` | **Independently Reproduced** |
| **Balanced Accuracy** | `0.9120649307903765` | `0.9120649307903765` | `0.0` | `0.0` | **Independently Reproduced** |
| **ROC-AUC** | `0.9232242212379663` | `0.9232242212379663` | `0.0` | `0.0` | **Independently Reproduced** |
| **PR-AUC** | `0.9905989444512383` | `0.9905989444512383` | `0.0` | `0.0` | **Independently Reproduced** |
| **False-Positive Rate** | `0.0048216007714561235` | `0.0048216007714561235` | `0.0` | `0.0` | **Independently Reproduced** |
| **False-Negative Rate** | `0.1710485376477909` | `0.1710485376477909` | `0.0` | `0.0` | **Independently Reproduced** |
| **`ATTACK` support / F1** | `25,712` / `0.906188` | `25,712` / `0.906188` | `0.0` | `0.0` | **Independently Reproduced** |
| **`BENIGN` support / F1** | `3,111` / `0.583876` | `3,111` / `0.583876` | `0.0` | `0.0` | **Independently Reproduced** |

### Cross-Artifact & PostgreSQL Parity

| Source | Verification Status |
|---|---|
| `evaluation_report.json` & `validation_report.json` | **Independently Reproduced** (`0.0` diff across all scalars, confusion matrix, and per-class metrics) |
| `confusion_matrix.csv` & `classification_report.json` | **Verified & Matched** (`["ATTACK", "BENIGN"]` orientation, `21,314 / 4,398 / 15 / 3,096`) |
| `docs/testing/evidence/register-approved-model-v1.2.0.sql` & `V6` view math (`accuracy`, `precision`, `recall`, `f1_score`) | **Verified Statically** (`0.0` formula diff against `evaluation_report.json`) |
| External 20-capture PCAP report (`WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md`) | **Verified Against Existing Report Artifacts** (`7` captures re-run independently in `WIT-48`; remaining `13` verified via artifact) |
| Backend-exposed metrics endpoint & live `witness-db-1` `model_evaluations` query | **Pending `WIT-25` & live Docker Compose run** (no admin evaluation API existed prior to `WIT-25`; Docker Desktop stopped during offline check) |

---

## 3. Reproduction Commands

```powershell
# 1. Generate reproducibility JSON comparison against local clean corpus
engine\.venv\Scripts\python.exe engine\training\verify_wit64_reproducibility.py `
  --corpus-csv "C:\path\to\corpus_v1_2_scan58_clean.csv" `
  --output-json docs\testing\evidence\wit-64-reproducibility.json

# 2. Run WIT-64 automated verification tests
Push-Location engine
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_wit64_reproducibility.py" -v
Pop-Location
```
