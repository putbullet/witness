# WITNESS — AI & Machine Learning Architecture

> **Status Notice:** WITNESS's capture-to-results path and **`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`** (`witness-scan-no-win-58-v1`) are implemented, packaged in `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/`, and validated across 20 external PCAP captures (`tests/external_validation/`). Live classification activates once `.env` sets the three `WITNESS_MODEL_*` verification variables and [scripts/register_model.py](../scripts/register_model.py) registers the version in PostgreSQL.

---

## 1. End-to-End Pipeline Overview

```mermaid
flowchart TD
    A["1. PCAP / PCAPNG Upload<br/>React + Spring Boot (WIT-6)<br/>[IMPLEMENTED]"] --> B["2. Capture Structural & Integrity Validation<br/>FastAPI + Scapy (WIT-7)<br/>[IMPLEMENTED]"]
    B --> C["3. PCAP Flow Extraction & CaptureCoverage<br/>cic_unsw_extractor + cicflowmeter==0.5.0 via PcapReader + FlowSession<br/>[IMPLEMENTED IN ENGINE]"]
    C --> D["4. Feature Validation & Preprocessing<br/>witness-scan-no-win-58-v1 + median-imputer-v1 (WIT-9)<br/>[IMPLEMENTED & ENFORCED]"]
    D --> E["5. Model Inference<br/>CatBoostClassifier v1.2.0 via /internal/predictions/classify (WIT-11, WIT-46)<br/>[ACTIVE ARTIFACT TRACKED IN REPO]"]
    E --> F["6. Binary Classification & Uncalibrated Score<br/>normal/suspicious + BENIGN/MALICIOUS (threshold=0.54)<br/>[IMPLEMENTED]"]
    F --> G["7. Local & Global Explainability<br/>shap.TreeExplainer RAW space (explainer.py)<br/>[HELPER IMPLEMENTED; API EXPOSURE PLANNED]"]
    G --> H["8. Persistence, Results & External Validation<br/>AnalysisResultService (WIT-14) + React UI + 20-Capture Suite<br/>[IMPLEMENTED]"]
```

---

## 2. Training vs. Inference vs. Explainability

| Workflow | Input Data | Purpose | Where It Runs | Current Status |
|---|---|---|---|---|
| **Training** | Multi-source PCAP-native corpus (`156,203` flows from `25` disjoint captures; `CIC-UNSW-NB15` kept for legacy `v1.0`/`v1.1` reference) | Fit `median-imputer-v1` on training fold only, train `CatBoostClassifier` (`Logloss`), evaluate on scenario-grouped splits, export `.cbm` + `.joblib` + `feature_catalog.json` + SHA-256 `manifest.json` | Offline under `engine/training/` (`prepare_v1_2_corpus.py`, `train.py`, `evaluate.py`, `witness_v1_2_config.json`) | **Implemented (`v1.2.0` Trained & Tracked)** |
| **External Validation** | `20` untouched external captures (`353,824` flow-labelled rows across `CTU-IDSEVAL-6`, `IoT-23`, `CTU-13`, `USTC-TFC2016`) | Measure out-of-distribution generalization and stage-by-stage runtime latency inside `witness-engine` | `tests/external_validation/evaluator.py` | **Implemented & Verified (`v1.2.0` Macro F1 `0.74066`, Recall `0.97188`)** |
| **Inference** | Validated user `.pcap` / `.pcapng` capture stored in `/data/captures` | Extract IPv4 TCP/UDP flows (`CaptureCoverage` reports skipped non-IPv4/ICMP/ARP), enforce `witness-scan-no-win-58-v1`, classify each observation (`threshold=0.54`) | Online inside `engine` FastAPI service (`cic_unsw_extractor.py`, `preprocessing.py`, `predictor.py`) | **Implemented (`WIT-14` + `v1.2.0` active when registered)** |
| **Explainability** | Loaded `CatBoostClassifier` + prepared feature rows | Compute additive TreeSHAP feature attributions in `RAW` log-odds space explaining which flow features pushed a prediction toward attack or benign | `engine/app/services/explainer.py` (`ShapTreeExplainerService`) | **Helper implemented & unit-tested**; not yet wired into live analysis persistence (`shap_explanations`, `analysis_feature_importance`) |

**How the dataset relates to training vs. PCAP files to inference:**
- Training learns statistical patterns from a labelled flow dataset (`Data.csv` + `Label.csv`), never from arbitrary uploaded user captures.
- Inference starts from raw `.pcap` / `.pcapng` captures uploaded by authenticated `USER` accounts, converts packets into flow rows using a flow extractor, applies the **exact same** feature schema and fitted preprocessor used during training, and scores each flow with the frozen `.cbm` model artifact.

---

## 3. Dataset Selection, Structure & Justification

- **Primary candidate:** **CIC-UNSW-NB15 Augmented Dataset** (UNB CIC; Mohammadian et al., PST 2024 — **PENDING TEAM VALIDATION** under WIT-44 & **PENDING FORMAL VALIDATION** under WIT-45).
- **Distribution:** `cic-unsw-nb15-v1.zip` (`45,875,625` B / `43.75 MiB`) hosted via GitHub Release `dataset-cic-unsw-nb15-v1` and setup via `python scripts/setup_dataset.py` (raw files excluded from Git; see [dataset/README.md](../dataset/README.md)).
- **Measured structure (`447,915` rows):**
  - `Data.csv` (`196,247,534` B): `76` numeric features (`31` `int64`, `45` `float64`), `0` NaNs, `0` Infs, `0` negatives, `9` constant-zero columns, and no IP/Port/Timestamp identifiers.
  - `Label.csv` (`895,836` B): `447,915` aligned integer labels (`0`–`9`), `80.000%` Benign (`358,332`) and `20.000%` Attack (`89,583`) across 9 attack families (`Analysis` 385, `Backdoor` 452, `DoS` 4,467, `Exploits` 30,951, `Fuzzers` 29,613, `Generic` 4,632, `Reconnaissance` 16,735, `Shellcode` 2,102, `Worms` 246).
  - **Audit findings affecting protocol:** `142,313` (`31.77%`) exact duplicate feature rows (`497` conflicting-label groups) require duplicate-aware group splitting (`feature_hash_group`) to prevent train/test leakage. Full audit in [docs/ml/cic-unsw-dataset-audit.md](ml/cic-unsw-dataset-audit.md).

---

## 4. Feature Extraction & Schema Compatibility Findings

WITNESS's `engine` image (`python:3.12.16-slim-bookworm`) pins `cicflowmeter==0.5.0` and `scapy==2.6.1` without a Java runtime (`engine/Dockerfile` installs only `libgomp1`).

Empirical inspection of `cicflowmeter==0.5.0` vs. `CIC-UNSW-NB15/Data.csv` established:

1. **Broken CLI vs. direct `FlowSession` integration (`Implemented` in `flow_extractor.py`):**
   - Upstream `cicflowmeter==0.5.0` CLI (`sniffer.py:main`) crashes on `create_sniffer(...)` (`AttributeError: 'bool' object has no attribute 'split'`) and passes `filter="ip and (tcp or udp)"` to Scapy's `AsyncSniffer`, which requires `tcpdump` (not installed in `engine/Dockerfile`).
   - WITNESS invokes `scapy.utils.PcapReader` + `cicflowmeter.flow_session.FlowSession` inside an isolated subprocess (`app/services/flow_extractor_worker.py`) with a controlled `TemporaryDirectory`, timeout enforcement, and CSV row-count reconciliation — supporting both `.pcap` and `.pcapng` for IPv4 TCP/UDP packets.
2. **Critical Train–Serve Semantic Gap (`Blocked / Pending Team Decision`):**
   - Although both `CIC-UNSW-NB15/Data.csv` and `cicflowmeter==0.5.0` non-metadata outputs contain `76` flow features, they are **not directly interoperable** by column renaming:
     - **Timing units ($10^6\times$):** `Data.csv` records `Flow Duration`, IAT, Active, and Idle features in **microseconds**; `cicflowmeter==0.5.0` emits **seconds**.
     - **Packet lengths:** `Data.csv` measures **L4 TCP/UDP payload bytes** (`Packet Length Min = 0.0`); `cicflowmeter==0.5.0` measures **full L2 Ethernet frame bytes** (`len(packet)`).
     - **Header lengths:** `Data.csv` measures **TCP/UDP transport header bytes**; `cicflowmeter==0.5.0` measures **IPv4 header bytes** (`ihl * 4`).
     - **Bug:** `cicflowmeter==0.5.0` sets `cwr_flag_count = fwd_urg_flags`.
   - Therefore, before training an official production model in **WIT-46**, the team must either align WITNESS's inference extractor with Java CICFlowMeter semantics or re-extract training data from raw PCAPs using WITNESS's inference extractor.

---

## 5. Preprocessing & Feature Contract (`WIT-9`)

Implemented in `engine/app/services/preprocessing.py` and `engine/app/services/schemas.py`:

- **Explicit schema contracts (`FeatureSchemaContract`):** JSON-serializable, SHA-256 checksummed feature list, metadata separation (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `timestamp`), optional `observation_id_column`, and strict column-order enforcement.
- **No silent mutations:** Rejects missing columns (`SCHEMA_MISSING_COLUMNS`), unexpected unmapped columns (`SCHEMA_UNEXPECTED_COLUMNS`), duplicate columns, boolean/string dtypes (`SCHEMA_TYPE_ERROR`), and `NaN`/`Inf` values (`REJECT` default).
- **Train–serve parity:** Optional `IMPUTE_WITH_ARTIFACT` mode requires a pre-fitted `.joblib` transformer verified by SHA-256 before loading; inference **never** fits transformers.
- **Observation identity & reconciliation:** Preserves `observation_id` (`flow-000000` or custom column), `flow_index` (`0..N-1`), and optional 5-tuple endpoint metadata; verifies `input_observation_count == output_observation_count`.
- **Capture security:** `prepare_capture_flows(...)` enforces server-generated UUID capture keys, symlink/traversal rejection, byte-size verification, and SHA-256 verification inside read-only `/data/captures`.

---

## 6. Training, Evaluation & Model Artifact Versioning (`WIT-46`)

Implemented as a guarded scaffold under `engine/training/` (`train.py`, `evaluate.py`, `sample.py`, `config.yaml`):

- **Execution guard (`Enforced`):** `TrainingConfig.from_json_file` and `run_training_pipeline` abort unless `status == "READY_FOR_TRAINING"`. Default `config.yaml` remains `BLOCKED_PENDING_WIT_44_AND_WIT_45`.
- **Leakage prevention:** Supports `group_column` and `feature_hash_group` splitting (`GroupShuffleSplit` on row feature hashes) so duplicate feature rows cannot span train, validation, and test sets.
- **Training-only preprocessing:** Fits `SimpleImputer(strategy="median")` strictly on `X_train` before transforming validation and test partitions.
- **Artifact versioning:** Exports `<version>.cbm`, `<version>-preprocessor.joblib`, `manifest.json` (with SHA-256 digests, `feature_schema`, `target_mode`, `benign_labels`, `decision_threshold`), and `evaluation_report.json` (`TP`, `TN`, `FP`, `FN`, accuracy, precision, recall, F1, false-positive rate per 1,000 benign flows, `ROC-AUC`, `PR-AUC`, per-class metrics, and limitations) matching PostgreSQL `model_versions` and `model_evaluations` (`database/migrations/V2__create_model_registry.sql`, `V6`).

---

## 7. Inference, Classification Outputs & SHAP Explainability (`WIT-11` / `US12`)

- **Model loading (`predictor.py`):** `CatBoostPredictor` loads only an approved WIT-46 `.cbm` at FastAPI startup. Deployment supplies the expected model version and an independently reviewed SHA-256 of the exact `manifest.json` bytes. The loader restricts references to regular files inside `/models`, rejects symlinks and traversal, verifies model and preprocessing hashes, and checks CatBoost feature order, classes, labels, and extractor metadata. It loads a private copy of the verified CBM bytes. When capture preparation uses a fitted preprocessing artifact, the engine deserializes it only after verifying its approved SHA-256.
- **Readiness policy:** An intentionally unconfigured engine serves capture validation and preview; `/health` reports `model_ready: false` and classification returns `503 MODEL_NOT_READY`. A configured but invalid model aborts engine startup with a controlled error code. `analysis_pipeline_ready` becomes true only when the verified model declares a compatible extractor and the preprocessor is loaded; the backend also checks the active evaluated database model before claiming work.
- **Dual-level classification output:**
  - `classification`: `"normal"` | `"suspicious"`
  - `displayLabel`: `"Normal"` | `"Suspicious"` (readable text without relying solely on color)
  - `canonicalLabel`: `"BENIGN"` | `"MALICIOUS"` (enforced by PostgreSQL `flow_predictions` check constraint `V4` and Spring Boot `PredictionLabel`)
  - `predictedClass`: detailed class label selected by the model (e.g., `"BENIGN"`, `"ATTACK"`, `"DoS"`, `"Exploits"`) for **US12**
  - `confidence`: the model score associated with `predictedClass`, in `[0.0, 1.0]`; it is not calibrated and must not be presented as certainty. Zero is a valid score; consumers may treat a missing score as unavailable.
  - `maliciousProbability`: the aggregate score `1 - sum(P(benign))` in `[0.0, 1.0]`; it is not documented as a calibrated probability.
- **SHAP (`explainer.py`):** `ShapTreeExplainerService` wraps `shap.TreeExplainer` in `RAW` output space (verifying `base_value + sum(contributions) == model_output`) as a decoupled helper so SHAP failures never block classification.

---

## 8. FastAPI ↔ Spring Boot Data Flow & Failure Handling

The current sequence diagram, REST schemas and error handling are maintained
in the [WIT-43 API contracts](api/README.md). The WIT-14 observations route
prepares verified capture flows for the existing classification endpoint;
the worker waits until the engine and PostgreSQL select the same approved model.

---

## 9. Reproducibility & Experiment Tracking

- **Pinned runtime:** `engine/requirements.txt` and `engine/requirements-lock.txt` lock Python `3.12.16` dependencies (`catboost==1.2.10`, `shap==0.54.1`, `cicflowmeter==0.5.0`, `pandas==2.2.3`, `numpy==2.3.4`, `scikit-learn==1.9.1`, `scapy==2.6.1`).
- **Dataset reproducibility:** `python scripts/setup_dataset.py` + `dataset/CIC-UNSW-NB15/manifests/raw-manifest.json` guarantee identical byte-for-byte inputs across all 4 developers.
- **Model & experiment traceability:** `model_versions` stores `artifact_sha256`, `preprocessing_sha256`, `feature_schema`, `extractor_config`, and `training_dataset_version`; `model_evaluations` stores `protocol` (`JSONB`), `split_strategy`, raw confusion counts, `roc_auc`, and `pr_auc`.
- **Approval boundary:** The engine's manifest digest approves the manifest and its referenced artifact hashes, but does not itself approve model quality. Review `evaluation_report.json`, [WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md](model-training/WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md), and the PostgreSQL registry record before activating a version; only `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/` is tracked in Git for team Compose convenience (`register_model.py` registers it explicitly in PostgreSQL).
