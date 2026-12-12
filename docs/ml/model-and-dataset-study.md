# WIT-44 (T10) — ML Model, Dataset, and Feature-Schema Study

> **Status: PENDING TEAM VALIDATION**
>
> This study compares candidate models, datasets (including the acquired **CIC-UNSW-NB15** candidate), CICFlowMeter `0.5.0` compatibility findings, and proposed evaluation protocols for Jira ticket **WIT-44 (T10)**. No model, dataset, or feature schema is approved until reviewed and validated collectively by the four-member WITNESS team and formally validated under **WIT-45** (assigned to Yassine).

---

## 1. Context & Architectural Constraints

WITNESS is a four-service Docker Compose stack (`frontend`, `backend`, `engine`, `db`). All ML extraction, preprocessing, inference, and explanation logic belongs inside the existing FastAPI `engine` container (`python:3.12.16-slim-bookworm`), which already pins:

- `cicflowmeter==0.5.0`
- `catboost==1.2.10`
- `shap==0.54.1`
- `pandas==2.2.3`, `numpy==2.3.4`, `scikit-learn==1.9.1`, `scapy==2.6.1`

Relevant PostgreSQL persistence constraints merged in `main` (`database/migrations/V2..V10`):

- `model_versions` records `algorithm` (baseline planned value: `CATBOOST`), `artifact_key`, `artifact_sha256`, `extractor_name`, `extractor_version`, `extractor_config` (`JSONB`), `feature_schema` (`JSONB`), `preprocessing_version`, `preprocessing_sha256`, `training_dataset`, `training_dataset_version`, and `decision_threshold`.
- `model_evaluations` records raw confusion-matrix counts (`true_positive`, `true_negative`, `false_positive`, `false_negative`), `roc_auc`, `pr_auc`, `split_strategy`, and `protocol` (`JSONB`), exposing derived metrics via `model_evaluation_metrics`.
- `flow_predictions` stores per-flow predictions ordered by `flow_index`, optional 5-tuple endpoint metadata (`source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol_number`, `flow_started_at`), `predicted_label` (`BENIGN` | `MALICIOUS`), and `malicious_probability` (`[0, 1]`).
- `shap_explanations` stores `shap_version`, `output_space` (`RAW` | `PROBABILITY`), `explained_label`, `base_value`, `model_output`, and per-feature `contributions` (`JSONB`).

---

## 2. Dataset Acquisition & Validation Status

| Aspect | Current State |
|---|---|
| **Technical recommendation (WIT-44)** | **CIC-UNSW-NB15** (primary) + **CatBoost (`CatBoostClassifier`)**, supplemented by **CIC-IDS2017** / cross-dataset checks |
| **Dataset acquisition status** | **Acquired locally** (`Data.csv`, `Label.csv`, `Readme.txt` verified in `dataset/CIC-UNSW-NB15/raw/` via documented Hugging Face mirror after `cicresearch.ca` returned `403 Registration required.`) |
| **Initial inspection findings** | Audited (`447,915` rows, `76` numeric features, `0` NaN/Inf, `80:20` Benign/Attack, `31.77%` duplicate feature vectors, `497` conflicting duplicate groups, microsecond/L4-payload semantics mismatch vs. Python `cicflowmeter==0.5.0` — see [cic-unsw-dataset-audit.md](cic-unsw-dataset-audit.md)) |
| **Formal WIT-45 validation status** | **Pending Yassine's validation** |
| **Collective team approval status** | **PENDING TEAM VALIDATION** |

---

## 3. CatBoost Architecture Investigation

### 3.1 Why CatBoost Fits Tabular Network-Flow Features

- **Symmetric (oblivious) decision trees:** Every node at the same depth uses the same split feature and threshold, acting as a strong regularizer against noisy flow timing outliers while compiling to fast branchless inference tables.
- **Scale invariance & robustness to skewed distributions:** Network flow features (`Flow Duration`, `Flow Bytes/s`, `Packet Length Variance`) span 6–9 orders of magnitude and are heavy-tailed; tree splits require no normalization or log scaling.
- **Native class-imbalance handling:** Supports `auto_class_weights='Balanced'` or explicit per-class weights, essential for rare attack classes (`Worms`: `246` rows vs. `Benign`: `358,332` rows in CIC-UNSW-NB15).
- **Existing stack alignment:** `catboost==1.2.10`, `libgomp1`, and `model_versions.algorithm = 'CATBOOST'` are already integrated into WITNESS.

### 3.2 Categorical and Numerical Feature Handling

- In `CIC-UNSW-NB15/Data.csv`, all `76` features are strictly numerical (`31` `int64`, `45` `float64`) — **no categorical columns exist** in `Data.csv`.
- If a future approved schema re-introduces `protocol` (`6`/`17`/`1`) or port-group features, CatBoost handles discrete `cat_features` natively via ordered target statistics without sparse one-hot explosion (while `src_ip`/`dst_ip`/`timestamp` remain excluded to prevent topology memorization).

### 3.3 Binary vs. Multiclass Architecture Impact

| Design Choice | Training Loss & Output | WITNESS Mapping (`US11`, `US12`, `V4`) | Trade-offs |
|---|---|---|---|
| **Binary (`BENIGN` vs. `ATTACK`/`MALICIOUS`)** | `Logloss`; `predict_proba` yields `[P(BENIGN), P(MALICIOUS)]` | Direct `normal` / `suspicious` (`BENIGN` / `MALICIOUS`); single `decision_threshold` calibration | Simplest threshold tuning & `model_evaluations` alignment, **but** loses attack family detail (`Exploits`, `DoS`, `Fuzzers`, `Reconnaissance`) needed by **US12** |
| **Multiclass (`Benign` + 9 attack classes)** | `MultiClass`; `predict_proba` yields 10-class distribution | `malicious_probability = 1 - P(Benign)`, `classification = normal \| suspicious`, `canonical_label = BENIGN \| MALICIOUS`, **and** preserves `predicted_class` for **US12** | Preserves rich attack taxonomy, **but** rare classes (`Worms` 246, `Analysis` 385, `Backdoor` 452) require macro-F1 monitoring and `flow_predictions` will need an additive `predicted_class` column if persisted in PostgreSQL |

### 3.4 SHAP Explainability (`shap==0.54.1`) & Limitations

- `shap.TreeExplainer(model)` computes exact TreeSHAP values for CatBoost oblivious trees in `RAW` (log-odds / margin) output space, aligning with PostgreSQL `shap_explanations` (`output_space = 'RAW'`).
- **Limitations:**
  1. Multiclass SHAP returns per-class attribution tensors; UI/backend must explicitly record `explained_label` (e.g., top predicted attack class or `MALICIOUS` aggregate margin).
  2. TreeSHAP explains **correlations learned by the model**, not causal root-cause proof of an intrusion.
  3. High feature collinearity (e.g., `Total Fwd Packet` vs. `Subflow Fwd Packets`, `Fwd Packet Length Mean` vs. `Fwd Segment Size Avg`) splits attribution credit across correlated features.

---

## 4. Candidate Models Comparison

| Model / Candidate | Dataset | Architecture | Features | Classes | Performance Evidence | License | SHAP / LIME Compatibility | Integration Difficulty | Limitations |
|---|---|---|---|---|---|---|---|---|---|
| **A1. Pretrained `pop123ux/pcap-ml-traffic-classifier` (`cicids_catboost.cbm`)** | CIC-IDS2017 (8 daily CSVs, ~2.8M flows) | CatBoost `1.2.10` (`493` trees, `depth=6`, `Balanced`) | **76** Title-Case features (`cicids_catboost.json`, includes duplicate `Fwd Header Length.1`; omits `Flow Bytes/s` & `Flow Packets/s`) | Binary only (`0`/`1`) | Reported 30% random holdout (848,363 flows): Malicious P `0.995` / R `1.000` / F1 `0.997` | MIT (weights/code); UNB CIC data terms | `shap.TreeExplainer` | **High / Unsafe as-is** (column mismatch, `Fwd Header Length.1` duplicate, $10^6\times$ timing & payload unit mismatch vs. `cicflowmeter==0.5.0`) | Random same-capture holdout does not measure cross-network generalization; binary only; drops `inf`/`NaN` silently |
| **A2. `pop123-ux` `app.py` packet pipeline** | User PCAP pairs | CatBoost (`depth=3`) | 4 packet features (`packet_size`, `ttl`, `protocol`, `tcp_flags`) | Binary only (`0`/`1`) | No benchmark | MIT | `shap.TreeExplainer` | Incompatible with flow architecture | Ignores flow timing/statistics; memorizes TTL/network topology |
| **B1. Custom `CatBoostClassifier` (Recommended — Pending Team Validation)** | Approved dataset (**CIC-UNSW-NB15** primary candidate; **CIC-IDS2017** comparison) | `CatBoostClassifier` (`catboost==1.2.10`) | Approved flow schema aligned between training and inference | Multiclass (10 classes) or Binary (`BENIGN`/`MALICIOUS`) | Evaluated during **WIT-46** after **WIT-44** & **WIT-45** (no fabricated metrics) | Code/weights owned by WITNESS; bound by dataset terms | Native `shap.TreeExplainer` (`RAW` space verified on `catboost==1.2.10` + `shap==0.54.1`) | **Medium** (requires resolving Java vs. Python CICFlowMeter parity before production inference) | Extractor parity (`cicflowmeter==0.5.0` vs. Java CICFlowMeter) must be resolved so train and serve features match exactly |
| **B2. LightGBM / XGBoost / Random Forest** | Same approved flow dataset | GBDT / Bagging | Same flow features | Binary or multiclass | Benchmark candidate in WIT-46 | MIT / Apache-2.0 / BSD-3-Clause | `shap.TreeExplainer` | Medium (`lightgbm`/`xgboost` not pinned in `requirements-lock.txt`) | Extra dependency churn vs. pre-pinned CatBoost |
| **B3. Logistic Regression / MLP** | Same approved flow dataset | Linear / Neural | Scaled numeric features | Binary or multiclass | Typically lower on skewed tabular flow features | BSD-3-Clause | LinearExplainer / slow KernelExplainer | Medium | Requires strict scaling/clipping; KernelSHAP too slow for per-flow explanations |

---

## 5. Candidate Datasets Comparison (`CIC-UNSW-NB15` vs. `CIC-IDS2017` & Others)

| Dataset | Provenance & Availability | License / Terms | Features & Format | Classes | Quality & Leakage Findings | Suitability for WITNESS |
|---|---|---|---|---|---|---|
| **CIC-UNSW-NB15** *(Recommended primary candidate — Pending Team Validation)* | UNB CIC (Mohammadian et al., PST 2024), derived from UNSW-NB15 raw PCAPs via Java CICFlowMeter; official `cicresearch.ca` requires registration cookie; mirror `bencorn/CIC-UNSW-NB15` verified locally | UNB / UNSW academic & research terms with citation | `Data.csv`: **76** purely numeric CICFlowMeter features (`447,915` flows); `Label.csv`: integer `0..9` | Benign (`80.0%`) + 9 modern attack categories (`Analysis`, `Backdoor`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`) | **Verified audit:** `0` NaN, `0` Inf, `0` non-numeric cols, `9` constant-zero cols, **`31.77%` exact duplicate feature vectors**, `497` conflicting-label duplicate groups, artificial `80:20` benign downsampling | Clean tabular data with no IP/timestamp identifiers, modern IXIA attack taxonomy, manageable size (`187 MiB`). **Blocker to resolve:** Java CICFlowMeter units/L4-payload semantics vs. Python `cicflowmeter==0.5.0`. |
| **CIC-IDS2017** *(Secondary benchmark / cross-dataset candidate)* | UNB CIC + CSE (2017, 5 days, ~2.8M flows) | Academic & research use with UNB citation | Raw PCAPs + 8 CSVs (78 features + `Label`, duplicate `Fwd Header Length.1`) | Benign + 14 attack types (DoS, DDoS, PortScan, Patator, Bot, Web, Infiltration, Heartbleed) | Known CICFlowMeter-V3 flow-splitting & labeling errors, `Inf`/`NaN` rows, duplicate `Fwd Header Length.1` | Raw PCAPs enable re-extraction with WITNESS's exact inference extractor; strong complement to CIC-UNSW-NB15. |
| **LYCOS-IDS2017** | Rosay et al. (LycoSTand re-extraction of CIC-IDS2017) | Open academic release | 77 LycoSTand flow features | Corrected CIC-IDS2017 scenarios | Fixes CICFlowMeter-V3 labeling/timeout bugs | Different extractor from `cicflowmeter==0.5.0` unless LycoSTand is adopted. |
| **CSE-CIC-IDS2018** | UNB CIC + CSE on AWS (>16M flows) | UNB academic/non-commercial | Raw PCAPs + ~80 CICFlowMeter CSV features | Benign + 7 attack groups | Very large storage footprint (hundreds of GB PCAPs) | Good out-of-distribution test benchmark if time/storage allow. |
| **CICIoT2023** | UNB CIC (105 IoT devices) | Open distribution (CC BY 4.0 on public mirrors) | 47 preprocessed features | 33 IoT attacks across 7 groups | IoT-specific traffic profile | Different feature schema (47 vs. 76) and IoT-centric domain. |

---

## 6. Feature-Schema & CICFlowMeter `0.5.0` Compatibility Audit

Empirical inspection of `CIC-UNSW-NB15/Data.csv`, `cicflowmeter==0.5.0`, and Sprint 1's `PREVIEW_COLUMNS` revealed:

1. **Sprint 1 provisional schema vs. flow extraction:** Sprint 1 (`engine/app/main.py`) previews packets (`Packet`, `Timestamp (UTC)`, `Source IP`, `Destination IP`, `Protocol`, `Length`), not flows.
2. **CIC-UNSW-NB15 (`76` features) vs. Python `cicflowmeter==0.5.0` (`82` columns = `6` metadata + `76` flow features):**
   - Although both contain `76` flow-level statistical features, **they are NOT directly interoperable without extractor alignment**:
     - **Units:** `Data.csv` stores all 22 duration/IAT/active/idle columns in **microseconds** (verified: `Flow Duration = 214392` and `30` packets match `Flow Packets/s = 139.9306`), whereas `cicflowmeter==0.5.0` outputs **seconds**.
     - **Payload vs. Frame lengths:** `Data.csv` measures **L4 TCP/UDP payload bytes** (`Packet Length Min = 0.0`), whereas `cicflowmeter==0.5.0` measures **full L2 Ethernet frame bytes** (`len(packet)` >= 54 bytes).
     - **Header lengths:** `Data.csv` measures **TCP/UDP transport header bytes** (`212` for 9 TCP packets), whereas `cicflowmeter==0.5.0` measures **IPv4 header bytes** (`ihl * 4` = 20 per packet).
     - **Extractor bugs in `cicflowmeter==0.5.0`:** CLI `sniffer.py:main()` fails out-of-the-box (`AttributeError: 'bool' object has no attribute 'split'`), `AsyncSniffer(filter=...)` requires `tcpdump` (absent from `engine/Dockerfile`), `cwr_flag_count` copies `fwd_urg_flags`, and only IPv4 TCP/UDP packets are processed. (WIT-9 already bypasses the broken CLI by calling `PcapReader` + `FlowSession` directly, supporting `.pcap` and `.pcapng`.)

---

## 7. Proposed Evaluation Protocol (Pending WIT-45 Validation)

1. **Leakage-free splitting:** Because `CIC-UNSW-NB15/Data.csv` has `31.77%` exact duplicate feature vectors and no session/timestamp column, splits **must** group identical feature vectors (e.g., `GroupShuffleSplit` on row feature hash) so zero test rows appear verbatim in training.
2. **Preprocessing hygiene:** Fit any constant-column pruning or imputer strictly on the training partition (`SimpleImputer` / schema validation); store fitted artifact SHA-256 in `model_versions`.
3. **Metrics (`model_evaluations`):** Confusion matrix (`TP`, `TN`, `FP`, `FN`), false-positive rate per 1,000 benign flows (explicitly noting the `80:20` downsampling caveat), macro and per-class Precision/Recall/F1 (exposing rare classes like `Worms`/`Analysis`/`Backdoor`), `ROC-AUC`, `PR-AUC`, and validation-fold threshold calibration.
4. **Reproducibility:** Fixed `random_seed`, dataset provenance & manifest SHA-256, and versioned JSON evaluation report.

---

## 8. Questions Requiring Collective Team & WIT-45 Validation

1. **Primary dataset approval:** Does the team approve **CIC-UNSW-NB15** (`Data.csv` + `Label.csv` + `Readme.txt`) for WIT-45/WIT-46, and how will we handle academic citation/licensing?
2. **Extractor parity resolution (critical):** Will WITNESS (a) integrate Java CICFlowMeter / an L4-payload + microsecond extractor in `engine` so live PCAP inference matches `CIC-UNSW-NB15/Data.csv`, or (b) re-extract raw PCAPs using Python `cicflowmeter==0.5.0`?
3. **Duplicate & constant column policy:** Should duplicate feature vectors be grouped/deduplicated (and how are the 497 conflicting-label groups treated), and should the 9 constant-zero columns be dropped in the approved schema?
4. **Target taxonomy (US11 / US12):** Binary (`BENIGN`/`MALICIOUS`) or 10-class (`Benign` + 9 attack categories) with an additive `V10`/`V11` Flyway migration to store `predicted_class` in `flow_predictions`?
5. **SHAP execution policy:** Synchronous vs. asynchronous/on-demand SHAP computation for `MALICIOUS` flows?
