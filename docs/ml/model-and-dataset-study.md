# WIT-44 (T10) — ML Model, Dataset, and Feature-Schema Study

> **Status: PENDING TEAM VALIDATION**
>
> This study documents candidate models, datasets, CICFlowMeter `0.5.0` compatibility findings, and a proposed evaluation protocol for Jira ticket **WIT-44 (T10)**. No model, dataset, or feature schema is approved until reviewed and validated collectively by the four-member WITNESS team.

---

## 1. Context & Architectural Constraints

WITNESS is a four-service Docker Compose stack (`frontend`, `backend`, `engine`, `db`). All ML extraction, preprocessing, inference, and explanation logic belongs inside the existing FastAPI `engine` container (`python:3.12.16-slim-bookworm`), which already pins:

- `cicflowmeter==0.5.0`
- `catboost==1.2.10`
- `shap==0.54.1`
- `pandas==2.2.3`, `numpy==2.3.4`, `scikit-learn==1.9.1`, `scapy==2.6.1`

Relevant PostgreSQL persistence constraints already merged in Sprint 1 (`database/migrations/V2__create_model_registry.sql`, `V3__create_analyses_and_events.sql`, `V4__create_predictions_and_explanations.sql`, `V6__create_indexes_and_evaluation_view.sql`):

- `model_versions` records `algorithm` (baseline planned value: `CATBOOST`), `artifact_key`, `artifact_sha256`, `extractor_name`, `extractor_version`, `extractor_config` (`JSONB`), `feature_schema` (`JSONB`), `preprocessing_version`, `preprocessing_sha256`, `training_dataset`, `training_dataset_version`, and `decision_threshold`.
- `model_evaluations` records raw confusion-matrix counts (`true_positive`, `true_negative`, `false_positive`, `false_negative`), `roc_auc`, `pr_auc`, `split_strategy`, and `protocol` (`JSONB`), exposing derived accuracy/precision/recall/F1 via `model_evaluation_metrics`.
- `flow_predictions` stores per-flow predictions ordered by `flow_index`, optional 5-tuple endpoint metadata (`source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol_number`, `flow_started_at`), `predicted_label` (`BENIGN` | `MALICIOUS`), and `malicious_probability` (`[0, 1]`).
- `shap_explanations` stores `shap_version`, `output_space` (`RAW` | `PROBABILITY`), `explained_label`, `base_value`, `model_output`, and per-feature `contributions` (`JSONB`).

---

## 2. Candidate Models Comparison

| Model / Candidate | Dataset | Architecture | Features | Classes | Performance Evidence | License | SHAP / LIME Compatibility | Integration Difficulty | Limitations |
|---|---|---|---|---|---|---|---|---|---|
| **A1. Pretrained `pop123ux/pcap-ml-traffic-classifier` (`cicids_catboost.cbm`)** | CIC-IDS2017 (all 8 daily CSVs, ~2.8M flows) | CatBoost `1.2.10` binary classifier (`493` trees, `depth=6`, `auto_class_weights='Balanced'`) | **76** `float_features` in `cicids_catboost.json` (Title Case, includes duplicate `Fwd Header Length.1`; omits `Flow Bytes/s` & `Flow Packets/s` despite README claiming 78) | Binary only (`0` Benign, `1` Malicious) | Reported on random 30% stratified hold-out (848,363 flows from same 8-day capture): Benign F1 `0.999`, Malicious P `0.995` / R `1.000` / F1 `0.997` | MIT (model & code); underlying CIC-IDS2017 dataset has UNB academic/research terms | `shap.TreeExplainer` compatible (CatBoost binary) | **High / Unsafe as-is** due to column-name, duplicate-column, unit ($10^6\times$), and extractor-bug mismatches with `cicflowmeter==0.5.0` | Random hold-out from same capture does **not** prove cross-network generalization; no multi-class attack family for US11/US12; training drops `inf`/`NaN` rows; inherited CIC-IDS2017 labeling noise |
| **A2. `pop123-ux/pcap-ml-traffic-classifier` (`app.py` packet pipeline)** | User-supplied labeled benign/malicious PCAP pairs | CatBoost binary classifier (`depth=3`, `l2_leaf_reg=5`, `auto_class_weights='Balanced'`) | 4 raw packet-level features (`packet_size`, `ttl`, `protocol`, `tcp_flags`) via Scapy | Binary only (`0` / `1`) | No standardized cross-dataset benchmark reported | MIT | `shap.TreeExplainer` compatible | Low standalone, **incompatible** with WITNESS flow architecture | Packet-level rather than flow-level (`flow_predictions`, `total_flows`); ignores temporal/IAT/rate statistics; high overfitting to capture TTL/network topology |
| **B1. Custom CatBoost trained with WITNESS's exact extractor (Recommended — Pending Team Validation)** | Approved labeled dataset (candidate: CIC-IDS2017 raw PCAPs / LYCOS-corrected labels, validated cross-dataset) | `CatBoostClassifier` (`catboost==1.2.10`, oblivious trees) | Exact `cicflowmeter==0.5.0` (or team-approved extractor) numeric flow features, no duplicate columns, explicit metadata separation | Multi-class (mapped to `normal`/`suspicious` + detailed `predicted_class`) or binary | To be measured during **WIT-46** after **WIT-45** & **WIT-44** approval (no fabricated metrics) | Code/weights owned by WITNESS; bound by chosen training dataset terms | Native `shap.TreeExplainer` (`RAW` log-odds or multi-class margins, fast per-flow execution; verified with `catboost==1.2.10` + `shap==0.54.1`) | **Medium** (requires raw-PCAP feature re-extraction in WIT-45/46, eliminates train-serve skew) | Requires re-extracting flows from raw PCAPs using WITNESS's pinned extractor so training and inference semantics match |
| **B2. LightGBM / XGBoost / Random Forest (Baseline candidates)** | Same approved flow dataset | GBDT / Bagged decision trees | Same extracted flow feature vector | Binary or multi-class | To be benchmarked against B1 in WIT-46 if needed | MIT / Apache-2.0 / BSD-3-Clause | `shap.TreeExplainer` compatible | Medium (requires adding `lightgbm` or `xgboost` to `engine/requirements*.txt` if selected over CatBoost; `scikit-learn==1.9.1` already installed for RF) | `catboost==1.2.10` and `libgomp1` are already pinned in `engine`; switching adds dependency/schema churn without clear benefit unless benchmarked superior |
| **B3. Logistic Regression / MLP (Linear / Neural baseline)** | Same approved flow dataset | Linear classifier or multi-layer perceptron | Standardized/scaled numeric flow features | Binary or multi-class | Generally lower tabular NIDS accuracy vs GBDTs on heavy-tailed flow distributions | BSD-3-Clause (`scikit-learn`) | LIME or `shap.LinearExplainer` / `KernelExplainer` (slow for MLP) | Medium | Requires strict feature scaling and outlier clipping; `KernelExplainer` is prohibitively slow per flow for SHAP |

---

## 3. Candidate Datasets Comparison

| Dataset | Provenance & Availability | License / Terms | Native Format & Extractor | Attack Coverage / Classes | Key Strengths | Known Limitations & Risks |
|---|---|---|---|---|---|---|
| **CIC-IDS2017** (Recommended primary source — **raw PCAPs + corrected labels**, Pending Team Validation) | UNB Canadian Institute for Cybersecurity (CSE + CIC), July 3–7, 2017 (5 days, ~2.8M flows in 8 CSVs) | Free for academic & research use with required UNB CIC citation (Sharafaldin et al., 2018) | Raw PCAPs + Java CICFlowMeter-V3 CSVs (78 features + `Label`, duplicate `Fwd Header Length` column) | Benign + 14 attack labels (DoS Hulk/GoldenEye/Slowloris/Slowhttptest, DDoS, PortScan, FTP/SSH Patator, Bot, Web XSS/SQLi/BruteForce, Infiltration, Heartbleed) | Rich enterprise-style multi-day captures; raw PCAPs allow re-extraction with WITNESS's exact extractor; widely comparable baseline | Original CSVs suffer from CICFlowMeter-V3 flow-splitting bugs, timestamp/ground-truth mislabeling, duplicate `Fwd Header Length.1`, `Inf`/`NaN` division-by-zero rows, and 2017 traffic patterns |
| **LYCOS-IDS2017** | Rosay et al. (re-processed from CIC-IDS2017 raw PCAPs using LycoSTand) | Open academic release (with UNB CIC + Rosay et al. citations) | 77-feature flow CSVs (LycoSTand extractor) | Same CIC-IDS2017 scenarios with corrected flow boundaries & labels | Fixes CICFlowMeter-V3 timeout/labeling bugs and removes leakage/duplicates | Uses LycoSTand features rather than Python `cicflowmeter==0.5.0`; requires either adopting LycoSTand at inference or aligning labels to WITNESS flows |
| **CSE-CIC-IDS2018** (Recommended secondary cross-dataset benchmark) | UNB CIC + CSE on AWS testbed (10 days, >16M flows) | UNB academic/non-commercial research license | Raw PCAPs + Java CICFlowMeter-V3 CSVs (~80 features) | Benign + Brute-force, DoS, DDoS, Web, Botnet, Infiltration, Heartbleed | Larger topology (420 victim PCs, 30 servers); strong out-of-distribution generalization benchmark for a CIC-IDS2017-trained model | Very large raw PCAP footprint (hundreds of GB); shares Java CICFlowMeter-V3 CSV artifacts if pre-extracted CSVs are used directly |
| **UNSW-NB15** | Cyber Range Lab, UNSW Canberra (IXIA PerfectStorm) | Free for academic research; commercial use requires UNSW permission | Raw PCAPs + 49 Argus/Bro-IDS CSV features | Benign + 9 families (Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, Worms) | Synthetic + real background mix; complementary attack taxonomy | Pre-extracted CSV schema (49 Argus/Bro features) is incompatible with CICFlowMeter without re-extracting from raw PCAPs |
| **CICIoT2023** | UNB CIC (105 physical IoT devices) | Open distribution (CC BY 4.0 on public mirrors; cite UNB CIC) | Raw PCAPs + 47 preprocessed flow/packet CSV features | 33 attacks across 7 groups (DDoS, DoS, Recon, Web, BruteForce, Spoofing, Mirai) | Permissive license and modern traffic | IoT-specific device profile; pre-extracted 47-feature CSV does not match CICFlowMeter 76-feature schema |

---

## 4. Empirical Audit: `cicflowmeter==0.5.0` vs. Sprint 1 & Pretrained Schemas

Direct inspection of the pinned `cicflowmeter==0.5.0` wheel and `pop123ux/pcap-ml-traffic-classifier` (`cicids_catboost.json`) in the WITNESS engine environment (Python `3.12.16`) established the following verified facts:

### 4.1 Sprint 1 Provisional Schema vs. Flow Extraction Schema

- Sprint 1 (`engine/app/main.py`) currently implements **packet-level** validation and preview (`PREVIEW_COLUMNS`: `Packet`, `Timestamp (UTC)`, `Source IP`, `Destination IP`, `Protocol`, `Length`), **not** flow-level CSV extraction.
- `cicflowmeter==0.5.0` emits **82 columns** per flow row:
  - **6 flow-identity / metadata columns (non-feature)**: `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `timestamp`
  - **76 numeric flow-feature columns (snake_case)**: `flow_duration`, `flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`, `tot_fwd_pkts`, `tot_bwd_pkts`, `totlen_fwd_pkts`, `totlen_bwd_pkts`, `fwd_pkt_len_*` (4), `bwd_pkt_len_*` (4), `pkt_len_*` (5), `fwd_header_len`, `bwd_header_len`, `fwd_seg_size_min`, `fwd_act_data_pkts`, `flow_iat_*` (4), `fwd_iat_*` (5), `bwd_iat_*` (5), `fwd_psh_flags`, `bwd_psh_flags`, `fwd_urg_flags`, `bwd_urg_flags`, `fin_flag_cnt`, `syn_flag_cnt`, `rst_flag_cnt`, `psh_flag_cnt`, `ack_flag_cnt`, `urg_flag_cnt`, `ece_flag_cnt`, `down_up_ratio`, `pkt_size_avg`, `init_fwd_win_byts`, `init_bwd_win_byts`, `active_*` (4), `idle_*` (4), `fwd_byts_b_avg`, `fwd_pkts_b_avg`, `bwd_byts_b_avg`, `bwd_pkts_b_avg`, `fwd_blk_rate_avg`, `bwd_blk_rate_avg`, `fwd_seg_size_avg`, `bwd_seg_size_avg`, `cwr_flag_count`, `subflow_fwd_pkts`, `subflow_bwd_pkts`, `subflow_fwd_byts`, `subflow_bwd_byts`.

### 4.2 Why Pretrained `cicids_catboost.cbm` Cannot Be Used Blindly with `cicflowmeter==0.5.0`

1. **Column Name & Count Discrepancy**: `cicids_catboost.json` expects **76** Title-Case columns (`Destination Port`, `Flow Duration`, `Total Fwd Packets`, ...) including pandas' duplicate artifact `Fwd Header Length.1`, while omitting `Flow Bytes/s` and `Flow Packets/s`. `cicflowmeter==0.5.0` outputs snake_case names, emits `flow_byts_s` and `flow_pkts_s`, and has no `Fwd Header Length.1`.
2. **1,000,000x Unit Mismatch**: In `cicflowmeter==0.5.0` (`cicflowmeter/features/packet_time.py`), `flow_duration`, `flow_iat_*`, `fwd_iat_*`, `bwd_iat_*`, `active_*`, and `idle_*` are computed in **seconds** (`float(packet.time - first_packet_time)`). In Java CICFlowMeter / CIC-IDS2017 CSVs, those 22 timing columns are in **microseconds**. Feeding `cicflowmeter==0.5.0` output into a model trained on CIC-IDS2017 CSVs without unit alignment silently shifts 22 features by $10^6$.
3. **Extractor Implementation Differences**:
   - `cicflowmeter==0.5.0` (`cicflowmeter/flow.py`) assigns `data["cwr_flag_count"] = data["fwd_urg_flags"]` (a known upstream bug).
   - `cicflowmeter==0.5.0` (`cicflowmeter/features/context/__init__.py`) only keys **IPv4 TCP/UDP** packets (`packet["IP"]`, `"TCP"`/`"UDP"`); IPv6, ICMP, and ARP packets are ignored during flow aggregation even though WITNESS capture validation (`engine/app/main.py`) accepts them.
   - The `cicflowmeter` CLI (`cicflowmeter.sniffer:main`) fails in `0.5.0` due to a positional argument bug in `create_sniffer(...)` (`AttributeError: 'bool' object has no attribute 'split'`) and passes `filter="ip and (tcp or udp)"` to Scapy's `AsyncSniffer`, which requires `tcpdump` (not installed in `engine/Dockerfile`). Invoking Scapy's `PcapReader` (already used by WITNESS for `.pcap` and `.pcapng`) directly into `cicflowmeter.flow_session.FlowSession` avoids both the broken CLI entrypoint and `tcpdump`, while supporting both `.pcap` and `.pcapng`.
4. **Silent Row Dropping & Missing Multi-Class Labels**: `load_pretrained.py` silently drops `inf`/`NaN` rows (violating WIT-9 observation-count reconciliation) and predicts binary `0`/`1` only (lacking detailed attack classes for US11/US12).

---

## 5. Recommended Approach & Dataset (PENDING TEAM VALIDATION)

1. **Recommended Model Approach — Option B1**: Train a custom **`CatBoostClassifier`** (`catboost==1.2.10`) inside the WIT-46 pipeline, paired with native **`shap.TreeExplainer`** (`shap==0.54.1`) in `RAW` output space.
   - *Why not adopt `pop123ux/cicids_catboost.cbm` directly?* It introduces severe train-serve skew ($10^6\times$ timing unit mismatch, duplicate column artifact, unverified preprocessing, binary-only output, same-dataset hold-out evaluation).
   - *Multi-class vs. binary*: Prefer **multi-class classification** (e.g., `BENIGN` plus grouped attack families: `DoS`, `DDoS`, `PortScan`, `BruteForce`, `Botnet`, `WebAttack`, `Infiltration`) mapped deterministically to `normal` (`BENIGN`) vs. `suspicious` (`MALICIOUS`) so US11 has a clear binary decision without erasing the detailed `predicted_class` needed by US12.
2. **Recommended Dataset — Option D1**: **CIC-IDS2017 raw PCAPs** (with corrected ground-truth labels reconciled against LYCOS/Distrinet errata) **re-extracted using the exact WITNESS flow extractor**, supplemented by **CSE-CIC-IDS2018** (or held-out capture days) as an out-of-distribution generalization benchmark.
   - Note: Both CIC-IDS2017 and CSE-CIC-IDS2018 carry **academic/research-only** terms from UNB CIC and require formal citation. If WITNESS requires unrestricted commercial redistribution later, an alternative license-clean dataset or internally generated lab captures must be approved.

---

## 6. Proposed Evaluation Protocol

To prevent data leakage and avoid misleading random-holdout scores:

1. **Leakage-Free Splitting Strategy**:
   - **Never** split flows randomly across the entire combined dataset when multiple flows belong to the same session, host pair, or attack burst.
   - Use **day-wise / scenario-wise group splits** (e.g., hold out unseen attack days or distinct capture files/source-host groups) so train, validation, and test partitions contain disjoint capture sessions.
   - Reserve an additional **cross-dataset evaluation** (e.g., model trained on CIC-IDS2017 evaluated on CSE-CIC-IDS2018 or unseen PCAPs) to measure real generalization drop.
2. **Deterministic Preprocessing Fit**:
   - Fit any imputer/encoder/scaler **strictly on the training fold**; save the fitted artifact and its SHA-256 hash (`preprocessing_sha256` in `model_versions`) for identical inference execution.
   - Exclude non-generalizing identifiers (`src_ip`, `dst_ip`, `src_port`, `timestamp`) from model features (`dst_port` inclusion must be explicitly decided by the team due to port-memorization risk).
3. **Required Metrics (aligned with `model_evaluations`)**:
   - Binary operating-point confusion matrix (`TP`, `TN`, `FP`, `FN`) and false-positive rate per 1,000 benign flows.
   - Macro-averaged and per-class Precision, Recall, and F1-score (to expose rare-class failures such as `Botnet` or `Infiltration`).
   - `ROC-AUC` and `PR-AUC` (Precision-Recall AUC is essential under class imbalance).
   - Threshold calibration on the validation fold (never tuned on the test set).
4. **Reproducibility & Versioning**:
   - Fixed random seed (`random_seed`), recorded Git commit/code version, dataset version/hashes, and JSON evaluation report stored alongside model artifacts.

---

## 7. Risks & Limitations

- **Generalization gap**: Models trained on 2017 lab traffic (`CIC-IDS2017`) degrade on modern encrypted TLS 1.3 traffic, QUIC/HTTP3, or unseen corporate topologies.
- **Extractor blind spots**: `cicflowmeter==0.5.0` drops non-IPv4 and non-TCP/UDP flows (IPv6, ICMP, ARP) and exhibits the `cwr_flag_count` bug; if IPv6/ICMP detection is required, the extractor must be upgraded or replaced before WIT-46 training.
- **Temporal drift & class imbalance**: Rare attack classes (`Heartbleed`, `Infiltration`, `Web Attack`) have very small support; macro F1 must be inspected alongside overall accuracy.
- **Explainability caveat**: SHAP `TreeExplainer` values explain feature contributions to the model's log-odds output (`RAW` space), **not** causal root-cause proof of an intrusion.

---

## 8. Questions Requiring Collective Team Validation

Before **WIT-44** is marked approved and **WIT-45 / WIT-46 / WIT-9 / WIT-11** are finalized, the team must validate:

1. **Extractor choice**: Do we keep `cicflowmeter==0.5.0` (via direct `PcapReader` + `FlowSession` integration) and re-extract training data from raw PCAPs, or switch to another extractor (e.g., Java CICFlowMeter / LycoSTand) inside `engine/Dockerfile`?
2. **Feature inclusion**: Should `dst_port` and `protocol` be included as model features, or excluded to avoid memorizing lab port assignments? Should `cwr_flag_count` be excluded due to the `cicflowmeter==0.5.0` bug?
3. **Target taxonomy (US11 + US12)**: Should the model output **multi-class** attack labels mapped to `normal`/`suspicious`, and if so, should `flow_predictions` receive an additive Flyway migration (e.g., `V10`) to persist `predicted_class` alongside `predicted_label` (`BENIGN`/`MALICIOUS`)?
4. **Dataset approval & licensing**: Does the team confirm **CIC-IDS2017** (with academic citation and corrected labels) as the primary WIT-45/WIT-46 training dataset, and which external dataset/captures will serve for cross-domain testing?
5. **SHAP execution policy**: Should SHAP explanations be computed synchronously during classification or asynchronously / on-demand for `MALICIOUS` flows only (to bound latency on large captures)?
