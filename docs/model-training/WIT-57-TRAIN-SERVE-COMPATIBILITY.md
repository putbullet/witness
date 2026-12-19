# WIT-57 (T23) — Train–Serve Semantic Compatibility Audit

**Date:** 2026-12-19  
**Branch:** `feature/WIT-57-catboost-training-xai-fixtures`  
**Audited Model & Schema:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`witness-scan-no-win-58-v1`)  
**Audited Components:** `engine/training/prepare_v1_2_corpus.py`, `engine/training/train.py`, `engine/training/witness_v1_2_config.json`, `engine/app/services/cic_unsw_extractor.py`, `engine/app/services/schemas.py`, `engine/app/services/preprocessing.py`, `engine/app/services/predictor.py`, `engine/app/main.py`

---

## 1. Executive Decision

**Safe to reuse `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` for IPv4 TCP/UDP flow inference.**  
Training corpus generation (`prepare_v1_2_corpus.py`) and FastAPI serving (`prepare_capture_flows` -> `extract_cic_unsw_to_csv(..., feature_profile="witness_v1_2")`) execute the **exact same Python flow extractor (`cic_unsw_extractor.py`)** and **shared `FlowPreprocessor` contract (`preprocessing.py`)**, eliminating the legacy Java-vs-Python CICFlowMeter unit/length mismatches and Subflow discrepancies present in `v1.0.0` / `v1.1.0`.

No critical unresolved train–serve semantic skew remains on the `witness-scan-no-win-58-v1` path. Three low/medium operational & scope items are explicitly documented in Section 5 below.

---

## 2. Full Training vs. Runtime Inference Comparison

| Property | Training Pipeline (`prepare_v1_2_corpus.py` + `train.py`) | Runtime Inference (`main.py` + `cic_unsw_extractor.py` + `preprocessing.py` + `predictor.py`) | Parity Status |
|---|---|---|---|
| **Feature names** | `58` columns of `WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS` (`schemas.py`) stored in `manifest.json["feature_schema"]` | `FlowPreprocessor` validates `manifest.feature_schema`; `CatBoostPredictor` checks `classifier.feature_names_ == manifest.feature_schema` | **Exact Match** |
| **Feature ordering** | `train.py` selects `list(config.feature_columns)` in strict index order | `FeatureSchemaContract(strict_column_order=bool(manifest.feature_schema_version))` rejects reordered columns (`SCHEMA_INVALID_ORDER`) | **Exact Match** |
| **Data types** | `pd.to_numeric(..., errors="raise").astype(np.float64)`; booleans disallowed (`SCHEMA_TYPE_ERROR`) | Identical `FlowPreprocessor.prepare_dataframe` conversion + `CatBoostPredictor` checks `isinstance(val, bool)` and casts `float(raw_val)` | **Exact Match** |
| **Packet counts** | `CicUnswFlow`: bidirectional `Total Fwd Packet`, `Total Bwd packets`, `Fwd Act Data Pkts` from Scapy `PcapReader` + `cicflowmeter` direction key | Identical `CicUnswFlow` accumulator in `cic_unsw_extractor.py` (`witness_v1_2` profile) | **Exact Match** |
| **Packet sizes** | L4 TCP/UDP payload bytes (`max(0, ip_total_len - ip_hdr_len - l4_hdr_len)`); sample std/variance `ddof=1` when `n > 1`, `0.0` otherwise | Identical `_packet_l4_info` + `_sample_stats` implementation | **Exact Match** |
| **Flow durations** | `max(0.0, latest_us - start_us)` in integer microseconds; `FLOW_TIMEOUT_US = 120_000_000.0` (`120 s` from flow `start_us`), RST / double-FIN+ACK teardown | Identical `CicUnswFlow.duration_us` and expiration/teardown conditions | **Exact Match** |
| **Rate calculations** | `tot_len / dur_s`, `tot_pkts / dur_s`, `tot_fwd / dur_s`, `tot_bwd / dur_s` where `dur_s = dur_us / 1e6`; explicitly `0.0` if `dur_s == 0` | Identical division + `0.0` zero-duration fallback (`cic_unsw_extractor.py` lines 336–359) | **Exact Match** |
| **Time units** | Microseconds (`float(packet.time) * 1_000_000.0`) for `Flow Duration`, `IAT`, `Active`, `Idle` | Identical microsecond scaling (`cic_unsw_extractor.py` lines 115, 180) | **Exact Match** |
| **Missing-value handling** | `X_train_raw` replaces `+/-inf` with `NaN`; fits `SimpleImputer(strategy="median")` on `X_train` only; exports `-preprocessor.joblib` + SHA-256 | Verifies `preprocessing_sha256` with `hmac.compare_digest`; loads `.joblib`; replaces `+/-inf` with `NaN` (`IMPUTE_WITH_ARTIFACT`), calls `transform()`, fails closed if non-finite remains | **Exact Match** |
| **Zero-duration & 1-pkt handling** | 1-packet & `dur_us == 0` flows retained (`is_single_packet = 1.0`, `normalize_zero_duration_rates` sets non-finite rates to `0.0`) | 1-packet flows preserved end-to-end (`require_non_empty=True`, rate fields emitted as `0.0`, `Flow Duration = 0`) | **Exact Match** |
| **TCP flags** | Raw noisy CIC-UNSW CSV flag columns (`FIN/SYN/RST/...`) excluded; `5` Scapy-verified features (`is_tcp`, `tcp_syn_only`, `tcp_has_rst`, `tcp_has_fin`, `tcp_syn_ack_ratio`) used | Same `excluded_columns` list drops raw flag columns; identical `_attach_v1_2_features` computes the `5` transport indicators | **Exact Match** |
| **Subflow features** | All `4` `Subflow *` columns (`CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS`) **excluded** | Listed in `excluded_columns` and dropped before preprocessing/classification | **Resolved / Excluded** |
| **Protocol representation** | Non-feature metadata column `protocol`; binary `is_tcp = (1.0 if protocol == 6 else 0.0)`; IPv4 TCP/UDP only (`IPv6/ICMP/ARP/IGMP` counted in coverage & skipped) | Identical metadata isolation + `is_tcp` + `CaptureCoverage` protocol telemetry in `main.py` | **Exact Match** |
| **Port representation** | `src_port`, `dst_port` strictly kept in `metadata_columns` (`CICFLOWMETER_0_5_0_METADATA_COLUMNS`); **never** model features | Excluded from CatBoost inputs; preserved only as observation metadata (`ObservationMetadata`) | **Exact Match** |
| **Label mapping** | `target_mode: "binary"`, `BENIGN -> BENIGN`, `ATTACK -> MALICIOUS`, `class_to_index = {"ATTACK": 0, "BENIGN": 1}`, `calibration_method: "none"`, `decision_threshold = 0.54` | Binary threshold check `malicious_probability >= 0.54`; maps `"BENIGN"` (`normal`/`Normal`) vs `"MALICIOUS"` (`suspicious`/`Suspicious`); uncalibrated score | **Exact Match** |

---

## 3. Specific Technical Decisions Documented

### A. Subflow Feature Decision (`Subflow Fwd Packets`, `Subflow Bwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Bytes`)
- **Finding:** Upstream Java `CICFlowMeter-V3` (`CIC-IDS2017`) emitted full packet/byte totals on sub-second (`< 1s`) flows, whereas `Java CICFlowMeter-V4` / `CIC-UNSW-NB15` `Data.csv` and `cic_unsw_extractor.py` initialize `sf_count = 0` and emit `0` when no `1.0s` subflow gap occurs (`cic_unsw_extractor.py` lines 157, 309–312).
- **Decision:** Keep all 4 `Subflow *` columns **removed** (`CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS` in `schemas.py`), retaining the remaining `49` unambiguous statistics (`INVARIANT_49`). Neither training nor online inference for `v1.2.0` feeds Subflow features into CatBoost.

### B. Single-Packet & Zero-Duration Flows Policy
- **Finding:** Legacy `v1.1.0` CSV training corpora contained zero 1-packet flows and dropped zero-duration rows whose `Flow Bytes/s` or `Flow Packets/s` evaluated to `inf`/`NaN`, breaking single-packet SYN scan detection (`131,147/131,148` missed on `CTU-IDSEVAL-6 portscan-3`).
- **Decision:** Preserve all 1-packet (`Total Fwd Packet + Total Bwd packets == 1`) and `Flow Duration == 0` flows during both corpus extraction and online serving, explicitly defining zero-duration rates (`Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`) as `0.0` (`cic_unsw_extractor.py` + `normalize_zero_duration_rates`) and explicitly encoding `is_single_packet`, `has_bwd_response`, and `zero_payload_flow`.

### C. Causal 10-Second Host-Window Features (`SCAN63`) Ablation Decision
- **Decision:** Although `cic_unsw_extractor.py` also computes `5` strictly causal trailing 10s host-window features (`WITNESS_CAUSAL_WINDOW_FEATURES`), `v1.2.0` intentionally **excludes** them (`witness-scan-no-win-58-v1`) because 4-fold LODO and 5-fold SGKF showed vertical `nmap_OS_scan` recall dropped from `1.000` to `0.9076` and 5-fold Macro F1 dropped from `0.8497` to `0.8319`. They remain dropped safely via `excluded_columns` at runtime.

---

## 4. Discrepancies Found & Status

| Issue / Finding | Severity | Resolution / Decision | Status |
|---|---|---|---|
| **Line-ending (`CRLF` vs `LF`) SHA-256 divergence on Windows vs Linux Docker** | **Medium (Operational)** | `manifest.json` hashes to `a50548bc...` under LF (Linux Docker/CI) and `84890e2b...` under CRLF (Windows Git checkout). `test_registered_model_pipeline.py` already handled LF canonicalization for `manifest.json` (PR #42), and in WIT-57 was updated to also check canonical LF SHA-256 on `witness_v1_2_reference.csv` (`d98f0444...`). Ops `.env` inside Docker Linux must pin the Linux LF `manifest.json` digest (`a50548bc...`), whereas Windows-local `.env` uses `84890e2b...` if mounted directly with CRLF. | **Resolved in tests / Documented for Ops** |
| **Docstring typo in older report for `tcp_syn_ack_ratio`** | **Low (Docs only)** | `WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md` prose wrote `SYN / (ACK + 1.0)`, whereas both `schemas.py` (`SYN / max(ACK, 1.0)`) and `cic_unsw_extractor.py` (`syn_cnt / max(ack_cnt, 1)`) execute `max(ACK, 1.0)` identically. Zero code skew. | **Documented** |
| **`witness_v1_2_config.json` `source_path` points to machine-local scratch CSV** | **Low (Reproducibility)** | `corpus_v1_2_scan58_clean.csv` is stored locally under an author scratch directory rather than a tracked repo fixture (`25` disjoint external PCAPs must be fetched via `prepare_v1_2_corpus.py`). Left untouched rather than inserting fake paths; `config.yaml` intentionally stays `BLOCKED_PENDING_WIT_44_AND_WIT_45`. | **Documented** |
| **Legacy `cicflowmeter_0_5_0` CLI profile exists in `flow_extractor.py`** | **Low (Non-v1.2 path)** | Upstream `cicflowmeter==0.5.0` outputs seconds and L2 bytes and fails on CLI. `prepare_capture_flows` routes `witness-scan-no-win-58-v1` strictly to `feature_profile="witness_v1_2"` (`cic_unsw_extractor.py`). Legacy profile only applies to unapproved raw `cicflowmeter_0_5_0` unit tests. | **Safely Isolated** |
| **IPv6 / ICMP / ARP / IGMP scope boundary** | **Medium (Model scope)** | IPv4 TCP/UDP flows only; unsupported frames are skipped cleanly and surfaced in `CaptureCoverage` telemetry (`main.py`) instead of producing corrupted vectors. | **Accepted & Transparently Telemetry-Tracked** |

---

## 5. Compatibility Verdict

- **Safe for serving `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`:** **Yes** — 100% shared extractor, schema contract, missing-value imputer artifact, zero-duration rule, and label mapping between training and serving.
- **Official retraining required now:** **No** — no unresolved semantic incompatibility exists in `v1.2.0`, and retraining without new approved data changes is explicitly unwarranted.
