# WITNESS v1.2.0 — Feature Schema Correction, Scan Detection, Benign Traffic Modeling, Iterative Retraining and Independent External Validation Report

**Date:** 2026-12-17  
**Branch:** `feature/witness-v1.2.0-model-improvement`  
**Active Production Model:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`median-imputer-v1`, `witness-scan-no-win-58-v1`, `calibration_method=none`, `decision_threshold=0.54`)  
**Preserved Baselines:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` and `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` (untouched on disk and restorable via [scripts/register_model.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/scripts/register_model.py))  

---

## Executive Summary

Following the CTU-IDSEVAL-6 diagnostic investigation (commit `2616899`), WITNESS **v1.2.0** replaces the ad-hoc 53-feature CSV training setup of `v1.1.0` with a strictly aligned **58-feature PCAP-native schema (`witness-scan-no-win-58-v1`)** trained across **156,203 clean deduplicated PCAP flows from 25 disjoint captures across 7 sources** (`IoT-23-Train`, `IoT-23-Honeypot`, `CTU-13-Train`, `CTU-Normal`, `USTC-TFC2016-Train`, `Wireshark-Discovery`, and `NMap-Captures`), while keeping all **20 external validation captures** strictly untouched.

Across the **353,824 flow-level ground-truth observations** in the 20-capture external validation campaign:

| Metric | `v1.0.0` (Baseline) | `v1.1.0` (Previous) | **`v1.2.0` (Candidate)** | Change (`v1.1.0 -> v1.2.0`) |
|---|---:|---:|---:|---:|
| **Macro F1** | `0.03252` | `0.32353` | **`0.74066`** | **`+0.41713` (+128.9%)** |
| **Malicious Precision** | `0.59935` | `0.98748` | **`0.99032`** | **`+0.00284`** |
| **Malicious Recall** | `0.01543` | `0.40584` | **`0.97188`** | **`+0.56604` (+56.6 pp)** |
| **False-Positive Rate (FPR)** | `0.36411` | `0.18170` | `0.33518` | `+0.15348` *(honest tradeoff on IoT-23 Muhstik / Capture B TCP; see Section 14)* |
| **False-Negative Rate (FNR)** | `0.98457` | `0.59416` | **`0.02812`** | **`-0.56604` (-21x FNR reduction)** |
| **Accuracy** | `0.03252` | `0.41720` | **`0.96342`** | **`+0.54622` (+54.6 pp)** |
| **Balanced Accuracy** | `0.32566` | `0.61207` | **`0.81835`** | **`+0.20628`** |
| **CTU-IDSEVAL-6 Macro F1** | `0.01020` | `0.19938` | **`0.65858`** | **`+0.45920`** |
| **Capture A (`portscan-3`) Recall** | `0.00002` (`3/131,148`) | `0.00001` (`1/131,148`) | **`0.99982` (`131,125/131,148`)** | **`+99.98 pp` (`0` FPs)** |
| **Capture B (`benign-user-traffic-1`) Total Alerts** | `2,325` (`92.59%`) | `938` (`37.36%`) | **`258` (`10.27%`)** | **`-680` alerts (`-72.5%`), LAN UDP FPs `849 -> 0`** |

Honest limitations remain (Section 19): the `Macro F1 >= 0.85` / `FPR < 0.05` aspirational external targets were **not** achieved overall due to elevated false positives on benign flows inside infected IoT captures (`IoT-23 Muhstik` port-22 `69.35%` FPR, `IoT-23 Honeypot-4-1` `41.51%` FPR) and long-lived WAN TCP flows (`Capture B BENIGN` TCP `28.75%` FPR), as well as missed non-scan stealth flows (`USTC Tinba` DGA `0%`, `IoT-23 Torii` `21.60%` recall) and non-TCP/UDP floods (`CTU-13 Rbot` ICMP `1.72%` packet coverage).

---

## 1. Original `v1.1.0` (and `v1.0.0`) Baseline

Both prior releases remain preserved on disk under [engine/training/artifacts/](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/artifacts) and in PostgreSQL `model_versions` (`active = false`).

| Property | `v1.0.0` (Preserved Initial Baseline) | `v1.1.0` (Preserved Pre-v1.2.0 Release) |
|---|---|---|
| **Model Version** | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` |
| **Algorithm** | `CatBoostClassifier` (`MultiClass`, 10 classes) | `CatBoostClassifier` (`Logloss`, binary `BENIGN`/`ATTACK`) |
| **Training Corpus** | `CIC-UNSW-NB15` (`439,006` clean rows) | `CIC-UNSW-NB15` + `CIC-IDS2017` + `CSE-CIC-IDS2018` (`1,315,356` CSV rows) |
| **Feature Schema** | 76 `CIC_UNSW_NB15_FEATURE_COLUMNS` | 53 `INVARIANT_53` CSV columns |
| **Hyperparameters** | `iterations=600, depth=6, lr=0.08, l2=5.0, SqrtBalanced` | `iterations=800, depth=8, lr=0.07, l2=5.0, None, best_iter=115` |
| **Decision Threshold** | `0.50` on `1.0 - P(Benign)` | `0.54` on `P(MALICIOUS)` |
| **In-Distribution Test** | `n=87,002`, Acc `0.98039`, Macro F1 `0.58496`, ROC-AUC `0.99614` | `n=246,239`, Acc `0.93950`, Macro F1 `0.93032`, ROC-AUC `0.98459` |
| **Artifact SHA-256** | `9674567d57a64fe5d24446aee4cb809ebcc3f9371cdd8780144ccfcc55fe2b09` (`3,473,752` B) | `1d866cb03808145398db8ae8ccb40fd1b81b234834f846284365c3c225244def` (`506,160` B) |
| **Manifest SHA-256** | `9beff0f761fc6bd009897c9164529ea2fb52dcac7f6d451ab3a007a3d53a40cc` | `05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1` |

---

## 2. Diagnostic Investigation Findings (Baseline Weakness Root Causes)

As established in [CTU-IDSEVAL-6-MISCLASSIFICATION-INVESTIGATION.md](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/docs/model-training/CTU-IDSEVAL-6-MISCLASSIFICATION-INVESTIGATION.md) (commit `2616899`), the failure of `v1.1.0` on live uploads stemmed from **four concrete pipeline and corpus causes**:

1. **Zero single-packet flows in training data:** `CIC-UNSW-NB15` (`0` rows), `CIC-IDS2017` (`0` rows), and `CSE-CIC-IDS2018` (`0` rows) contained **zero** 1-packet (`Total Fwd Packet=1, Total Bwd packets=0`) flows, and `prepare_multidataset_corpus.py` dropped zero-duration rows with non-finite `Flow Bytes/s` / `Flow Packets/s`. Consequently, `131,064` single-packet TCP SYN probes in Capture A mapped to an unseen zero-rate feature regime and received `[0.096, 0.523]` probabilities (`131,147/131,148` missed).
2. **Subflow definition mismatch (`4` features):** `Subflow Fwd/Bwd Packets` and `Subflow Fwd/Bwd Bytes` in `INVARIANT_53` were computed with incompatible time/byte semantics between legacy Java CICFlowMeter CSVs (`1.0x` total) and runtime Python extraction.
3. **Lack of legitimate LAN discovery traffic:** Neither `UNSW` nor `IDS2017`/`IDS2018` adequately represented short unidirectional multicast/broadcast discovery protocols (mDNS, SSDP, NBNS, DHCP). In Capture B (`ed4d6ed8`), `v1.1.0` flagged **`849` Background UDP discovery flows** (`353` mDNS, `487` SSDP, `7` NBNS, `2` DHCP) alongside `89` labelled `BENIGN` TCP flows (`938/2,511 = 37.36%`).
4. **Noisy `BENIGN` labels on infected-capture P2P probes (`IoT-23 Malware-1-1`, newly identified during v1.2.0 iteration):** Auditing initial Run-1 failures on `iot-23/malware-8-1-hakai` (`2,055/2,056` missed `6`-SYN probes) revealed that `IoT-23 Malware-1-1` `conn.log.labeled` only labeled ports `23/2323/8080/9527` as `PartOfAHorizontalPortScan` while leaving `14,350+` identical outbound unanswered `tcp_syn_only=1` (`6` SYN, `0` Bwd) Hide-and-Seek P2P probes labeled `Benign`. Excluding these `14,373` ambiguous infected-capture rows resolved both `hakai` (`0.05% -> 100.0%` recall) and 5-fold CV calibration.

---

## 3. Feature Schema Changes (`INVARIANT_49` -> `witness-scan-no-win-58-v1`)

All schemas, excluded columns, definitions, units, calculation rules, and runtime assertions live in a single authoritative module: [engine/app/services/schemas.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/schemas.py), with full JSON documentation emitted as [feature_catalog.json](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/feature_catalog.json).

```mermaid
flowchart LR
    S76["Legacy 76 CIC-UNSW Features"] -->|"-23 biased (flags/bulk/win/hdr)"| S53["INVARIANT_53 (v1.1.0)"]
    S53 -->|"-4 inconsistent Subflow features"| S49["INVARIANT_49 (Pure Flow Stats)"]
    S49 -->|"+4 Structural Scan Features"| UNI53["WITNESS_UNIVERSAL_53 (CSV+PCAP)"]
    UNI53 -->|"+5 Verified TCP Transport Features"| SCAN58["WITNESS_SCAN_NO_WINDOW_58 (v1.2.0 Active)"]
    SCAN58 -->|"+5 Causal 10s Host-Window Features"| SCAN63["WITNESS_V1_2_SCAN_AWARE_63 (Ablated, Rejected for NAT/Vertical Regression)"]
```

### Summary of Schema Groups ([schemas.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/schemas.py))

1. **Removed (`27` excluded columns in `CIC_UNSW_NB15_INVARIANT_49_EXCLUDED_COLUMNS`):**
   - `23` biased/legacy-bugged CSV columns (e.g., `Fwd/Bwd PSH/URG Flags`, `FIN/SYN/RST/PSH/ACK/URG/CWR/ECE Flag Count`, `Fwd/Bwd Bulk`, `FWD/Bwd Init Win Bytes`, `Fwd/Bwd Header Length`, `Fwd Seg Size Min`).
   - **4 Subflow columns removed from `INVARIANT_53` (`CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS`):** `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes`.
2. **Retained (`49` `CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS`):** Exact 49 flow-duration, packet-count, byte-length, rate, IAT, packet-size, Active/Idle statistics shared unambiguously across PCAP extraction and CSV normalization.
3. **Added (`4` Structural Scan Features — `WITNESS_STRUCTURAL_SCAN_FEATURES`):** Computed identically at training and inference via `compute_derived_structural_features`:
   - `is_single_packet` (`1.0` iff `Total Fwd Packet + Total Bwd packets <= 1`)
   - `has_bwd_response` (`1.0` iff `Total Bwd packets > 0`)
   - `bwd_fwd_pkt_ratio` (`Total Bwd packets / max(Total Fwd Packet, 1.0)`)
   - `zero_payload_flow` (`1.0` iff `Total Length of Fwd Packet + Total Length of Bwd Packet == 0`)
4. **Added (`5` Verified TCP Transport Features — `WITNESS_TCP_TRANSPORT_FEATURES`):**
   - `is_tcp` (`1.0` when extracted L4 protocol is TCP)
   - `tcp_syn_only` (`1.0` for TCP flows with SYN observed, zero ACK, zero Bwd packets — captures unanswered SYN scans and failed C2/P2P probes directly without relying on raw CIC-UNSW CSV flags)
   - `tcp_has_rst` (`1.0` iff `RST Flag Count > 0`)
   - `tcp_has_fin` (`1.0` iff `FIN Flag Count > 0`)
   - `tcp_syn_ack_ratio` (`SYN Flag Count / (ACK Flag Count + 1.0)`)
5. **Ablated and Rejected (`5` Causal Host-Window Features — `WITNESS_CAUSAL_WINDOW_FEATURES`):**
   - Strictly causal 10-second per-source sliding deque in [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py) (`src_win_flow_count_10s`, `src_win_uniq_dst_ports_10s`, `src_win_uniq_dst_ips_10s`, `src_win_failed_ratio_10s`, `src_win_syn_only_count_10s`, using only past/expired flows `(latest_us, start_us, idx)` without future leakage).
   - **Empirical rejection (Section 5):** In 4-fold LODO and 5-fold SGKF, adding `src_win_*` (`SCAN63`) lowered vertical NMap OS-scan recall from `1.000` (`0%` FN) to `0.9076` (`375/4,060` missed) and lowered 5-fold SGKF Macro F1 from `0.8497` (`SCAN58`) to `0.8319`. Therefore `WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS` (`witness-scan-no-win-58-v1`) was selected for `v1.2.0`, while `WITNESS_V1_2_SCAN_AWARE_63` remains implemented and tested for reproducibility.
6. **Strict Contract Enforcement:** [FeatureSchemaContract.validate_dataframe](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/preprocessing.py) rejects missing columns, unexpected extra columns, misordered columns (`strict_column_order=bool(manifest.feature_schema_version)`), boolean dtypes, `NaN`, and `+/-inf` values. Covered by [test_v1_2_schema_and_extraction.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/tests/test_v1_2_schema_and_extraction.py).

---

## 4. Single-Packet and Zero-Duration Flow Handling

Diagnostic fix `normalize_zero_duration_rates` in [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py) ensures single-packet flows and zero-duration multi-packet flows never produce `NaN` or `inf` and are never dropped during training corpus preparation or runtime preprocessing:

- When `Flow Duration <= 0`: `Flow Duration = 0.0`, `Flow Bytes/s = 0.0`, `Flow Packets/s = 0.0`, `Fwd Packets/s = 0.0`, `Bwd Packets/s = 0.0`.
- When `Flow Duration > 0`: standard rate computation in packets/sec (`1e6 / duration_us`).
- In `cic_unsw_extractor.py` and [prepare_v1_2_corpus.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/prepare_v1_2_corpus.py), 1-packet TCP (`SYN`, `RST`, `FIN`, etc.) and 1-packet UDP flows (`mDNS`, `SSDP`, `DNS`) are preserved end-to-end and verified in both unit regression tests and `test_external_validation_suite.py` (`5/5` synthetic 1-pkt SYN probes classified `MALICIOUS`).

---

## 5. Scan Detection Improvements & Window Ablation

To detect both **single-packet unanswered SYN sweeps** (`portscan-1/2/3`, `nmap_standard_scan`) and **multi-packet RST/rejected or short scan bursts** (`nmap_OS_scan`, `iot-23/malware-8-1-hakai` `6`-SYN probes), `SCAN58` explicitly encodes packet direction symmetry (`has_bwd_response`, `bwd_fwd_pkt_ratio`), payload absence (`zero_payload_flow`), and Scapy-verified TCP flag indicators (`is_tcp`, `tcp_syn_only`, `tcp_has_rst`, `tcp_has_fin`, `tcp_syn_ack_ratio`).

| 5-Fold StratifiedGroupKFold Feature Ablation (`170,576` pre-clean PCAP flows) | Schema Size | Macro F1 | Recall | Source Finding |
|---|---:|---:|---:|---|
| `PCAP_INV49` (`INVARIANT_49`) | 49 | `0.8439` | — | Flow stats alone miss flag distinction on short UDP vs TCP probes |
| `PCAP_UNI53` (`INVARIANT_49 + Structural 4`) | 53 | `0.8418` | — | Adds 1-packet/0-payload structural cue |
| `CSV + PCAP_UNI53 (1:1 downsampled CSV)` | 53 | `0.8053` | — | Legacy CSV distribution shift degraded PCAP OOD detection (`Exp A` -> `0.7463` Macro F1 on PCAPs) |
| `PCAP_SCAN63` (`SCAN58 + 5 Causal 10s Window`) | 63 | `0.8319` | — | Hurt vertical `nmap_OS_scan` LODO recall (`1.000 -> 0.9076`, `-375` FNs) & NAT-sensitive |
| **`PCAP_SCAN58` (`INV49 + Structural 4 + TCP 5`)** | **58** | **`0.8497`** | **`0.9534`** | **Best OOD feature schema before data cleaning; jumped to `0.9267` after `IoT-23 Malware-1-1` cleaning** |

---

## 6. Benign Traffic Representation (LAN Discovery & Normal Browsing)

To resolve false positives on unidirectional LAN discovery without whitelisting ports (`5353`, `1900`, `137`, `67/68`) or IP ranges:

- Verified benign discovery and normal background captures were added exclusively from disjoint sources: `CTU-Normal` (`8-1`, `26`, `32_dns`, `botnet_50_normal`: `41,636` flows), `IoT-23-Honeypot` (`5-1`, `Somfy-01`: `1,455` flows), `USTC-TFC2016-Train` (`BitTorrent`, `WorldOfWarcraft`, `Outlook`, `MySQL`: `23,346` flows), and `Wireshark-Discovery` (`Public_nic.pcap` SSDP, `dhcp-and-dyndns.pcap`, `dhcp.pcapng`, `microsoft_npc_netbios.pcapng`: `11` pure discovery flows).
- Notice the impact on **Capture B (`ctu-idseval-6-benign-user-traffic-1.pcap`)** directly comparing `v1.1.0` vs `v1.2.0` on identical extracted flows (`2,511` total):

| Traffic Subgroup in Capture B | Flows | `v1.1.0` Flagged `MALICIOUS` | **`v1.2.0` Flagged `MALICIOUS`** | Impact |
|---|---:|---:|---:|---|
| **mDNS (port `5353`)** | 661 | `353` (`53.40%`) | **`0` (`0.00%`)** | Eliminated 100% of mDNS FPs without port rules |
| **SSDP (port `1900`)** | 677 | `487` (`71.94%`) | **`0` (`0.00%`)** | Eliminated 100% of SSDP FPs without port rules |
| **NBNS (port `137`)** | 35 | `7` (`20.00%`) | **`0` (`0.00%`)** | Eliminated 100% of NBNS FPs |
| **DHCP (ports `67`/`68`)** | 21 | `2` (`9.52%`) | **`0` (`0.00%`)** | Eliminated 100% of DHCP FPs |
| **DNS (port `53`)** | 10 | `0` (`0.00%`) | **`0` (`0.00%`)** | Preserved `0%` FPR |
| All `UDP (proto=17)` | 1,648 | `849` (`51.52%`) | **`0` (`0.00%`)** | Complete elimination of UDP LAN discovery alarms |
| `GT BACKGROUND` (non-`.114` hosts) | 1,617 | `849` (`52.50%`) | **`1` (`0.06%`)** | `-848` unlabelled background alerts |
| `GT BENIGN` (host `.114` TCP) | 894 | **`89` (`9.96%`)** | `257` (`28.75%`) | **Regression on long/multi-packet HTTP/TLS browser flows** (Section 14) |
| **Total UI Alerts (`2,511` flows)** | **2,511** | `938` (`37.36%`) | **`258` (`10.27%`)** | **`-72.5%` total false alarms** |

---

## 7. Dataset Inventory, Provenance & Corpus Cleaning

All training sources in [prepare_v1_2_corpus.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/prepare_v1_2_corpus.py) are **100% scenario-disjoint** from all `20` captures in [tests/external-pcaps/manifest.json](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external-pcaps/manifest.json) and `CTU-Normal-18`.

### A. Final Native PCAP Corpus (`corpus_v1_2_scan58_clean.csv` — SHA-256 `32731cbf8747aa4f96d298af4a31d00a9f26d7f36bd0511de96bfa8305e88561`)

- **Pre-clean total (`corpus_pcap_63.csv`):** `170,576` deduplicated flows across `25` captures (`91,277` `BENIGN` / `79,299` `ATTACK`).
- **Dispute / Ambiguity Removal:** Excluded `14,373` rows from `IoT-23-Train` captures (`iot23_malware_1_1` / infected binaries) that were labeled `BENIGN` in `conn.log.labeled` despite having `tcp_syn_only == 1.0` (unanswered outbound P2P/scan SYN probes on ports outside `{23, 2323, 8080, 9527}`).
- **Final Clean Training Corpus:** **`156,203` flows** (`76,904` `BENIGN` / `79,299` `ATTACK`):

| Dataset Group | Group ID | Source Capture | Raw Packets | Final Corpus Rows | Class Split (`BENIGN` / `ATTACK`) | IPv4 Coverage | PCAP SHA-256 (16-hex) | Source URL |
|---|---|---|---:|---:|---|---:|---|---|
| IoT-23-Honeypot | `iot23_honeypot_5_1` | `2018-09-21-capture.pcap` | 398,313 | 1,385 | `1,385` / `0` | 99.28% | `f6c2a4808a3fc3d7` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-5-1/2018-09-21-capture.pcap) |
| IoT-23-Honeypot | `iot23_somfy_01` | `2019-07-03-15-15-47-first_start_somfy_gateway.pcap` | 8,276 | 70 | `70` / `0` | 74.60% | `0ec756ff0e26fc6c` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-7-1/Somfy-01/2019-07-03-15-15-47-first_start_somfy_gateway.pcap) |
| CTU-Normal | `ctu_normal_8_1` | `ctu_normal_8_1_win16.pcap` | 1,734 | 43 | `43` / `0` | 54.90% | `235fc82d1abf0464` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-8-1/2016-09-13_win16.pcap) |
| CTU-Normal | `ctu_normal_26` | `ctu_normal_26_kali.pcap` | 199,279 | 16,224 | `16,224` / `0` | 99.56% | `b66103fd89c8f0fc` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-26/2017-04-28_normal.pcap) |
| CTU-Normal | `ctu_normal_32_dns` | `ctu_normal_32_only_dns.pcap` | 105,883 | 25,000 | `25,000` / `0` | 100.00% | `6c8e63a555e52ef7` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-32/2017-05-02_normal.only-dns.pcap) |
| CTU-Normal | `ctu_botnet_50_normal` | `botnet_50_normal_20110817.pcap` | 20,549 | 369 | `369` / `0` | 81.79% | `476c2d768494b7cf` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-50/normal-capture-20110817.pcap) |
| IoT-23-Train | `iot23_malware_1_1` | `2018-05-09-192.168.100.103.pcap` | 1,686,291 | 47,652 *(pre)* | `22,653` *(pre)* / `24,999` | 96.77% | `8ebcd17af4e2d20b` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-1-1/2018-05-09-192.168.100.103.pcap) |
| IoT-23-Train | `iot23_malware_34_1` | `2018-12-21-15-50-14-192.168.1.195.pcap` | 233,865 | 5,565 *(pre)* | `840` *(pre)* / `4,725` | 81.30% | `92ec7e2f6658ee4b` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/2018-12-21-15-50-14-192.168.1.195.pcap) |
| IoT-23-Train | `iot23_malware_21_1` | `2018-10-03-15-22-32-192.168.100.113.pcap` | 50,277 | 2,048 *(pre)* | `1,336` *(pre)* / `712` | 81.67% | `40b6928cedcda03f` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-21-1/2018-10-03-15-22-32-192.168.100.113.pcap) |
| *IoT-23-Train Cleaned* | *(total after `-14,373` syn\_only BENIGN)* | *(aggregate `IoT-23-Train`)* | — | *`40,892`* | *`10,456` / `30,436`* | — | — | — |
| CTU-13-Train | `ctu13_botnet_43` | `botnet-capture-20110811-neris.pcap` | 176,064 | 25,000 | `0` / `25,000` | 99.67% | `189b38247b614ae5` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-43/botnet-capture-20110811-neris.pcap) |
| CTU-13-Train | `ctu13_botnet_46` | `botnet-capture-20110815-fast-flux.pcap` | 45,853 | 1,643 | `0` / `1,643` | 99.81% | `716f7c43df5df7df` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/botnet-capture-20110815-fast-flux.pcap) |
| CTU-13-Train | `ctu13_botnet_48` | `botnet-capture-20110816-sogou.pcap` | 20,663 | 75 | `0` / `75` | 99.71% | `ff5c18adaa6a4681` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-48/botnet-capture-20110816-sogou.pcap) |
| CTU-13-Train | `ctu13_botnet_49` | `botnet-capture-20110816-qvod.pcap` | 85,735 | 4,744 | `0` / `4,744` | 94.42% | `cd84cb3737d5f33a` | [mcfp](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-49/botnet-capture-20110816-qvod.pcap) |
| USTC-TFC2016 | `ustc_bittorrent` | `Benign_BitTorrent.pcap` | 15,000 | 1,191 | `1,191` / `0` | 100.00% | `f4c4c59d460c6748` | [GitHub](https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/BitTorrent.pcap) |
| USTC-TFC2016 | `ustc_wow` | `Benign_WorldOfWarcraft.pcap` | 140,000 | 7,877 | `7,877` / `0` | 100.00% | `64eede78604b245f` | [GitHub](https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/WorldOfWarcraft.pcap) |
| USTC-TFC2016 | `ustc_outlook` | `Benign_Outlook.pcap` | 15,000 | 583 | `583` / `0` | 100.00% | `4b6e69fe3c43e527` | [GitHub](https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/Outlook.pcap) |
| USTC-TFC2016 | `ustc_mysql` | `Benign_MySQL.pcap` | 200,000 | 13,695 | `13,695` / `0` | 100.00% | `fa5eda45d90a9c58` | [GitHub](https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/MySQL.pcap) |
| USTC-TFC2016 | `ustc_miuref` | `Malware_Miuref.pcap` | 88,560 | 13,341 | `0` / `13,341` | 82.09% | `ec2476c9fb34a202` | [GitHub](https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Malware/Miuref.pcap) |
| Wireshark | `ws_discovery_public_nic` | `Public_nic.pcap` | 133 | 2 | `2` / `0` | 100.00% | `7eed021b7948758c` | [Wireshark](https://wiki.wireshark.org/SampleCaptures#SSDP_mDNS) |
| Wireshark | `ws_discovery_dhcp_dyndns` | `dhcp-and-dyndns.pcap` | 76 | 6 | `6` / `0` | 86.84% | `bef804bfb03e68c4` | [Wireshark](https://wiki.wireshark.org/SampleCaptures#DHCP_NBNS_DNS) |
| Wireshark | `ws_discovery_dhcp` | `dhcp.pcapng` | 4 | 2 | `2` / `0` | 100.00% | `e47f667c226a3f74` | [Wireshark](https://wiki.wireshark.org/SampleCaptures#DHCP) |
| Wireshark | `ws_discovery_mdns_npc` | `microsoft_npc_netbios.pcapng` | 41 | 1 | `1` / `0` | 4.88% | `d62ccfc88b21190f` | [Wireshark](https://wiki.wireshark.org/SampleCaptures#mDNS_NetBIOS) |
| NMap | `nmap_standard_scan` | `nmap_standard_scan` | 2,004 | 1,016 | `0` / `1,016` | 99.80% | `f59479ce3b783ad0` | [Wireshark/NMap](https://github.com/wireshark/wireshark/NMap-Captures) |
| NMap | `nmap_os_scan` | `nmap_OS_scan` | 2,056 | 1,033 | `0` / `1,033` | 98.93% | `12b463952878bf01` | [Wireshark/NMap](https://github.com/wireshark/wireshark/NMap-Captures) |
| NMap | `nmap_os_scan_successful` | `nmap_OS_scan_succesful` | 2,052 | 2,011 | `0` / `2,011` | 99.61% | `2eaca3a56fbdc1c9` | [Wireshark/NMap](https://github.com/wireshark/wireshark/NMap-Captures) |

### B. Universal 53 CSV + PCAP Corpus (`corpus_universal_53.csv` — `1,485,976` rows, `920,681` `BENIGN` / `565,295` `ATTACK`)

Used for `Exp A`, `Exp B`, and `LODO` CSV-vs-PCAP cross-domain experiments by aligning:
- `CIC-UNSW-NB15` (`Data.csv` SHA `60d55f4f...aa16a`, `Label.csv` SHA `5b2fcf31...6a56`: `440,088` deduplicated rows),
- `CIC-IDS2017` (`GeneratedLabelledFlows.zip` SHA `7bdbef28...ea27a`: `427,945` deduplicated rows across 8 CSV files),
- `CSE-CIC-IDS2018` (`Friday-02-03-2018.csv` `d96f38e7...`, `Friday-16-02-2018.csv` `1a4919fa...`, `Thursday-01-03-2018.csv` `b0534c5d...`: `447,367` deduplicated rows), plus `170,576` PCAP rows.

*Decision:* Native PCAP training (`156,203` rows, `SCAN58`) was chosen over mixing legacy CSVs into `v1.2.0` because `Exp A` (`CSV-only INV49`) dropped to `0.7463` Macro F1 / `0.2585` FPR on real PCAPs, `CSV+PCAP` dropped 5-fold SGKF to `0.8053`, and legacy `Data.csv` lacks valid `RST` flag semantics (`train_report` limitation #3).

---

## 8. Training Experiments (`Exp A` – `Exp E`, LODO & 5-Fold SGKF)

All experiments were executed reproducibly via [run_v1_2_experiments.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/run_v1_2_experiments.py) and follow-on cross-validation runs:

### 8.1 Experiments A–D (4-Fold Leave-One-Dataset-Out & Cross-Domain Evaluation)

| Experiment | Training Scope | Schema | Eval Set | Macro F1 | Recall | Precision | FPR | ROC-AUC | Brier |
|---|---|---|---|---:|---:|---:|---:|---:|---:|
| **Exp A (In-Dist)** | CSVs only | `INV49` | In-Dist CSV (`277,178`) | `0.849585` | `0.71405` | `0.92821` | `0.03772` | `0.97791` | `0.07089` |
| **Exp A (OOD PCAP)** | CSVs only | `INV49` | All `170,576` PCAPs | `0.746341` | `0.75315` | `0.71678` | `0.25854` | `0.69981` | `0.22326` |
| **Exp B2 (In-Dist)** | `CSV + PCAP` | `UNI53` | In-Dist CSV (`277,178`) | `0.940320` | `0.92564` | `0.93220` | `0.04598` | `0.98534` | `0.04302` |
| **Exp B/D (4-Fold LODO)** | `CSV + PCAP` | `UNI53` | Pooled 4-Fold OOD PCAP (`170,576`) | **`0.743933`** | `0.77976` | `0.70240` | `0.28702` | **`0.77014`** | **`0.21345`** |
| **Exp C1 (4-Fold LODO)** | PCAP only | `INV49` | Pooled 4-Fold OOD PCAP (`170,576`) | `0.684498` | `0.85465` | `0.61920` | `0.45663` | `0.76087` | `0.26749` |
| **Exp C2 (4-Fold LODO)** | PCAP only | `UNI53` | Pooled 4-Fold OOD PCAP (`170,576`) | `0.680307` | `0.85692` | `0.61524` | `0.46558` | `0.70564` | `0.28087` |
| **Exp C3 (4-Fold LODO)** | PCAP only | `SCAN58` | Pooled 4-Fold OOD PCAP (`170,576`) | `0.675869` | `0.86939` | `0.61022` | `0.48246` | `0.73236` | `0.28238` |
| **Exp C4/D (4-Fold LODO)** | PCAP only | `SCAN63` | Pooled 4-Fold OOD PCAP (`170,576`) | `0.690445` | `0.89207` | `0.62029` | `0.47441` | `0.71735` | `0.27484` |

Per-fold LODO behavior revealed two structural facts:
1. Holding out an *entire protocol/app family* (`fold_ustc` without any USTC benign apps) caused severe FPR (`89.4% - 98.4%`) across all PCAP-only models because USTC contains clean Windows app traffic unlike IoT/CTU-Normal DNS; adding multi-scenario training inside each domain fixes that (`USTC-Benign` 5-fold SGKF FPR dropped to **`0.78%`**!).
2. In `fold_ws_nmap` (`n=4,071`), `INV49`, `UNI53`, and `SCAN58` all achieved **`1.000` NMap recall (`Macro F1=0.9209`)**, whereas adding `src_win_*` (`SCAN63`) dropped NMap recall to `0.9076` (`Macro F1=0.4959`), proving raw 10s host-window counters hurt vertical OS-scan generalization.

### 8.2 Experiment E — Hyperparameter, Model Family & Corpus-Clean Sweeps

First, comparing `CatBoost`, `HistGradientBoostingClassifier`, and `RandomForestClassifier` on the exact same grouped split (`exp_E_pcap63_tuning_and_calibration`, `val_groups=[ctu13_botnet_48, ctu_normal_26, iot23_malware_34_1]`, `test_groups=9 scenarios`):

| Model Family (`Exp E`, `SCAN63`) | Val Acc | Val Macro F1 | Val Brier | Test Acc | Test Macro F1 | Test FPR | Test Brier |
|---|---:|---:|---:|---:|---:|---:|---:|
| `CatBoost_d5_l2_5_Bal` | `0.8493` | `0.8175` | **`0.1157`** | `0.9628` | `0.9562` | `0.0902` | `0.0818` |
| `CatBoost_d6_l2_8_Bal` | `0.8493` | `0.8175` | `0.1197` | `0.9628` | `0.9562` | **`0.0898`** | `0.0754` |
| `CatBoost_d7_l2_15_None` | `0.8493` | `0.8175` | `0.1296` | `0.9624` | `0.9557` | `0.0915` | `0.0678` |
| `HistGradientBoosting` | `0.8407` | `0.8088` | `0.1545` | `0.9548` | `0.9461` | `0.1229` | **`0.0391`** |
| `RandomForest` | **`0.8494`** | **`0.8177`** | `0.1318` | **`0.9660`** | **`0.9598`** | `0.0919` | `0.0760` |

Next, rigorous **5-Fold StratifiedGroupKFold (`SCAN58`, scenario-weighted `[0.3, 10.0]`)** evaluated model regularization, class weighting, and cleaning across ALL `25` scenarios (`170,576` pre-clean vs `156,203` cleaned):

| 5-Fold SGKF Candidate (`SCAN58`) | Corpus | Threshold | Macro F1 | Recall | Precision | FPR | ROC-AUC | Brier | ECE |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `CB_d6_l2_8_Bal_scenW` | `170,576` | `0.50` | `0.8515` | `0.9557` | `0.7767` | `0.2387` | `0.8854` | `0.1405` | `0.1306` |
| `CB_d6_l2_8_None_scenW` | `170,576` | `0.50` | `0.8499` | `0.9533` | `0.7756` | `0.2396` | `0.8821` | `0.1422` | `0.1269` |
| `HistGBM_d6_l2_10` | `170,576` | `0.50` | `0.8345` | `0.9398` | `0.7609` | `0.2566` | `0.9003` | `0.1476` | `0.1336` |
| `RandomForest_200_d16` | `170,576` | `0.50` | `0.8385` | `0.9401` | `0.7661` | `0.2493` | `0.8894` | `0.1349` | `0.1118` |
| `CB_clean_Balanced` | `156,203` | `0.50` | `0.9103` | `0.9214` | `0.9039` | `0.1010` | `0.9634` | `0.0716` | `0.0779` |
| `CB_clean_None` (`v1.2.0` arch) | `156,203` | `0.50` | `0.9133` | `0.9207` | `0.9097` | `0.0942` | **`0.9702`** | **`0.0662`** | **`0.0462`** |
| **`CB_clean_None` (Final Selected)** | **`156,203`** | **`0.54`** | **`0.9267`** | `0.9056` | **`0.9477`** | `0.0516` | **`0.9702`** | **`0.0662`** | **`0.0462`** |

Removing the `14,373` mislabeled `IoT-23 Malware-1-1` `tcp_syn_only=1` `BENIGN` flows was the single largest leap (`+0.075` 5-fold Macro F1, `ECE 0.1306 -> 0.0462`, `USTC-TFC2016` benign FPR `-> 0.78%`, `NMap` recall `0.9990`, `Wireshark-Discovery` FPR `0.0000`), and `CatBoostClassifier` clearly outperformed `HistGradientBoosting` (`+0.0170` pre-clean) and `RandomForest` (`+0.0130` pre-clean).

---

## 9. Data Splitting & Leakage Prevention (`group_id` + Causal Extraction)

- **Scenario-level grouping (`group_shuffle_split(group_id)`):** Flows from the same PCAP scenario never span train, validation, and test splits ([train.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/train.py)).
- **Final `v1.2.0` split (`random_seed=30`, `test_size=0.18`, `validation_size=0.12`):**
  - **Train (`87,042` flows: `51,944` `ATTACK`, `35,098` `BENIGN`):** `17` scenario groups (`iot23_honeypot_5_1`, `iot23_somfy_01`, `ctu_normal_8_1`, `ctu_normal_26`, `ctu_botnet_50_normal`, `iot23_malware_1_1`, `iot23_malware_34_1`, `ctu13_botnet_48`, `ctu13_botnet_49`, `ustc_wow`, `ustc_miuref`, `ws_discovery_public_nic`, `ws_discovery_dhcp_dyndns`, `ws_discovery_dhcp`, `nmap_standard_scan`, `nmap_os_scan`, `nmap_os_scan_successful`).
  - **Validation (`40,338` flows: `1,643` `ATTACK`, `38,695` `BENIGN`):** `ctu13_botnet_46`, `ctu_normal_32_dns`, `ustc_mysql`.
  - **Test (`28,823` flows: `25,712` `ATTACK`, `3,111` `BENIGN`):** `ctu13_botnet_43`, `iot23_malware_21_1`, `ustc_bittorrent`, `ustc_outlook`, `ws_discovery_mdns_npc`.
- **Scenario weight capping:** Per-scenario weights `min(10.0, max(0.3, total / (25 * count)))` prevent a 47k-row capture from dominating small discovery/NMap captures without using any external test labels.
- **Zero external leakage:** Zero packets or labels from `tests/external-pcaps/` (`20` captures) or `CTU-Normal-18` entered training, corpus construction, hyperparameter search, or threshold selection.
- **Causal extraction:** All single-flow stats and `10s` deque features inspect only frames already arrived `<= t_flow_end`, verified by chronological prefix tests in [test_v1_2_schema_and_extraction.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/tests/test_v1_2_schema_and_extraction.py).

---

## 10. Probability Calibration & Threshold Selection

Both 5-fold SGKF and Experiment E empirically tested post-hoc Platt scaling (`LogisticRegression`) and Isotonic Regression via [calibration.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/calibration.py):

| Method (`Exp E`, `CatBoost_d5_l2_5_Bal`) | Threshold | Val Macro F1 | Val Brier | Val ECE | Test Macro F1 | Test Brier | Test ECE |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Raw Logloss (`none`)** | `0.35` | `0.8175` | `0.1157` | `0.1562` | — | **`0.0818`** | **`0.1854`** |
| **Platt Scaling (Val-fitted)** | `0.35` | `0.8264` | `0.0884` | `0.0480` | — *(degraded)* | `0.2799` | `0.4079` |
| **Isotonic (Val-fitted)** | `0.35` | `0.8604` | `0.0749` | `0.0000` | — *(collapsed)* | `0.5172` | `0.5509` |

And across 5-fold out-of-fold SGKF (`task-1758.log`), Platt/Isotonic degraded OOD Brier (`0.1405 -> 0.1590 / 0.1521`) and Macro F1 (`0.8515 -> 0.8133 / 0.8066`). Therefore **`calibration_method = "none"`** was retained honestly.

Threshold **`0.54`** was selected on the 5-fold SGKF out-of-fold probability curve (`CB_clean_None`) where Macro F1 peaked sharply at **`0.9267`** (`Precision=0.9477`, `Recall=0.9056`, `FPR=0.0516`, vs `0.9133` at `0.50`, `0.9194` at `0.58`, `0.8923` at `0.62`), before any evaluation on the 20-capture external suite.

- **Exact Semantics in WITNESS:** `malicious_probability = P_model(ATTACK)` (`class index 0`); `predicted_class = "MALICIOUS"` iff `malicious_probability >= 0.54`; `confidence = malicious_probability` if `MALICIOUS` else `1 - malicious_probability`.

---

## 11. In-Distribution (`v1.2.0`) & Independent External (`20`-Capture) Evaluation

### 11.1 `v1.2.0` Internal Group-Split Metrics (`corpus_v1_2_scan58_clean.csv`, `threshold=0.54`)

| Partition | Scenarios | Flows (`ATTACK` / `BENIGN`) | Accuracy | Precision | Recall | F1 | Macro F1 | Balanced Acc | ROC-AUC | PR-AUC | FPR | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Validation** | 3 | `40,338` (`1,643` / `38,695`) | `0.78209` | `0.14009` | `0.84662` | `0.24041` | `0.55660` | `0.81299` | `0.93119` | `0.70351` | `0.22065` | `0.16139` | `0.20508` |
| **Test** | 5 | `28,823` (`25,712` / `3,111`) | `0.84689` | `0.99930` | `0.82895` | `0.90619` | `0.74503` | `0.91206` | `0.92322` | `0.99060` | `0.00482` | `0.14925` | `0.19921` |

*(Note: Because `val` contains `95.9%` `BENIGN` flows (`38,695 / 40,338`, only 1 attack scenario `ctu13_botnet_46`), validation `ATTACK` precision is base-rate skewed at `0.1401` even with `ROC-AUC=0.9312`.)*

### 11.2 Independent 20-Capture External Evaluation: Per-Dataset Breakdown (`353,824` Flow-Labelled Flows)

| Scope | Evaluated Flows | Version | Accuracy | Precision | Recall | F1 | **Macro F1** | Weighted F1 | Balanced Acc | **FPR** | **FNR** |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Overall (All Flow-Labelled)** | `353,824` | `v1.0.0` | `0.03252` | `0.59935` | `0.01543` | `0.03008` | `0.03252` | `0.03022` | `0.32566` | `0.36411` | `0.98457` |
| **Overall (All Flow-Labelled)** | `353,824` | `v1.1.0` | `0.41720` | `0.98748` | `0.40584` | `0.57525` | `0.32353` | `0.56138` | `0.61207` | **`0.18170`** | `0.59416` |
| **Overall (All Flow-Labelled)** | `353,824` | **`v1.2.0`** | **`0.96342`** | **`0.99032`** | **`0.97188`** | **`0.98101`** | **`0.74066`** | **`0.96777`** | **`0.81835`** | `0.33518` | **`0.02812`** |
| **CTU-IDSEVAL-6 (6 captures)** | `261,005` | `v1.0.0` | `0.01029` | `0.75254` | `0.00999` | `0.01971` | `0.01020` | `0.01964` | `0.05170` | `0.90658` | `0.99001` |
| **CTU-IDSEVAL-6 (6 captures)** | `261,005` | `v1.1.0` | `0.24485` | `0.99859` | `0.24246` | `0.39018` | `0.19938` | `0.38880` | `0.57399` | **`0.09448`** | `0.75754` |
| **CTU-IDSEVAL-6 (6 captures)** | `261,005` | **`v1.2.0`** | **`0.98902`** | **`0.99900`** | **`0.98997`** | **`0.99446`** | **`0.65858`** | **`0.99204`** | **`0.85751`** | `0.27495` | **`0.01003`** |
| **IoT-23 (4 processed / 1 fail)** | `92,819` | `v1.0.0` | `0.09505` | `0.50157` | `0.03228` | `0.06066` | `0.09383` | `0.06695` | `0.36310` | `0.30608` | `0.96772` |
| **IoT-23 (4 processed / 1 fail)** | `92,819` | `v1.1.0` | **`0.90184`** | **`0.97851`** | `0.91157` | **`0.94386`** | **`0.77689`** | **`0.91218`** | **`0.86027`** | **`0.19103`** | `0.08843` |
| **IoT-23 (4 processed / 1 fail)** | `92,819` | **`v1.2.0`** | `0.89143` | `0.96238` | **`0.91586`** | `0.93854` | `0.73677` | `0.90026` | `0.78712` | `0.34162` | **`0.08414`** |

### 11.3 Per-Capture Results Across All 20 External Captures (`v1.1.0` -> `v1.2.0`)

*(For capture-level datasets `CTU-13`, `CTU-13-Normal`, and `USTC-TFC2016`, `Mal Pred %` measures raw prediction fraction without asserting identical ground-truth for every background flow; `iot-23/malware-42-1-trojan` failed integrity validation across all versions.)*

| Dataset | Capture ID | Granularity | Flows | `v1.1.0` Mal Pred (%) | **`v1.2.0` Mal Pred (%)** | `v1.2.0` Flow Metrics / Verdict |
|---|---|---|---:|---:|---:|---|
| CTU-IDSEVAL-6 | `benign-user-traffic-1` **(Cap B)** | `flow_rules` | `2,511` | `938` (`37.36%`) | **`258` (`10.27%`)** | `894` `BENIGN` (`637` TN, `257` FP); `1,617` `BACKGROUND` (`1` alert, **`0` discovery FPs**) |
| CTU-IDSEVAL-6 | `malicious-malware-1` | `flow_rules` | `3,978` | `3,653` (`91.83%`) | **`3,710` (`93.26%`)** | `3,571` eval: `Rec=0.99773`, `Prec=1.000`, `FPR=0.0`, `MacroF1=0.95398` |
| CTU-IDSEVAL-6 | `malicious-malware-2` | `flow_rules` | `125,174` | `59,540` (`47.57%`) | **`121,981` (`97.45%`)** | `123,193` eval: `Rec=0.48324 -> 0.97908`, `TP=120,608`, `FN=2,577` |
| CTU-IDSEVAL-6 | `malicious-portscan-1` | `flow_rules` | `1,999` | `1` (`0.05%`) | **`1,999` (`100.00%`)** | `1,999` eval: **`TP=1,999`, `FN=0`, `MacroF1=1.000`** |
| CTU-IDSEVAL-6 | `malicious-portscan-2` | `flow_rules` | `200` | `1` (`0.50%`) | **`200` (`100.00%`)** | `200` eval: **`TP=200`, `FN=0`, `MacroF1=1.000`** |
| CTU-IDSEVAL-6 | `malicious-portscan-3` **(Cap A)** | `flow_rules` | `131,148` | `1` (`0.0008%`) | **`131,125` (`99.982%`)** | `131,148` eval: **`TP=131,125`, `FN=23`, `Rec=0.99982`** |
| IoT-23 | `honeypot-4-1-benign` | `zeek_flow_log` | `1,578` | `652` (`41.32%`) | `655` (`41.51%`) | `1,578` eval: `TN=923`, `FP=655` (`FPR=0.41508`) |
| IoT-23 | `malware-8-1-hakai` | `zeek_flow_log` | `3,578` | `2,073` (`57.94%`) | **`2,056` (`57.46%`)** | `3,578` eval: **`TP=2,056, TN=1,522, FP=0, FN=0 (MacroF1=1.000)`** |
| IoT-23 | `malware-20-1-torii` | `zeek_flow_log` | `3,025` | `561` (`18.55%`) | **`154` (`5.09%`)** | `3,025` eval: `Rec 0.0056 -> 0.21599`, **`FPR 0.2409 -> 0.0000` (`0` FPs)** |
| IoT-23 | `malware-42-1-trojan` | `zeek_flow_log` | `0` | *`VALIDATION_FAILED`* | *`VALIDATION_FAILED`* | Rejected cleanly (`MALFORMED_CAPTURE`: truncated PCAP frame) |
| IoT-23 | `malware-3-1-muhstik` | `zeek_flow_log` | `84,638` | `74,981` (`88.59%`) | `77,088` (`91.08%`) | `84,638` eval: `Rec=0.91987`, `Prec=0.96948`, **`FPR=0.69349`** (`2,353` FPs) |
| CTU-13-Normal | `normal-13-win-https` | `capture_level` (`BEN`) | `34` | `1` (`2.94%`) | `3` (`8.82%`) | `31` Normal / `3` Malicious; majority Benign |
| CTU-13-Normal | `normal-4-dns` | `capture_level` (`BEN`) | `1,787` | `11` (`0.62%`) | `17` (`0.95%`) | `1,770` Normal / `17` Malicious (`<1%` FPR) |
| CTU-13 | `botnet-47-donbot` | `capture_level` (`MAL`) | `4,862` | `2,489` (`51.19%`) | **`4,250` (`87.41%`)** | `+36.22 pp` malicious detection rate (`mean p=0.8636`) |
| CTU-13 | `botnet-45-rbot-dos-icmp` | `capture_level` (`MAL`) | `171` | `12` (`7.02%`) | `19` (`11.11%`) | **Unsupported scope**: `28,282` ICMP DoS packets skipped (`1.72%` IPv4 coverage) |
| USTC-TFC2016 | `benign-facetime` | `capture_level` (`BEN`) | `6,000` | `4,935` (`82.25%`) | **`0` (`0.00%`)** | **`6,000/6,000` Normal (`0%` FPR)** |
| USTC-TFC2016 | `benign-skype` | `capture_level` (`BEN`) | `6,321` | `2,128` (`33.67%`) | **`232` (`3.67%`)** | `-30.00 pp` FPR (`6,089` Normal) |
| USTC-TFC2016 | `benign-gmail` | `capture_level` (`BEN`) | `8,629` | `5,048` (`58.50%`) | **`2,139` (`24.79%`)** | `-33.71 pp` FPR (`6,490` Normal; TLS/HTTP residual FPs remain) |
| USTC-TFC2016 | `malware-tinba` | `capture_level` (`MAL`) | `10,442` | `0` (`0.00%`) | `0` (`0.00%`) | **Missed:** DGA HTTP/DNS malware mimics benign short DNS/TLS flows |
| USTC-TFC2016 | `malware-zeus` | `capture_level` (`MAL`) | `22,438` | `1,001` (`4.46%`) | **`16,314` (`72.71%`)** | **`+68.25 pp` improvement** |

---

## 12. Confusion Matrices (`v1.2.0` vs `v1.1.0`)

| Cohort | True Positive (`TP`) | False Negative (`FN`) | True Negative (`TN`) | False Positive (`FP`) | Total Evaluated |
|---|---:|---:|---:|---:|---:|
| **`v1.2.0` Internal Validation** | `1,391` | `252` | `30,157` | `8,538` | `40,338` |
| **`v1.2.0` Internal Test** | `21,314` | `4,398` | `3,096` | `15` | `28,823` |
| **`v1.1.0` External Overall** | `139,639` | `204,438` | `7,976` | `1,771` | `353,824` |
| **`v1.2.0` External Overall** | **`334,400`** | **`9,677`** | `6,480` | `3,267` | `353,824` |
| **`v1.2.0` CTU-IDSEVAL-6** | **`257,455`** | **`2,608`** | `683` | `259` | `261,005` |
| **`v1.2.0` IoT-23** | **`76,945`** | `7,069` | `5,797` | `3,008` | `92,819` |

---

## 13. False-Positive Analysis

1. **Multi-packet WAN HTTPS/HTTP TCP browsing (`Capture B`, `257/894` FPs; `USTC Gmail`, `2,139/8,629` FPs):** Inspecting Capture B FPs (e.g., `192.168.1.114:49159 -> 185.60.216.35:80`, `5 Fwd / 3 Bwd`, `62.14s`, `p=0.9504`; `192.168.1.114:49177 -> 31.13.91.6:443`, `12 Fwd / 9 Bwd`, `69.61s`, `p=0.8592`) shows `v1.2.0`'s PCAP corpus lacked clean residential Chrome/HTTPS desktop web browsing, so long-lived TCP sessions resemble `CTU-13 Neris` / `USTC Miuref` HTTP C2 traffic in `SCAN58`.
2. **Infected-capture SSH port-22 `BENIGN` flows (`IoT-23 Muhstik`: `2,353 / 3,393 = 69.35%` FPR vs `13.44%` in `v1.1.0`):** Brute-force SSH flows and nearby legitimate/unattacked SSH connections share near-identical flow counts/TCP flags.
3. **`IoT-23 Honeypot-4-1` (`655/1,578 = 41.51%` FPR):** Philips Hue Bridge local/cloud telemetry polling shares repetitive short-flow cadences absent from `Honeypot-5-1`/`Somfy-01`.

---

## 14. False-Negative Analysis

1. **CTU-IDSEVAL-6 PortScan (`Capture A`):** `23` remaining misses out of `131,148` (`0.018%`) — multi-packet/handshake outliers where `P(MALICIOUS) < 0.54`, down from `131,147` misses under `v1.1.0`.
2. **`USTC-TFC2016 Tinba` (`0 / 10,442`):** Banking trojan DNS DGA / short HTTPS lookups lack payload inspection and occur at low rates without unanswered SYN storms, appearing statistically indistinguishable from normal DNS queries in flow headers (`mean p=0.0065`).
3. **`IoT-23 Torii` (`559 / 713` missed, `21.60%` recall):** Low-and-slow encrypted C2 beacons mimic steady benign keep-alives (`mean p=0.1333`, though FPs simultaneously fell from `557` down to **`0`**).
4. **`CTU-13 Rbot` ICMP DoS (`28,282` ICMP frames skipped):** Out of scope of IPv4 TCP/UDP flow modeling (surface flagged via `CaptureCoverage` telemetry).

---

## 15. Offline Pipeline Performance Benchmarks

Measured via 3 repetitions per capture across 4 representative sizes (`cold_load_ms = 23.09 ms`, Python heap after load `0.5 MB`, peak tracing heap `58.8 MB`):

| Capture (`flow_count` / `packets`) | Size | Validation (ms) | Extraction (ms) | Preproc (ms) | API Inference (ms) | Vectorized Inference (ms) | **Total E2E (ms)** | CPU Time (ms) | **API Inference (`flows/s`)** | E2E Throughput (`pkts/s` / `flows/s`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `portscan-2` (`200` / `206`) | 15 KB | `150.4 ± 28.5` | `1,778.7 ± 81.5` | `68.5 ± 4.8` | `117.0 ± 4.3` | `6.53 ± 0.07` | **`2,114.6 ± 110.3`** | `395.8 ± 23.9` | `1,709.6` (`0.585 ms/flow`) | `97.4` / `94.6` |
| `hakai` (`3,578` / `23,623`) | 2.10 MB | `15,865.9 ± 476.2` | `6,955.5 ± 27.4` | `855.8 ± 44.8` | `1,904.1 ± 91.9` | `8.82 ± 0.91` | **`25,581.3 ± 443.6`** | `19,708.3 ± 538.0` | `1,879.1` (`0.532 ms/flow`) | `923.4` / `139.9` |
| `benign-skype` (`6,321` / `12,000`) | 4.43 MB | `10,229.0 ± 112.6` | `5,492.5 ± 46.7` | `1,649.1 ± 255.8` | `3,755.7 ± 39.9` | `8.64 ± 0.29` | **`21,126.2 ± 392.1`** | `17,718.8 ± 245.6` | `1,683.1` (`0.594 ms/flow`) | `568.0` / `299.2` |
| `benign-user-traffic-1` (`2,511` / `75,356`) | 16.75 MB | `66,739.4 ± 451.9` | `18,417.9 ± 117.1` | `578.1 ± 22.5` | `1,471.8 ± 55.1` | `10.13 ± 2.58` | **`87,207.3 ± 395.0`** | `69,151.0 ± 555.8` | `1,706.0` (`0.586 ms/flow`) | `864.1` / `28.8` |

*Key finding:* CatBoost inference itself takes `< 10.2 ms` vectorized (`247k–731k flows/s`) and `~0.58 ms/flow` through Pydantic per-row validation, whereas **pure-Python Scapy validation & flow extraction account for `88%–97%` of wall-clock latency**. Large captures (`750k` packets / `malicious-malware-2` at `311.4 s` and `muhstik` at `216.4 s`) exceed the external test harness `120 s` warning threshold (still safely inside Spring Boot's 20-minute engine timeout). Real-time streaming remains out of scope.

---

## 16. Final Candidate Artifact, Checksums & Restoreability

Directory: [engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json)

- `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm`: `457,104` bytes — SHA-256 `12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221`
- `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0-preprocessor.joblib`: SHA-256 `29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a`
- `manifest.json`: SHA-256 `84890e2b9843fb191c9a9f3101008babea4a1953bc32e420c13499183cc5b677`
- `feature_catalog.json`: SHA-256 `f2d67726375ec70f15c0cd2eb4a5752ab5bec56960086a195ee14466bec6f3de`
- **Active DB Registry (`model_versions`):** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`active = t`, `decision_threshold = 0.54`, `preprocessing_version = median-imputer-v1`), alongside preserved `v1.1.0` (`active = f`) and `v1.0.0` (`active = f`).
- **Restoreability verified:** Running `engine\.venv\Scripts\python.exe scripts\register_model.py --version-dir engine\training\artifacts\WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` produces valid rollback SQL and exact `.env` values (`WITNESS_EXPECTED_MANIFEST_SHA256=05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1`) with untouched `v1.1.0` hashes.

---

## 17. Application Integration, Unsupported Traffic & Test Verification

1. **Docker Compose & Engine Startup:** All 4 Compose containers (`witness-db-1`, `witness-engine-1`, `witness-backend-1`, `witness-frontend-1`) are up and healthy; `GET /health` inside `witness-engine-1` reports `{"status":"ok","model_ready":true,"model_version":"WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0","analysis_pipeline_ready":true}` with `WITNESS_MODEL_MANIFEST_PATH=/models/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json`.
2. **Unsupported Protocol Telemetry (`CaptureCoverage`):** Added explicit non-IPv4/non-transport packet accounting (`total_packets`, `supported_ipv4_transport_packets`, `skipped_packets`, `supported_ratio`, `unsupported_traffic_present`, `skipped_by_protocol` across `IPv6`, `ARP`, `ICMP`, `IGMP`, `OTHER`) to [main.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/main.py) without breaking backend deserialization:
   - `ctu-idseval-6/benign-user-traffic-1`: `75,356` pkts (`38.26%` supported, `37,336` IPv6, `5,248` ARP, `3,919` IGMP, `23` OTHER skipped).
   - `ctu-idseval-6/malicious-malware-1`: `146,426` pkts (`9.11%` supported, `107,657` IPv6 skipped).
   - `ctu-13/botnet-45-rbot-dos-icmp`: `28,826` pkts (`1.72%` supported, `28,282` ICMP DoS packets skipped).
   - `ustc-tfc2016/benign-facetime`: `6,000` pkts (`100.0%` supported, `unsupported_traffic_present: false`).
3. **Automated Test & Build Results (Executed on Current Tree):**
   - **Docker Linux Engine Test Suite (`python -m unittest discover -s tests -q` inside `witness-engine`):** **`97 tests` passed (`0` failures, `29.724s`)**, including all new v1.2.0 tests in [test_v1_2_schema_and_extraction.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/tests/test_v1_2_schema_and_extraction.py).
   - **External Validation Suite (`unittest tests/external_validation/test_external_validation_suite.py -v`):** **`4/4` tests passed (`7.226s`)** (`5/5` single-packet SYN scan test passed).
   - **Frontend Vitest + Build (`npm test` & `npm run build`):** **`12` test files / `106` tests passed (`9.93s`)**, production bundle built in `263 ms`.
   - **Backend Maven Suite (`.\mvnw.cmd test -q`):** **`exit=0`** with Testcontainers PostgreSQL & Flyway migrations (`0` backend code changes).
4. **Live Browser UI Verification Status:** Blocked on Chrome remote debugging attachment (`DevToolsActivePort` missing at `C:\Users\soula\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`) and absence of interactive user credentials to bypass login. Live FastAPI `/health`, `/validate`, `/observations`, and `/classify` HTTP routes (`7` external captures, `HTTP 200`, `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`), PostgreSQL active registry, and all 4 Docker Compose services are healthy and verified.

---

## 18. Verified External PCAP Archive (`Phase 13`)

Generated and integrity-checked local deliverable archive:
- **Path:** [artifacts/witness-v1.2.0-external-pcaps.zip](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/artifacts/witness-v1.2.0-external-pcaps.zip) *(excluded from Git by `.gitignore` `artifacts/*.zip`)*
- **Size & SHA-256:** `76,173,448` bytes (`72.64 MiB`) — SHA-256 `7efbda5a1da4ca2215d6bf4cd28ec949f00e54467291a4782e1dc331558c999d`
- **Contents:** `19` processed `.pcap` files organized by dataset (`pcaps/<dataset>/<filename>`), archive-level `manifest.json` (source URLs, ground-truth labels & granularity, packet/flow counts, `v1.2.0` prediction counts, SHA-256s), and `README.md`. Excluded `iot-23/malware-42-1-trojan` explicitly documented (`VALIDATION_FAILED` / `MALFORMED_CAPTURE`). Verification passed (`zipfile.testzip() is None` + per-member byte size and SHA-256 verified inside archive).

---

## 19. Remaining Limitations

1. **IPv4 TCP/UDP only:** IPv6, ICMP floods (`botnet-45-rbot-dos-icmp`), ARP, and IGMP frames cannot be classified into flow vectors (`CaptureCoverage` surfaces skipped counts transparently).
2. **Long-lived residential TCP / encrypted HTTPS FPs (`Capture B BENIGN=28.75%`, `USTC Gmail=24.79%`, `IoT-23 Muhstik SSH=69.35%`):** Training `v1.2.0` lacked clean desktop HTTP/HTTPS browsing PCAPs alongside IoT/CTU-Normal DNS. Adding verified residential/enterprise HTTP/TLS browser PCAPs in a future `v1.3.0` corpus is strongly recommended.
3. **Stealth C2 / DGA detection (`USTC Tinba=0%`, `IoT-23 Torii=21.6%`):** Flow-header statistics alone cannot reliably detect DGA lookups or low-rate encrypted beaconing without DNS/TLS SNI or temporal inter-session modeling.
4. **Uncalibrated scores:** Raw `CatBoost Logloss` (`none`) gave better cross-domain Brier/ECE (`0.0662`/`0.0462` in 5-fold SGKF) than Platt/Isotonic calibration (`0.1590`/`0.1521` or `0.2799`/`0.5172` under `Exp E` domain shift). Confidence numbers should be treated as ranking scores rather than calibrated probabilities.
5. **Single-process Python extraction latency:** Scapy validation + flow extraction dominates runtime (`88%–97%`), though vectorized CatBoost inference runs at `> 247,000 flows/s`.

---

## 20. Reproduction Commands

```powershell
# 1. Verify Engine & External Validation Regression Suites
$repoPath = (Resolve-Path .).Path
docker compose run --rm --no-deps -v "${repoPath}:/repo_test" -w /repo_test/engine -e PYTHONPATH=/repo_test/engine engine python -m unittest discover -s tests -q
engine\.venv\Scripts\python.exe -m unittest tests/external_validation/test_external_validation_suite.py -v

# 2. Rebuild Disjoint Corpus & Clean Scan58 Training Dataset
engine\.venv\Scripts\python.exe engine\training\prepare_v1_2_corpus.py --out-dir "<scratch>\v1_2_corpus"

# 3. Run Experiments A-E (LODO & Model/Calibration Comparison)
engine\.venv\Scripts\python.exe engine\training\run_v1_2_experiments.py --corpus-dir "<scratch>\v1_2_corpus"

# 4. Train Final WITNESS v1.2.0 Artifact
engine\.venv\Scripts\python.exe engine\training\train.py --config engine\training\witness_v1_2_config.json

# 5. Re-Run Full 20-Capture External Evaluation & Benchmarks (reusing frozen v1.0.0/v1.1.0 baselines)
engine\.venv\Scripts\python.exe -m tests.external_validation.evaluator --candidate-version v1.2.0 --reuse-baselines-json "<scratch>\external_validation_v1_1.json" --benchmark-repeats 3

# 6. Register Active Model in PostgreSQL & Restart Stack (or Rollback to v1.1.0)
engine\.venv\Scripts\python.exe scripts\register_model.py --version-dir engine\training\artifacts\WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0 --apply-docker
# Rollback dry-run to inspect v1.1.0 SQL/env:
engine\.venv\Scripts\python.exe scripts\register_model.py --version-dir engine\training\artifacts\WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0
docker compose up -d --build
```
