# CTU-IDSEVAL-6 External PCAP Misclassification Investigation (`WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0`)

**Date:** 2026-12-17  
**Target Model Verified Active in Docker:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0`  
**Analyzed Captures:**
- **Test A (`ae906d8f-f39e-44c0-8562-cbabdfb9906b`):** `ctu-idseval-6-malicious-portscan-3.pcap` (`9,711,700` bytes / ~9.26 MiB, SHA-256 `1d080fd632eca28138b1d101486688bbe7a6bd272ab5103a6a50caf900e4ebe4`)
- **Test B (`ed4d6ed8-803e-4d63-bc56-06c5f1dc0e87`):** `ctu-idseval-6-benign-user-traffic-1.pcap` (`16,753,738` bytes / ~15.98 MiB, SHA-256 `e09df1ac62d9753ed2360373915427432292192dc06e20572e45716a2932c8ce`)

---

## 1. Initial Observations from Both Real Application Tests

Direct inspection of PostgreSQL tables (`analyses`, `captures`, `model_versions`, `flow_predictions`, `shap_explanations`) confirmed the exact frontend results reported by the user:

| Analysis ID | Capture File | Total Flows | Normal (`BENIGN`) | Suspicious (`MALICIOUS`) | Suspicious Share | Validation Packets | Parser | DB Model Version |
|---|---|---:|---:|---:|---:|---:|---|---|
| `ae906d8f-f39e-44c0-8562-cbabdfb9906b` | `ctu-idseval-6-malicious-portscan-3.pcap` | 131,148 | 131,147 | 1 | 0.0008% | 131,237 | `scapy-2.6.1` | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` |
| `ed4d6ed8-803e-4d63-bc56-06c5f1dc0e87` | `ctu-idseval-6-benign-user-traffic-1.pcap` | 2,511 | 1,573 | 938 | 37.3556% | 75,356 | `scapy-2.6.1` | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` |

Key observed score ranges in `flow_predictions`:
- **Test A (`ae906d8f`):**
  - `BENIGN` (`131,147` rows, `131,147` distinct `observation_id`s): `malicious_probability` in `[0.096471, 0.522711]` (`mean=0.363695`), `confidence` in `[0.477289, 0.903529]` (`mean=0.636305`).
  - `MALICIOUS` (`1` row: `flow-000001`, `147.32.80.37:58777 -> 147.32.83.161:22`, TCP): `malicious_probability = 0.742554`, `confidence = 0.742554`.
- **Test B (`ed4d6ed8`):**
  - `BENIGN` (`1,573` rows): `malicious_probability` in `[0.032351, 0.538592]` (`mean=0.273791`), `confidence` in `[0.461408, 0.967649]` (`mean=0.726209`).
  - `MALICIOUS` (`938` rows): `malicious_probability` in `[0.540121, 0.983410]` (`mean=0.732501`), `confidence` in `[0.540121, 0.983410]`.
  - mDNS (`*:5353 -> 224.0.0.251:5353` UDP): `661` total flows -> **`353` `MALICIOUS` (`[0.540121, 0.976558]`)** and **`308` `BENIGN` (`[0.054681, 0.537010]`)**.
- **`shap_explanations` count:** `0` rows (Spring Boot persistence of per-flow SHAP explanations is not yet wired, matching the explicit banner shown in [AnalysisResultsPage.jsx](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/frontend/src/pages/AnalysisResultsPage.jsx#L84-L99)).

---

## 2. Actual Model Artifact and Version Verification

The running Docker Compose environment (`witness-backend-1`, `witness-db-1`, `witness-engine-1`, `witness-frontend-1`) was audited directly without trusting the UI version label alone:

1. **Host & Container Environment Configuration (`.env` and `witness-engine-1` `os.environ`):**
   - `WITNESS_MODEL_MANIFEST_PATH=/models/WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0/manifest.json`
   - `WITNESS_EXPECTED_MODEL_VERSION=WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0`
   - `WITNESS_EXPECTED_MANIFEST_SHA256=05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1`
   - `WITNESS_TRUSTED_MODEL_DIR=/models`
2. **Mounted Artifact Hashes Inside `witness-engine-1` (`/models` -> `./engine/training/artifacts:ro`) & Host Disk Parity:**
   - `manifest.json`: `3,274` bytes, SHA-256 `05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1`
   - `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0.cbm`: `506,160` bytes, SHA-256 `1d866cb03808145398db8ae8ccb40fd1b81b234834f846284365c3c225244def`
   - `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0-preprocessor.joblib`: `2,143` bytes, SHA-256 `bf043a85ccc73bf89904ea2758c74ed10d5c7e0376e782dbcea54cc26ef6a143`
   - Both DB records (`ae906d8f`, `ed4d6ed8`) reference `model_versions` with exact `artifact_sha256` and `preprocessing_sha256` matching `v1.1.0`, and `decision_threshold = 0.54`.
3. **Engine Startup & Code Parity:**
   - `GET /health` returned `model_ready: true`, `analysis_pipeline_ready: true`, `model_version: "WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0"`.
   - Engine startup logs showed `event=model_load_success version=WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0 algorithm=CATBOOST integrity=verified compatibility=verified`.
   - All `/app/app/**/*.py` SHA-256 hashes inside `witness-engine-1` matched host `engine/app/**/*.py` before edits; `witness-engine` was subsequently rebuilt cleanly with our diagnostic fix in [explainer.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/explainer.py) and [flow_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/flow_extractor.py) while keeping `v1.0.0` and `v1.1.0` model artifacts completely untouched.

---

## 3. Original Dataset Ground-Truth Information

Official CTU-IDSEVAL-6 companion `netflowlabeler` configuration files (`tests/external-pcaps/ctu-idseval-6/*.labels.config`, identical to `C:\Users\soula\Downloads\labels\labels`) define **last-match top-to-bottom per-flow labeling rules**:

1. **Test A — [ctu-idseval-6-malicious-portscan-3.labels.config](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external-pcaps/ctu-idseval-6/ctu-idseval-6-malicious-portscan-3.labels.config):**
   - Rules:
     1. `Background: - srcIP=all`
     2. `Malicious, From_Malware: - srcIP=147.32.80.37`
   - Verification against all `131,148` extracted TCP flows: **100% (`131,148 / 131,148`) originate from `src_ip = 147.32.80.37` targeting `147.32.83.161`**. Therefore every extracted TCP flow in Test A is formally labeled `MALICIOUS` (`From_Malware` PortScan).
   - Flow-level breakdown against ground truth: **`1` Confirmed TP**, **`131,147` Confirmed FN** (`recall = 0.00076%`), `0` FP, `0` TN.

2. **Test B — [ctu-idseval-6-benign-user-traffic-1.labels.config](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external-pcaps/ctu-idseval-6/ctu-idseval-6-benign-user-traffic-1.labels.config):**
   - Rules:
     1. `Background: - srcIP=all`
     2. `Background, ARP: - Proto=ARP`
     3. `Benign: - srcIP=192.168.1.114` (plus 4 IPv6 hosts ignored by the IPv4-only flow extractor, plus `1.1.1.2` DoH/DoT `443`/`853`)
   - **Critical ground-truth distinction:** In CTU-IDSEVAL-6 `benign-user-traffic-1`, ONLY the instrumented host `192.168.1.114` (`894` extracted IPv4 flows) is explicitly labeled `Benign`. Other hosts on the same LAN (`192.168.1.134`, `192.168.1.168`, `192.168.1.174`, `192.168.1.113`, `0.0.0.0`, `192.168.1.251`, etc. totaling **`1,617` extracted flows**) fall under the **`Background`** fallback rule!
   - Therefore, out of the **`938` `MALICIOUS` predictions (`37.4%`)** displayed in the WITNESS frontend:
     - **`89` flows** (`srcIP=192.168.1.114`) are **Confirmed False Positives** against explicit `.labels.config` `Benign` labels (`89 / 894 = 9.96% FPR`; `805` Confirmed True Negatives). Notice `evaluator.py` excludes `Background` rows (`1,617`) from quantitative precision/recall/FPR metrics, which explains why `EXTERNAL-PCAP-VALIDATION-REPORT.md` reported `89 / 894` FPs while the frontend summary card showed `938 / 2,511`.
     - **`849` flows** are formally **`BACKGROUND`** per `.labels.config` (`768` predicted `BENIGN`, `849` predicted `MALICIOUS`), **100% of which are unidirectional (`Total Bwd packets = 0`) UDP LAN discovery/multicast/broadcast traffic**: `487` SSDP (`239.255.255.250:1900`), `353` mDNS (`224.0.0.251:5353`), `7` NetBIOS-NS (`192.168.1.255:137`), and `2` DHCP (`255.255.255.255:67`). Scapy DNS inspection & Suricata 8.0.9 confirm these carry harmless RFC 6762 / UPnP service advertisements, though strictly speaking `.labels.config` leaves non-`.114` hosts unlabelled (`Background`).

---

## 4. Flow Extraction Investigation

Inspecting [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py) and running direct Scapy `PcapReader` audits established:
1. **Protocol filtering (`cic_unsw_extractor.py` lines 407–412):** Only **IPv4 TCP (`proto=6`) and UDP (`proto=17`)** packets are processed. IPv6, ARP, ICMP, IGMP, and non-IP Ethernet frames are skipped.
   - In `portscan-3.pcap`: `131,237` raw packets = `131,234` IPv4 TCP + `3` IPv4 ICMP (`proto=1`, skipped) -> `131,234` transport packets extracted.
   - In `benign-user-traffic-1.pcap`: `75,356` raw packets = `37,336` IPv6 (`49.5%`, skipped) + `5,248` ARP (skipped) + `32,749` IPv4 (`21,378` TCP + `7,452` UDP + `3,919` IGMP skipped -> `28,830` IPv4 TCP/UDP packets extracted) + `23` unknown Ethertype frames (skipped).
2. **Bidirectional flow keys & timeout splitting:** First packet initializes `FORWARD` (`src_ip -> dst_ip`); reverse direction matches `REVERSE` on the symmetric 5-tuple; active flows split after `FLOW_TIMEOUT_US = 120,000,000` (`120s` elapsed from `flow.start_us`), on TCP `RST`, or on `ACK` after both-side `FIN`.
3. **Timestamps & packet ordering:** Both captures have `0` backwards out-of-order packets (`max_back_s = 0.0`). `benign-user-traffic-1.pcap` contains anonymized relative packet timestamps (`7.07s` to `81,648.93s` = `22.68 hours`), which is why `flow_started_at` legitimately renders as `1970-01-01 00:00:xx+00` in PostgreSQL.

---

## 5. Observation-Count Analysis (`131,148` in `portscan-3` and `2,511` in `benign-1`)

**The `131,148` observation count in `portscan-3` is 100% legitimate — there is no duplication, double extraction, or caching bug.**

Direct packet-level verification of `ctu-idseval-6-malicious-portscan-3.pcap`:
- **Total raw packets:** `131,237` (capture duration `104.37s`, `0` IP fragments).
- **TCP packet breakdown (`131,234` TCP packets):** `131,147` `S` (SYN), `82` `RA` (RST+ACK), `2` `SA` (SYN+ACK), `2` `R` (RST), `1` `A` (ACK).
- **Unique 5-tuples:**
  - Unique directional TCP 5-tuples: `131,234`.
  - Unique bidirectional TCP 5-tuples: **`131,148`** (exact 1:1 correspondence: `0` keys produced `!= 1` extracted flow!).
  - Exact flow composition in `portscan-3`:
    - `131,064` flows (`99.94%`): `(Total Fwd = 1, Total Bwd = 0)` — single-packet unanswered TCP `SYN` probes (`Len=0`).
    - `82` flows: `(Total Fwd = 1, Total Bwd = 1)` — `SYN` followed by closed-port `RST+ACK` reply (`Len=0`, e.g. dst port `8080`).
    - `2` flows: `(Total Fwd = 2, Total Bwd = 1)` — open-port half-open SYN scan `S -> SA -> R` on **`dst_port=22`** (`Flow Duration=414 us`, `p_atk=0.7426` -> `MALICIOUS`) and **`dst_port=4000`** (`Flow Duration=219 us`, `p_atk=0.5227` -> `BENIGN`, missed by `0.0173` below `0.54`).
- **Why `131,148` flows for `65,535` ports?** The scanner `147.32.80.37` swept all `65,535` destination ports on `147.32.83.161` using two primary ephemeral source ports (`58777` and `58779`, plus 3 ports from `58521`: `65,532 * 2 + 3 * 3` ≈ `131k`, with minor retransmits/replies). Suricata 8.0.9 independently emitted **`131,148` TCP `flow` events**, confirming exact equivalence.
- **Why `2,511` flows from `1,473` unique IPv4 bidirectional 5-tuples in `benign-1`?** The capture spans `22.68 hours`, so periodic mDNS/SSDP/HTTPS sessions split cleanly across `120s` flow windows.

---

## 6. mDNS & Benign Traffic False-Positive Investigation

Breakdown of all **`938` `MALICIOUS`** predictions in `benign-user-traffic-1.pcap` (`2,511` flows total):

| Traffic Group | `gt_label` | Protocol | Dest Port | Total Flows | Pred `BENIGN` | Pred `MALICIOUS` | Mean `p_atk` (FPs) | Mean Fwd / Bwd Pkts (FPs) |
|---|---|---:|---:|---:|---:|---:|---:|---|
| SSDP Multicast (`239.255.255.250`) | `BACKGROUND` | UDP (17) | 1900 | 677 | 190 | 487 (71.9%) | 0.7256 | 3.95 / 0.00 |
| **mDNS Multicast (`224.0.0.251`)** | **`BACKGROUND`** | **UDP (17)** | **5353** | **661** | **308** | **353 (53.4%)** | **0.7505** | **5.35 / 0.00** |
| Host `.114` HTTP (`204.79.197.200`) | `BENIGN` | TCP (6) | 80 | 78 | 41 | 37 (47.4%) | 0.6924 | 7.65 / 6.76 |
| Host `.114` HTTPS (`31.13.*`, `157.240.*`, `131.253.*`) | `BENIGN` | TCP (6) | 443 | 709+ | — | 52 | 0.58–0.98 | ~2–9 / ~1–9 |
| NetBIOS-NS (`192.168.1.255`) | `BACKGROUND` | UDP (17) | 137 | 35 | 28 | 7 | 0.7001 | 12.43 / 0.00 |
| DHCP (`255.255.255.255`) | `BACKGROUND` | UDP (17) | 67 | 21 | 19 | 2 | 0.6940 | 2.50 / 0.00 |

### Why mDNS (`192.168.1.168`, `.134`, `.113 -> 224.0.0.251:5353`) triggers false positives (`353 / 661`, `p_atk` up to `0.9766`)
1. **Packet-payload verification:** Scapy DNS inspection confirmed standard harmless RFC 6762 announcements (`_airport._tcp.local.`, `_atc._tcp.local.`, `.local.` UUIDs); Suricata 8.0.9 decoded `6,192` benign `mdns` events with `0` alerts.
2. **All `353` mDNS FPs are unidirectional (`Total Bwd packets = 0`, `Bwd Segment Size Avg = 0`, `Down/Up Ratio = 0`):** Multicast packets to `224.0.0.251` receive zero unicast reverse-tuple replies on that 5-tuple.
3. **Training data skew on `Bwd = 0` + burst IAT regime:** In `CIC-UNSW-NB15`, **`95.6%` (`5,666 / 5,928`)** of unidirectional multi-packet flows (`Bwd=0, Fwd>=2, Len>0`) are attacks (`Fuzzers`/`Generic`). Comparing feature medians against the `991` mDNS-like flows (`Bwd=0, Fwd 3..15, Dur>=1s, LenFwd 100..5000`) inside `combined_v1_1_corpus.csv`:
   - `benign-1` **mDNS True Negatives (`n=308`)** match long periodic `corpus_benign` keep-alives (`median Dur = 98.77s`, `Fwd IAT Min = 411.9 ms`, `Idle Min = 9.01s`, `Flow IAT Std = 15.92s`).
   - `benign-1` **mDNS False Positives (`n=353`)** are RFC 6762 3–4 packet probe/announcement bursts (`median Dur = 3.07s`, **`Fwd IAT Min = 1.29 ms`**, `Idle Min = 0.0`, `Active Min = 0.0`), matching the short-burst/low-IAT regime of `corpus_attack` (`median Fwd IAT Min = 5 us`) in an out-of-distribution 53-feature space stripped of `protocol=17` and `dst_port=5353`. Notice `v1.0.0` was far worse (`92.5%` FPR on `192.168.1.114` and `92.6%` on `Background` vs `v1.1.0`'s `9.96%` and `52.5%`).

---

## 7. Model Score and Probability Semantics

Audited end-to-end across `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0.cbm`, [predictor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/predictor.py#L414-L497), [DatabaseAnalysisResultService.java](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/backend/src/main/java/com/witness/backend/analysis/service/DatabaseAnalysisResultService.java#L82-L100), [AnalysisResultsResponse.java](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/backend/src/main/java/com/witness/backend/analysis/dto/AnalysisResultsResponse.java#L22-L44), and [AnalysisResultsPage.jsx](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/frontend/src/pages/AnalysisResultsPage.jsx#L194-L221):

1. **Class Ordering Verified:** `model.classes_` is `['ATTACK', 'BENIGN']` (`class_to_index`: `ATTACK=0`, `BENIGN=1`). No class inversion exists in `predictor.py`: `benign_indices = [1]`, `malicious_prob = 1.0 - P(BENIGN) = P(ATTACK)`, and `is_suspicious = (malicious_prob >= 0.54)`.
2. **Why `Model score` and `Suspicious probability` appear complementary:**
   - `Suspicious probability` (`maliciousProbability`) is **always** $P(\text{ATTACK})$.
   - `Model score` (`confidence`) is defined by `predictor.py` (and described on `AnalysisResultsPage.jsx` line 194 as *"The model assigns the displayed class a score on a scale from 0 to 1"*) as the **uncalibrated probability of the *displayed/predicted* class**:
     - When `predictedClass == BENIGN`: `confidence = P(BENIGN) = 1.0 - malicious_prob` -> **`Model score + Suspicious probability == 1.0`** (exact complements, e.g., `0.7013 + 29.9% = 1.0`).
     - When `predictedClass == ATTACK`: `confidence = malicious_prob` -> **`Model score == Suspicious probability`** (identical, e.g., `0.7426` vs `74.3%`).
3. **Threshold-override `< 0.50` confidence behavior:** Because `decision_threshold = 0.54 > 0.50`, flows with `malicious_prob in [0.50, 0.54)` (`44` flows in `benign-1`, `1` flow in `portscan-3`: port `4000` with `p_atk=0.5227`) are classified `BENIGN` with `confidence = 1 - p_atk in (0.46, 0.50]` (explicitly tested in `test_external_generalization_fixes.py`). This is consistent with the API contract rather than a calculation bug.
4. **Confirmed Bug Found in SHAP Explainer Semantics ([explainer.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/explainer.py)):** Because CatBoost binary `classes_` is `['ATTACK', 'BENIGN']`, CatBoost's single `RawFormulaVal` and `shap.TreeExplainer.shap_values` explain log-odds of **`classes_[1] == 'BENIGN'`**, NOT `'ATTACK'`. Previously, `ShapTreeExplainerService.explain_row(..., explained_label="MALICIOUS")` returned un-negated `BENIGN`-space values (e.g., `model_output = -4.0822`, `sigmoid = 0.0166` when `P(MALICIOUS) = 0.9834`), inverting feature attribution signs relative to `explained_label`. **Fixed and regression-tested.**

---

## 8. Training/Inference Feature Compatibility Audit

All 53 `v1.1.0` features (`CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS`), plus the 23 excluded features, were audited quantitatively across `CIC-UNSW-NB15/Data.csv` (`447,915`), `CIC-IDS2017` (`427,146` in corpus + raw `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`), `CSE-CIC-IDS2018` (`448,122`), `combined_v1_1_corpus.csv` (`1,315,356`), and runtime [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py):

| Feature Group | Runtime Extractor vs `CIC-UNSW-NB15/Data.csv` | Cross-Corpus (`IDS2017` / `IDS2018`) Consistency | Impact / Status |
|---|---|---|---|
| **Single-packet unanswered flows (`Fwd=1, Bwd=0, Dur=0`)** | Emits `0.0` for rates & std/IAT; `Total Fwd Packet=1` | **`0` rows in ALL 3 datasets** (`0 / 447,915` UNSW, `0 / 286,467` IDS2017 PortScan, `0 / 1,315,356` combined corpus; `prepare_multidataset_corpus.py` also dropped all `371` `Dur==0` infinite-rate rows in IDS2017 PortScan) | **Critical Training Blind Spot:** `131,064 / 131,148` flows in `portscan-3` collapse to an unseen constant vector -> `P(ATTACK) = 0.3638` (`BENIGN`). |
| **`Subflow Fwd/Bwd Packets & Bytes` (4 features in `v1.1.0`)** | Matches `Data.csv` (`0` on `100%` of `<1s` flows; `72.4%` of `>=1s` flows) | **Broken across datasets:** `100.0%` of `IDS2017` (`427,146`) and `IDS2018` (`448,122`) set `Subflow* == Total*` for ALL durations (`<1s` and `>=1s`), vs `0` in UNSW `<1s`! | **Severe Schema Leak:** CatBoost uses `Subflow Fwd Bytes == 0` as a UNSW/Attack proxy on short TLS flows, pushing confirmed `192.168.1.114` HTTPS flows (`idx=1638`: `0.9834`, `1562`: `0.9727`, `1557`: `0.9693`) to FP! Setting `Subflow=Total` counterfactual drops them to `0.4333`, `0.1239`, `0.1063`. |
| **`Average Packet Size` & `Packet Length Mean/Std`** | Double-seeds `first_payload` identically to Java `BasicFlow()` + `addPacket()` | Verified exact empirical match to the 8th decimal across UNSW (`AvgPkt=327.27`), IDS2017 (`50.66666667`, `std=11.54700538`, `AvgPkt=76.0`), and IDS2018 (`47.33333333`, `AvgPkt=71.0`) | **Verified Compatible** on multi-pkt flows (no change made). Note: on unseen 1-pkt `Len>0` flows, double-seeding yields `Average Packet Size = 2 * L`. |
| **`Down/Up Ratio`** | `int(tot_bwd // tot_fwd)` (`float`) | `100.0%` exact integer floor match (`Data.csv` has `0` fractional rows) | **Verified Compatible.** |
| **`Active*` & `Idle*` (`5s` threshold)** | Skips `0`-duration active bursts; `min Idle Max = 5,000,047 us` | Matches `Data.csv` (`2,283` `Idle>0` rows, `6` with `Active Max==0`, `min Idle Max = 5,000,047`) | **Verified Compatible.** |
| **Excluded 23 Features (`SYN/RST/FIN/ACK`, WinBytes, SegSize)** | Extracted accurately in 76-col profile, dropped by `v1.1.0` contract | Intentionally excluded to stop V3/V4 OS-fingerprint memorization | Leaves model unable to distinguish `SYN` scan / `RST` probes or UDP vs TCP semantics when combined with missing host fan-out. |

Additional secondary code bug found in [flow_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/flow_extractor.py#L113-L128): `extract_flows_from_capture` validated `capture_path.is_file()` before launching `flow_extractor_worker` with `cwd=engine_root` without calling `capture_path.resolve()`, causing callers passing repo-relative `Path(...)` (including `tests/external_validation/evaluator.py --pcaps-root tests\external-pcaps`) to fail with exit code 3. **Fixed and regression-tested.**

---

## 9. Suricata Correlation Results (Auxiliary Tool)

No Suricata code or configuration existed in the repository (`backend/src`, `frontend/src`, `engine/app`, `compose.yml` had zero references). To run an independent auxiliary inspection cleanly without altering WITNESS architecture, official **`Suricata 8.0.9` (`jasonish/suricata:latest`)** was run with **`53,766` Emerging Threats Open (`et-open`) rules** via read-only Docker mounts (`eve.json` outputs correlated by canonical bidirectional 5-tuple + protocol, never matching `flow_id`):

| Capture | Suricata EVE Events | Suricata Flow Breakdown | Alert Signatures (All Severity 3 Informational) | WITNESS vs Suricata Correlation |
|---|---|---|---|---|
| **`portscan-3.pcap`** | `flow`: `131,150`, `stats`: `7` | TCP: **`131,148`**, ICMP: `2` (unique TCP 5-tuples exact match with WITNESS `131,148`!) | **None (`0` alerts)** — default Suricata ET-Open rules lack stateful cross-flow `SYN` fan-out threshold alerts on single-packet sweeps | Agreement on `131,147` misses (`WITNESS=BENIGN, Suricata=0 alerts` on confirmed `MALICIOUS` scan!). `1` disagreement (`flow-000001` dst port `22`: `WITNESS=MALICIOUS (0.7426)`, `Suricata=no alert`). |
| **`benign-user-traffic-1.pcap`** | `flow`: `35,770`, `mdns`: **`6,192`**, `dns`: `728`, `tls`: `598`, `http`: `149`, `fileinfo`: `124`, **`alert`: `115`** | `IPv6-ICMP`: `31,600`, UDP: `3,409`, TCP: `761` (unique TCP/UDP 5-tuples: `1,856`) | `ET INFO Spotify P2P Client` (`90`, Not Suspicious Traffic), `SURICATA Ethertype unknown` (`23`), `SURICATA HTTP Response excessive header repetition` (`2`) | Zero severity 1–2 alerts. `mdns` decoded cleanly (`6,192` events, `0` alerts), while WITNESS flagged **`849` `BACKGROUND` (`487` SSDP, `353` mDNS) + `88` `BENIGN` flows** without Suricata alert. All `224` Spotify P2P flows flagged by Suricata `ET INFO` were `BENIGN` in WITNESS (`p_atk ~0.29–0.30`). Only `1` `.114` HTTP `443/80` overlap (`WITNESS=MALICIOUS` & Suricata HTTP header repetition info alert). |

---

## 10. Confirmed Root Causes (Summary Classification)

| # | Root Cause Category | Exact Verified Cause | Affected Observation(s) |
|---|---|---|---|
| **RC1** | **Training Data Coverage Gap** | **Zero single-packet `(Fwd=1, Bwd=0)` flows in training (`0 / 1,315,356`):** Neither UNSW, IDS2017 PortScan (all victim `RST+ACK` replies `1+1`), nor IDS2018 retained unanswered `SYN` flows; `prepare_multidataset_corpus.py` also discarded `Duration==0` infinite-rate rows. | `131,064 / 131,148` FNs in `portscan-3` (`p_atk=0.3638`). |
| **RC2** | **Cross-Dataset Formula Leak in `v1.1.0` Corpus** | **`Subflow*` V3 vs V4 mismatch inside `INVARIANT_53`:** `prepare_multidataset_corpus.py` mixed UNSW (`Subflow=0` on `<1s` flows) with IDS2017/2018 (`Subflow=Total`), turning `Subflow=0` at inference into a strong UNSW/Attack proxy (`-1.27` to `-1.45` BENIGN logit). | High-confidence FPs (`0.97–0.98`) on confirmed `192.168.1.114` TLS flows, and `-0.267` suppression on `portscan-3`'s `82` `(1+1)` `SYN+RA` flows. |
| **RC3** | **Domain Shift & Architecture Scope Limits** | **(a) Unidirectional multicast (`Bwd=0`) LAN baseline gap:** RFC 6762 mDNS announcement bursts (`3.07s`, `Fwd IAT Min ~1.3 ms`) & SSDP broadcasts match short-burst unidirectional attack profiles in UNSW (`95.6%` Attack) without protocol/port context (`UDP:5353`, `UDP:1900`).<br>**(b) Single-flow isolation + omitted TCP flags:** Without per-`src_ip` unique-`dst_port` window features or `SYN`/`RST` flags, isolated `1`-pkt SYN or `1+1` closed-port flows remain statistically ambiguous. | `849` `BACKGROUND` multicast/broadcast FPs (`353` mDNS, `487` SSDP) in `benign-1`; missed closed-port & `port 4000` (`0.5227`) probes in `portscan-3`. |
| **RC4** | **Ground-Truth Granularity vs UI Display Scope** | CTU-IDSEVAL-6 `.labels.config` marks non-`.114` LAN hosts (`1,617` flows) as `Background`, excluded by `evaluator.py` (`89 / 894 = 9.96%` FP) while displayed unexcluded in WITNESS UI (`938 / 2,511 = 37.4%` Suspicious). | App discrepancy between earlier report (`89` FPs) and UI (`938` Suspicious). |
| **RC5** | **Code/Pipeline Bugs Fixed During Investigation** | (1) `ShapTreeExplainerService` inverted binary SHAP signs for `classes_=['ATTACK', 'BENIGN']`.<br>(2) `extract_flows_from_capture` failed on relative `Path` due to `cwd=engine_root`.<br>(3) `test_external_validation_suite.py` passed non-UUID `"valid.pcap"` to `prepare_capture_flows`. | Engine SHAP API readiness, relative-path evaluation runs, and external validation test suite. |

---

## 11. Corrections Implemented

Keeping all `v1.0.0` and `v1.1.0` model weights, authentication/authorization, and frontend/backend contracts unchanged, four targeted corrections were implemented:

1. **[engine/app/services/explainer.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/explainer.py):** Updated `ShapTreeExplainerService` (`_resolve_binary_target_index` + sign alignment in `explain_row`) so binary CatBoost `RAW` SHAP attributions and `base_value` are negated automatically whenever the requested `explained_label` corresponds to `classes_[0]` (such as `'ATTACK'` in `v1.1.0`'s `['ATTACK', 'BENIGN']`), ensuring positive SHAP values consistently push toward `explained_label` and `sigmoid(model_output) == P(explained_label)`.
2. **[engine/app/services/flow_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/flow_extractor.py) & [tests/external_validation/evaluator.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external_validation/evaluator.py):** Resolved `capture_path.resolve()` before spawning the subprocess worker under `cwd=engine_root`, and resolved `--pcaps-root` in `evaluator.py` so CLI callers passing relative paths succeed cleanly.
3. **[engine/training/prepare_multidataset_corpus.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/prepare_multidataset_corpus.py):** Added `normalize_zero_duration_rates` (`0.0` instead of dropping `Duration == 0` non-finite rate rows), `harmonize_subflow_to_v4` (aligning sub-1s Java-V3 `Subflow*` to Java-V4 `0.0`), and the `--harmonize` CLI option while keeping default behavior 100% reproducible.
4. **[tests/external_validation/test_external_validation_suite.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external_validation/test_external_validation_suite.py):** Passed a compliant UUID storage key (`f"{uuid.uuid4()}.pcap"`) when calling `prepare_capture_flows`.
5. **Docker Engine Rebuild:** Rebuilt and verified healthy `witness-engine-1` with all updated `engine/app` modules active.

---

## 12. Regression Tests Added

Added in [engine/tests/test_external_generalization_fixes.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/tests/test_external_generalization_fixes.py):
- `test_shap_explainer_orients_binary_attack_benign_polarity_correctly`: trains a binary CatBoost model with `classes_ == ['ATTACK', 'BENIGN']` and asserts `sigmoid(model_output)` equals `P(ATTACK)` for `explained_label="MALICIOUS"`, `P(BENIGN)` for `"BENIGN"`, and exact sign reversal (`mal_exp.model_output == -ben_exp.model_output`).
- `test_single_packet_syn_probes_produce_exact_1to1_finite_flows_and_threshold_confidence`: verifies exact `1:1` extraction (`4` packets -> `4` flows, `Flow Duration == 0`, finite `0.0` rates) AND tests relative `Path(...)` execution under `os.chdir(tmp)`.
- `test_corpus_harmonization_normalizes_zero_duration_rates_and_subsecond_subflows`: verifies `Duration==0` `inf`/`NaN` rate normalization and `<1s` `Subflow*` zeroing while preserving `>=1s` subflows.

**Executed verification results after final edits:**
- **Linux Docker Container Engine Suite** (`docker compose run --rm ... python -m unittest discover -s /app/tests -v`): **`92/92` tests passed in `16.360s` (`exit code 0`)**. *(Note: Running on Windows host directly fails 2 pre-existing `test_predictor.py` symlink creation tests with `WinError 1314` due to unprivileged Windows symlinks; all 92 pass inside the Linux container.)*
- **External Validation Framework Suite** (`tests.external_validation.test_external_validation_suite`): **`3/3` tests passed in `3.805s` (`exit code 0`)**.
- **Frontend Unit Tests** (`npm test -- --run`): **`12/12` test files, `106/106` tests passed in `9.11s` (`exit code 0`)**.

---

## 13. Before-and-After Results

### A. Live Engine & SHAP Output Parity (`witness-engine-1`)
- **Before fix (`v1.1.0`, `classes_=['ATTACK', 'BENIGN']`):** On `1`-packet `SYN` (`P(ATTACK) = 0.363834`), `ShapTreeExplainerService.explain_row(..., explained_label="MALICIOUS")` returned `base_value = +0.9845`, `model_output = +0.5588` (`sigmoid = 0.6362 = P(BENIGN)`). On `idx=1638` TLS FP (`P(ATTACK) = 0.9834`), it returned `model_output = -4.0822` (`sigmoid = 0.0166`).
- **After fix (live container check):** On `1`-packet `SYN`, `explained_label="MALICIOUS"` returns `base_value = -0.9845`, `model_output = -0.5588` (**`sigmoid = 0.363834 == P(ATTACK)`**), and `explained_label="BENIGN"` returns `base_value = +0.9845`, `model_output = +0.5588` (`sigmoid = 0.636166 == P(BENIGN)`).

### B. Re-Evaluated 20-Capture External Suite (`v1.1.0`, unchanged weights)
Re-running [evaluator.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external_validation/evaluator.py) after fixing the relative-path extraction bug processed **`19 / 20` captures cleanly** (`iot-23/malware-42-1-trojan` failed validation as corrupted PCAP as expected; `353,824` flow-level evaluated rows; `0` pipeline errors):

| Dataset / Scope | Evaluated Flows | TP | TN | FP | FN | Precision | Recall | FPR | Macro F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Overall Flow-Level (`CTU-IDSEVAL-6` + `IoT-23`)** | 353,824 | 139,639 | 7,976 | 1,771 | 204,438 | 0.98748 | 0.40584 | 0.18170 | 0.32353 |
| **`CTU-IDSEVAL-6` (`6` captures, `Background` excluded)** | 261,005 | 63,054 | 853 | 89 | 197,009 | 0.99859 | 0.24246 | 0.09448 | 0.19938 |
| `  └─ benign-user-traffic-1` (explicit `Benign` `.114` only) | 894 | 0 | 805 | 89 | 0 | — | — | 0.09955 | 0.47381 |
| `  └─ malicious-malware-1` | 3,571 | 3,523 | 40 | 0 | 8 | 1.00000 | 0.99773 | 0.00000 | 0.95398 |
| `  └─ malicious-malware-2` | 123,193 | 59,528 | 8 | 0 | 63,657 | 1.00000 | 0.48324 | 0.00000 | 0.32593 |
| `  └─ malicious-portscan-1 / 2 / 3` | 1,999 / 200 / 131,148 | 1 / 1 / 1 | 0 / 0 / 0 | 0 / 0 / 0 | 1,998 / 199 / 131,147 | 1.00000 | 0.00050 / 0.00500 / 0.00001 | 0.00000 | 0.00050 / 0.00498 / 0.00001 |
| **`IoT-23` (`4` valid captures, Zeek aligned)** | 92,819 | 76,585 | 7,123 | 1,682 | 7,429 | 0.97851 | 0.91157 | 0.19103 | 0.77689 |
| **Capture-Level Only (`CTU-13` & `USTC-TFC2016`)** | 62,684 (unlabelled/capture-only) | — | — | — | — | — | — | Benign capture preds: `CTU-Normal-13` 1/34, `Normal-4-DNS` 11/1787; `USTC Benign` 12,111/20,950 | Malicious capture preds: `DonBot` 2,489/4,862, `Rbot` 12/171, `Tinba` 0/10,442, `Zeus` 1,001/22,438 |

*Measured Stage Latency (`benign-user-traffic-1`, `3` repeats, `2,511` flows / `75,356` packets):* Validation `71,778.8 ms`, Extraction `19,447.2 ms`, Preprocessing `625.3 ms`, API Inference `1,451.7 ms` (`1,729.6 flows/s`), Vectorized Model `7.49 ms` (`335,386 flows/s`), Total `93.30s`.

### C. Diagnostic Counterfactual Impact of the `Subflow` Schema Mismatch (Not Deployed Weights)
Keeping `v1.1.0` weights fixed and flipping `<1s` `Subflow*` from UNSW V4 (`0`) to IDS2017/2018 V3 (`Total`) solely to measure feature-leak magnitude:
- Confirmed `192.168.1.114` HTTPS false positives dropped: `idx=1638` (`0.9834 -> 0.4333`), `idx=1562` (`0.9727 -> 0.1239`), `idx=1557` (`0.9693 -> 0.1063`); total `.114` FPs fell `89 -> 74` (`-16.9%`).
- `portscan-3` `82` `(Fwd=1, Bwd=1)` `SYN+RA` probes jumped `mean p_atk = 0.1398 -> 0.4069` (`+0.2671`), though still `< 0.54`, while `1`-packet `SYN` probes stayed `0.3619`.

---

## 14. Remaining Uncertainties and Limitations

1. **Unlabelled `BACKGROUND` flows in `benign-user-traffic-1`:** Strictly following `.labels.config`, the `1,617` non-`.114` LAN flows cannot be counted in formal benchmark ground-truth metrics without host verification logs, though packet-level inspection shows benign RFC 6762/UPnP discovery (`849` flagged `MALICIOUS` by `v1.1.0`).
2. **Per-flow observability blind spot (`portscan-3` & `Tinba`):** Isolated `1`-packet TCP `SYN` packets carry zero L4 payload bytes; without TCP flag indicators (`SYN`/`RST`) and short-window per-`src_ip` destination fan-out counts, a per-flow classifier cannot reliably separate unanswered scan probes from isolated benign timeouts.
3. **IPv6 & Non-TCP/UDP Blind Spot:** `cic_unsw_extractor.py` ignores IPv6 (`49.5%` of `benign-1` packets!), ICMP, and IGMP.
4. **`Subflow*` on `>= 1s` flows:** Even after `<1s` V4 normalization, `CIC-UNSW-NB15` still differs from `IDS2017`/`IDS2018` on `77.4%` of `>= 1s` flows (`Subflow == 0` when no gap `> 1s`). Dropping the 4 `Subflow*` columns cleanly before `v1.2.0` retraining is cleaner than partial imputation.
5. **Probability Calibration:** Outputs remain uncalibrated tree log-odds probabilities; calibrating via an untouched validation slice is recommended alongside any threshold update.

---

## 15. Retraining Recommendation (`v1.2.0`)

**Retraining IS justified — but ONLY after applying the following exact corpus, schema, and feature changes first (do NOT retrain on the current `v1.1.0` 53-feature corpus unchanged):**

1. **Remove `Subflow*` (`4` columns) or Harmonize Across All Durations:** Exclude `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, and `Subflow Bwd Bytes` from the cross-domain training schema (making an `INVARIANT_49` schema) so UNSW V4 vs IDS2017/2018 V3 formula discrepancies can never act as dataset-origin proxies.
2. **Include Harmonized `Duration == 0` & Single-Packet Flows + Scan Representation:** Build the next corpus with `--harmonize` (keeping `Duration == 0` flows with `0.0` rates) AND include real/labelled single-packet unanswered `SYN` & closed-port `(1+1)` scan examples from **independent non-test** captures (keeping `CTU-IDSEVAL-6` held out for unbiased test evaluation!).
3. **Restore Protocol & Safe Aggregated Context (Without OS/WinBytes Leakage):** Keep OS/stack columns excluded (`Init Win Bytes`, `Fwd Seg Size Min`, `Header Lengths`), evaluate adding `protocol` (`TCP=6`, `UDP=17`) and binary/windowed scan/discovery context (or validated safe TCP `SYN`/`RST` indicators across extractors where verified consistent) plus sliding-window per-`src_ip` unique `(dst_ip, dst_port)` / `SYN` ratio features computed symmetrically in training & runtime extractor.
4. **Expand Benign LAN Multicast/Broadcast Coverage:** Include independent benign LAN captures containing RFC 6762 mDNS (`5353`), SSDP (`1900`), NetBIOS (`137`), and DHCP (`67`) bursts so short-interval unidirectional service announcements are represented as `BENIGN`.
5. **Apply Post-Hoc Probability Calibration & PR/FPR Validation Tuning:** Calibrate probabilities (`CalibratedClassifierCV` / isotonic or Platt on the validation fold) before selecting the deployment threshold for `v1.2.0`.
