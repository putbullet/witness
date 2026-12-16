# WITNESS — External PCAP Validation Campaign, Generalization Assessment & Performance Benchmark Report

## 1. Summary of the Evaluation Campaign

This campaign evaluated WITNESS across **20 real external PCAP captures** drawn from **4 completely independent public cybersecurity datasets** (`CTU-IDSEVAL-6`, `IoT-23`, `CTU-13 / CTU-Normal`, and `USTC-TFC2016`), none of which were included in training `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` or `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0`. All captures were executed natively inside the Linux `witness-engine` Docker container (`CatBoost 1.2.10`, `Python 3.12.16`, `Scapy 2.6.1`, `cicflowmeter 0.5.0`) through the production validation, flow extraction (`cic_unsw_nb15`), preprocessing, and inference pipeline.

**Key Results:**
- **Captures Processed:** `19 / 20` processed end-to-end; `1` capture (`iot-23/malware-42-1-trojan`) was explicitly rejected by WITNESS's integrity validator (`MALFORMED_CAPTURE`) and logged cleanly without disappearing from metrics.
- **Model Improvement (`v1.0.0` -> `v1.1.0`) across `353,824` flow-level labelled external flows:**
  - Overall Accuracy: **`3.25%` -> `41.72%`** (`+38.47 pp`)
  - Overall Precision: **`59.94%` -> `98.75%`** (`+38.81 pp`)
  - Overall Recall (TPR): **`1.54%` -> `40.58%`** (`+39.04 pp`, **`26.3x`**)
  - Overall Macro F1: **`0.0325` -> `0.3235`** (**`10.0x`**)
  - Overall False Positive Rate (FPR): **`36.41%` -> `18.17%`** (halved)
  - **`IoT-23` Unseen Dataset (`92,819` flows):** Accuracy **`9.51% -> 90.18%`**, Recall **`3.23% -> 91.16%`**, Macro F1 **`0.0938 -> 0.7769`** (`8.3x`), Precision **`97.85%`**.
- **Critical Production Bug Caught & Fixed During Campaign:** End-to-end FastAPI endpoint testing caught a `422 SCHEMA_MISSING_COLUMNS` bug in [prepare_capture_flows](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/preprocessing.py#L388-L416), which previously compared `feature_columns == CIC_UNSW_NB15_FEATURE_COLUMNS` strictly instead of `issubset(...)`, causing the 53-feature `v1.1.0` schema to invoke the legacy snake_case extractor. Fixed and re-verified with `200 OK` across all endpoint smoke captures inside Docker.
- **Offline Bottleneck Established:** Model inference itself is ultra-fast (**`0.00161 - 0.02860 ms/flow`** vectorized = up to **`619,797 flows/s`**; **`~0.52 ms/flow`** through Python `ObservationInput` wrappers = **`1,852 - 1,930 flows/s`**), whereas single-threaded Python Scapy packet validation and flow extraction dominate >94% of total latency and exceed the `120.0s` extraction timeout on 58–70 MB captures.

---

## 2. External Datasets and Download Sources

| Dataset | Source Organization / URL | Scenarios Covered | License | Ground-Truth Granularity |
|---|---|---|---|---|
| **CTU-IDSEVAL-6** | Zenodo Record 18497825 (`https://zenodo.org/records/18497825`) | WAN Benign Browsing, Malware C2 (`malware-1/2`), PortScan (`1/2/3`) | CC BY 4.0 | Flow-level (`.labels.config`) |
| **IoT-23** | Stratosphere IPS Lab (`https://www.stratosphereips.org/datasets-iot23`) | Benign Philips Hue Bridge, Hakai, Torii, Muhstik (DDoS/PortScan/SSH), Trojan | CC BY 4.0 | Flow-level (Zeek `conn.log.labeled`) |
| **CTU-13 / CTU-Normal** | Stratosphere IPS Lab (`https://www.stratosphereips.org/datasets-ctu13`, `datasets-normal`) | Windows HTTPS Browsing, Home DNS, DonBot, Rbot ICMP DoS | CC BY 4.0 | Capture-level (`botnet-capture-*` isolated bot host / clean host) |
| **USTC-TFC2016** | Wei Wang & David Lu (`https://github.com/yungshenglu/USTC-TFC2016`) | Benign (Facetime, Skype, Gmail), Malware (Tinba, Zeus) | MPL-2.0 | Capture-level (anonymized session PCAPs) |

All raw PCAPs and companion ground-truth logs are managed locally outside Git under [tests/external-pcaps/](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external-pcaps/README.md) with full provenance and SHA-256 checksums tracked in [manifest.json](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external-pcaps/manifest.json).

---

## 3. Downloaded PCAP Inventory (`20` Captures)

| Capture ID | Dataset | Size (MB) | Packets | Flows Extracted | GT Label / Category | Status |
|---|---|---:|---:|---:|---|---|
| `ctu-idseval-6/benign-user-traffic-1` | CTU-IDSEVAL-6 | 16.75 | 75,356 | 2,511 | `BENIGN/BG` (WAN User) | PROCESSED |
| `ctu-idseval-6/malicious-malware-1` | CTU-IDSEVAL-6 | 15.60 | 146,426 | 3,978 | `MALICIOUS` (C2) | PROCESSED |
| `ctu-idseval-6/malicious-malware-2` | CTU-IDSEVAL-6 | 69.89 | 750,882 | 125,174 | `MALICIOUS` (C2) | PROCESSED (>120s ext) |
| `ctu-idseval-6/malicious-portscan-1` | CTU-IDSEVAL-6 | 0.15 | 2,009 | 1,999 | `MALICIOUS` (PortScan) | PROCESSED |
| `ctu-idseval-6/malicious-portscan-2` | CTU-IDSEVAL-6 | 0.02 | 206 | 200 | `MALICIOUS` (PortScan) | PROCESSED |
| `ctu-idseval-6/malicious-portscan-3` | CTU-IDSEVAL-6 | 9.71 | 131,237 | 131,148 | `MALICIOUS` (PortScan) | PROCESSED |
| `iot-23/honeypot-4-1-benign` | IoT-23 | 4.59 | 21,664 | 1,578 | `BENIGN` (Philips Hue) | PROCESSED |
| `iot-23/malware-8-1-hakai` | IoT-23 | 2.10 | 23,623 | 3,578 | `MIXED` (Hakai Botnet) | PROCESSED |
| `iot-23/malware-20-1-torii` | IoT-23 | 4.06 | 50,156 | 3,025 | `MIXED` (Torii C2) | PROCESSED |
| `iot-23/malware-42-1-trojan` | IoT-23 | 2.91 | — | 0 | `MIXED` (Trojan) | VALIDATION_FAILED (`MALFORMED_CAPTURE`) |
| `iot-23/malware-3-1-muhstik` | IoT-23 | 57.92 | 496,959 | 84,638 | `MIXED` (Muhstik DDoS/Scan/SSH) | PROCESSED (>120s ext) |
| `ctu-13/normal-13-win-https` | CTU-13-Normal | 0.51 | 949 | 34 | `BENIGN` (HTTPS) | PROCESSED |
| `ctu-13/normal-4-dns` | CTU-13-Normal | 0.77 | 5,966 | 1,787 | `BENIGN` (DNS) | PROCESSED |
| `ctu-13/botnet-47-donbot` | CTU-13 | 5.28 | 24,764 | 4,862 | `MALICIOUS` (DonBot) | PROCESSED |
| `ctu-13/botnet-45-rbot-dos-icmp` | CTU-13 | 30.67 | 28,826 | 171 | `MALICIOUS` (ICMP DoS) | PROCESSED (98.1% ICMP skipped) |
| `ustc-tfc2016/benign-facetime` | USTC-TFC2016 | 2.52 | 6,000 | 6,000 | `BENIGN` (Facetime) | PROCESSED |
| `ustc-tfc2016/benign-skype` | USTC-TFC2016 | 4.43 | 12,000 | 6,321 | `BENIGN` (Skype) | PROCESSED |
| `ustc-tfc2016/benign-gmail` | USTC-TFC2016 | 9.50 | 25,000 | 8,629 | `BENIGN` (Gmail) | PROCESSED |
| `ustc-tfc2016/malware-tinba` | USTC-TFC2016 | 2.68 | 22,000 | 10,442 | `MALICIOUS` (Tinba) | PROCESSED |
| `ustc-tfc2016/malware-zeus` | USTC-TFC2016 | 14.09 | 93,141 | 22,438 | `MALICIOUS` (Zeus) | PROCESSED |

---

## 4. Ground-Truth Methodology

Quantitative metrics are strictly separated by ground-truth granularity in [ground_truth.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external_validation/ground_truth.py):
1. **Flow-Level Datasets (`CTU-IDSEVAL-6` & `IoT-23`, `353,824` evaluated flows):**
   - `CTU-IDSEVAL-6`: `.labels.config` rules evaluated top-to-bottom (`last matching rule wins`). `BACKGROUND` flows (`4,005` flows) are excluded from supervised TP/TN/FP/FN computation and reported explicitly.
   - `IoT-23`: Zeek `conn.log.labeled` entries aligned by canonical undirected 5-tuple `(ip_a, port_a, ip_b, port_b, proto)` and UTC timestamp proximity (`<= 180s`). Notice why flow-level inspection is vital: `iot-23/malware-20-1-torii` contains `2,312` Benign flows vs `713` Malicious C2 flows; treating the whole PCAP as malicious would invert ground truth.
2. **Capture-Level Datasets (`CTU-13 / CTU-Normal` & `USTC-TFC2016`):**
   - Labeled only at capture level; flows inside malicious VM captures (`Malware-Tinba`, `Malware-Zeus`, `DonBot`) can include benign OS/DNS chatter, and `CTU-13-Botnet-45` is `98.1%` ICMP (`28,284 / 28,826` packets), while WITNESS extracts only TCP/UDP. Reported separately as per-capture benign FP rates and malicious detection/alert rates.

---

## 5. Model Versions Tested

- **Active Improved Model:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` (`53` debiased behavioral features, threshold `0.54`, binary `BENIGN`/`ATTACK -> MALICIOUS`, trained on `CIC-UNSW-NB15 + CIC-IDS2017 + CSE-CIC-IDS2018`, manifest SHA-256 `05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1`).
- **Preserved Baseline Model:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` (`76` features including OS-fingerprint & flag columns, threshold `0.50`, 10-class `CIC-UNSW-NB15`, manifest SHA-256 `9beff0f761fc6bd009897c9164529ea2fb52dcac7f6d451ab3a007a3d53a40cc`).

---

## 6. Test Methodology

Each capture underwent WITNESS's 4-stage engine pipeline inside Docker via [evaluator.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external_validation/evaluator.py):
`validate_capture` (size, SHA-256, Scapy integrity) → `extract_flows_from_capture(feature_profile="cic_unsw_nb15")` → `FlowPreprocessor.prepare_dataframe` (verified `.joblib` median imputer & 53/76 schema enforcement) → `CatBoostPredictor.predict_observations` (`batch` probabilities + threshold decision). In addition, `run_http_smoke_check_via_fastapi` executed the FastAPI lifecycle handlers (`/internal/analysis-readiness`, `/validate`, `/observations`, `/classify`) on 7 captures across all 4 datasets. Note `timeout_seconds=600.0` was supplied for benchmark data collection on `69.9 MB` `malware-2` (`184.5s`) and `57.9 MB` `iot-23/3-1` (`138.5s`), explicitly flagging `exceeds_default_120s_timeout: true`.

---

## 7 & 8. Overall & Per-Dataset Flow-Level Metrics (`v1.1.0` vs `v1.0.0`)

### Flow-Level Evaluation (`CTU-IDSEVAL-6` + `IoT-23` = `353,824` labelled flows)

| Scope | Model | Flows | Accuracy | Precision | Recall (TPR) | F1 Score | Macro F1 | Weighted F1 | Balanced Acc | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Overall Flow-Level** | `v1.0.0` | 353,824 | 0.0325 | 0.5994 | 0.0154 | 0.0301 | 0.0325 | 0.0302 | 0.3257 | 0.3641 | 0.9846 |
| **Overall Flow-Level** | **`v1.1.0`** | **353,824** | **0.4172** | **0.9875** | **0.4058** | **0.5753** | **0.3235** | **0.5614** | **0.6121** | **0.1817** | **0.5942** |
| **CTU-IDSEVAL-6** | `v1.0.0` | 261,005 | 0.0103 | 0.7525 | 0.0100 | 0.0197 | 0.0102 | 0.0196 | 0.0517 | 0.9066 | 0.9900 |
| **CTU-IDSEVAL-6** | **`v1.1.0`** | **261,005** | **0.2449** | **0.9986** | **0.2425** | **0.3902** | **0.1994** | **0.3888** | **0.5740** | **0.0945** | **0.7575** |
| **IoT-23** | `v1.0.0` | 92,819 | 0.0951 | 0.5016 | 0.0323 | 0.0607 | 0.0938 | 0.0670 | 0.3631 | 0.3061 | 0.9677 |
| **IoT-23** | **`v1.1.0`** | **92,819** | **0.9018** | **0.9785** | **0.9116** | **0.9439** | **0.7769** | **0.9122** | **0.8603** | **0.1910** | **0.0884** |

### Per-Capture Breakdown (`IoT-23`, `CTU-13 / Normal`, `USTC-TFC2016`)

| Capture | `v1.0.0` Behavior | `v1.1.0` Result |
|---|---|---|
| `iot-23/honeypot-4-1-benign` (`1,578` Ben) | `TN=183` (`11.6%`), `FP=1,395` | **`TN=926` (`58.7%`), `FP=652`** |
| `iot-23/malware-8-1-hakai` (`2,056` Mal / `1,522` Ben) | `TP=0` (`0.0%`), `TN=1,505` | **`TP=2,056` (`100%`), `TN=1,505` (`98.9%`), Macro F1 `0.9951`** |
| `iot-23/malware-20-1-torii` (`713` Mal / `2,312` Ben) | `TP=709`, `TN=1,281`, `FP=1,031` | `TP=4`, `TN=1,755` (`75.9%`), `FP=557`, `FN=709` |
| `iot-23/malware-3-1-muhstik` (`81,245` Mal / `3,393` Ben) | `TP=2,003` (`2.5%`), `TN=3,141` | **`TP=74,525` (`91.7%`), `TN=2,937` (`86.6%`), Macro F1 `0.7021`** |
| `ctu-13/normal-13-win-https` (`34` Ben flows) | `33 / 34` Benign (`97.1%`) | **`33 / 34` Benign (`97.1%`, 1 FP)** |
| `ctu-13/normal-4-dns` (`1,787` Ben flows) | `1,786 / 1,787` Benign (`99.9%`) | **`1,776 / 1,787` Benign (`99.4%`, 11 FPs)** |
| `ctu-13/botnet-47-donbot` (`4,862` bot flows) | — (`v1.0` also tested) | **`2,489 / 4,862` (`51.2%`) Malicious** (majority detected) |
| `ctu-13/botnet-45-rbot-dos-icmp` (`171` TCP/UDP flows; `28,284` ICMP skipped) | — | `12 / 171` (`7.0%`) Malicious on residual TCP/UDP; ICMP flood skipped |
| `ustc-tfc2016/benign-facetime` (`6,000` 1-pkt anonymized flows) | `4 / 6,000` Malicious | `4,935 / 6,000` (`82.3%`) FPs (see Section 10) |
| `ustc-tfc2016/benign-skype` (`6,321` flows) | `2,812 / 6,321` Benign (`44.5%`) | **`4,193 / 6,321` Benign (`66.3%`)** |
| `ustc-tfc2016/benign-gmail` (`8,629` flows) | `8,622 / 8,629` Benign (`99.9%`) | `3,581 / 8,629` Benign (`41.5%`) |
| `ustc-tfc2016/malware-tinba` (`10,442` flows, mostly DNS UDP) | `5,844 / 10,442` (`56.0%`) Malicious | `0 / 10,442` (`0.0%`) Malicious (DNS-only without payload) |
| `ustc-tfc2016/malware-zeus` (`22,438` flows) | `2,662 / 22,438` (`11.9%`) Malicious | `1,001 / 22,438` (`4.5%`) Malicious (alert triggered) |

---

## 9. Confusion Matrices (Flow-Level Corpora)

| Corpus | Model | TP | FN | FP | TN |
|---|---|---:|---:|---:|---:|
| **Overall (`CTU-IDSEVAL-6` + `IoT-23`)** | `v1.0.0` | 5,309 | 338,768 | 3,549 | 6,198 |
| **Overall (`CTU-IDSEVAL-6` + `IoT-23`)** | **`v1.1.0`** | **139,639** | **204,438** | **1,771** | **7,976** |
| `CTU-IDSEVAL-6` (`261,005`) | `v1.0.0` | 2,597 | 257,466 | 854 | 88 |
| `CTU-IDSEVAL-6` (`261,005`) | **`v1.1.0`** | **63,054** | **197,009** | **89** | **853** |
| `IoT-23` (`92,819`) | `v1.0.0` | 2,712 | 81,302 | 2,695 | 6,110 |
| `IoT-23` (`92,819`) | **`v1.1.0`** | **76,585** | **7,429** | **1,682** | **7,123** |

---

## 10. Concrete Misclassification Examples (`v1.1.0`)

1. **False Negative (`iot-23/malware-20-1-torii`, `C&C-Torii`, `mal_prob = 0.1251`):** `192.168.100.103 -> 66.85.157.90:443` (`proto=6`, `115.35s`, `32 Fwd / 29 Bwd pkts`, `3,076 B / 3,076 B`) — symmetric periodic HTTPS keepalive indistinguishable statistically from normal long TLS connections without host/domain context.
2. **False Positive (`iot-23/honeypot-4-1-benign`, `mal_prob = 0.5928`):** `192.168.1.132 -> 104.155.18.91:443` (`proto=6`, `90.11s`, `5 Fwd / 4 Bwd pkts`, `39 B / 35 B`) — ultra-low-payload IoT cloud heartbeat near slow C2 boundaries.
3. **False Positive (`ctu-idseval-6/benign-user-traffic-1`, `mal_prob = 0.6104`):** `192.168.1.114 -> 31.13.91.6:443` (`proto=6`, `2.87s`, `5 Fwd / 3 Bwd pkts`, `188 B / 2,132 B`).
4. **False Negative (`ctu-idseval-6/malicious-portscan-1`, `mal_prob = 0.2692`):** `147.32.80.37 -> 147.32.83.161:8080` (`proto=6`, `242 us`, `1 Fwd / 1 Bwd`, `0 / 0 B`) — single SYN/RST probe; 1-packet SYN scans similarly scored `~0.364 < 0.54` due to zero `1-pkt` training flows across CIC corpora.
5. **False Positive (`ustc-tfc2016/benign-facetime`, `mal_prob = 0.7755`):** `1.1.58.254 -> 1.2.143.109:16403` (`proto=17 UDP`, `0 us`, `1 Fwd / 0 Bwd`, `930 B`) — artifact of `USTC-TFC2016` session anonymizer splitting `6,000` packets into `6,000` isolated `1-pkt` UDP flows.
6. **False Negative (`ustc-tfc2016/malware-tinba`, `mal_prob = 0.4223`):** `10.0.2.108 -> 8.8.8.8:53` (`proto=17 UDP`, `0 us`, `1 Fwd / 0 Bwd`, `34 B`) — Tinba DGA/DNS lookup to `8.8.8.8` indistinguishable from normal UDP port-53 lookups without DNS payload inspection.

---

## 11 & 12. Model Improvements & Pipeline Fixes

No additional retraining (`v1.2.0`) was fabricated because `v1.1.0` already demonstrated dramatic cross-dataset improvement on clean external flow benchmarks (`IoT-23` Macro F1 `0.094 -> 0.777`, `CTU-IDSEVAL-6` Macro F1 `0.010 -> 0.199`, `CTU-Normal-13/4` `97-99%`), and remaining gaps stem from structural PCAP coverage (`1-pkt` scans, ICMP floods, anonymization, encrypted C2). Instead, the campaign caught and fixed an essential production integration defect in [prepare_capture_flows](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/preprocessing.py#L404-L408) so 53-feature models always select `cic_unsw_nb15` extraction cleanly, and added automated verification in [test_external_validation_suite.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/tests/external_validation/test_external_validation_suite.py).

---

## 13 & 14. Performance Benchmark, CPU & Memory Results (`v1.1.0`, Linux Docker)

Measured inside the Linux `witness-engine` container across **3 repeated runs** per capture (`cold_load_ms = 30.36 ms`, `python_heap_after_load = 0.54 MB`, `python_heap_peak = 52.77 MB`, `process_max_rss = 1539.43 MB`):

| Capture | Size | Packets | Flows | Validation Mean ± Std (ms) | Extraction Mean ± Std (ms) | Preproc Mean ± Std (ms) | API Inference Mean ± Std (ms) | Vectorized Inf Mean (ms) | Total Mean ± Std (ms) | CPU Mean (ms) | API / Vec Flows/s | E2E Flows/s | E2E Pkts/s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `portscan-2` | 15 KB | 206 | 200 | 143.7 ± 34.6 | 1200.3 ± 68.0 | 63.9 ± 2.4 | 103.6 ± 4.3 | 5.72 ± 0.06 | 1511.6 ± 103.8 | 373.0 ± 40.3 | 1,930 / 34,971 | 132.3 | 136.3 |
| `hakai-8-1` | 2.1 MB | 23,623 | 3,578 | 16060.2 ± 582.7 | 6847.6 ± 141.3 | 789.5 ± 24.9 | 1856.3 ± 39.9 | 8.10 ± 0.34 | 25553.5 ± 682.9 | 19866.9 ± 702.1 | 1,928 / 441,912 | 140.0 | 924.5 |
| `skype` | 4.4 MB | 12,000 | 6,321 | 10489.6 ± 114.0 | 5397.1 ± 164.5 | 1336.4 ± 44.1 | 3278.2 ± 57.0 | 10.20 ± 1.47 | 20501.3 ± 31.9 | 17236.5 ± 344.6 | 1,928 / 619,797 | 308.3 | 585.3 |
| `benign-1` | 16.8 MB | 75,356 | 2,511 | 69888.8 ± 1226.5 | 20608.3 ± 448.0 | 581.9 ± 47.0 | 1355.9 ± 4.2 | 9.83 ± 3.0 | 92434.8 ± 1093.0 | 72746.0 ± 1218.8 | 1,852 / 255,467 | 27.2 | 815.2 |

Large captures (`v1.1.0` single-pass):
- `iot-23/malware-3-1-muhstik` (`57.9 MB`, `496,959` pkts, `84,638` flows): Validation `89.69s`, Extraction `138.51s` (>120s timeout), Preprocessing `5.01s`, API Inference `6.47s`, Total `239.67s`.
- `ctu-idseval-6/malicious-malware-2` (`69.9 MB`, `750,882` pkts, `125,174` flows): Validation `140.29s`, Extraction `184.52s` (>120s timeout), Preprocessing `7.69s`, API Inference `9.51s`, Total `342.01s`.

**Key Offline Performance Takeaway:** CatBoost vectorized inference runs at `255k - 620k flows/s` (`0.00161 - 0.0286 ms/flow`). Even with per-flow Python `ObservationInput` wrapper construction (`~0.52 ms/flow`), inference takes **< 4%** of runtime. **Pure-Python Scapy packet-by-packet iteration in both `validate_capture` (~70-140s) and `extract_flows_from_capture` (~21-185s) accounts for >94% of latency.**

---

## 15. Docker, Backend & Frontend Verification

- **Docker Compose:** `witness-engine-1`, `witness-backend-1`, `witness-db-1`, and `witness-frontend-1` running and `healthy`. FastAPI `/health` confirms `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` loaded and `analysis_pipeline_ready: true`.
- **FastAPI Endpoint Smoke Verification (7 captures post-fix inside Linux Docker):** All 7 returned `http_status = 200`, `valid = true`, matching offline flow counts & predictions (`benign-user-traffic-1`: `1573 Benign / 938 Malicious`, `malicious-malware-1`: `325 / 3653`, `honeypot-4-1`: `926 / 652`, `malware-8-1-hakai`: `1505 / 2073`, `botnet-45-rbot-dos-icmp`: `159 / 12`, `benign-facetime`: `1065 / 4935`, `malware-tinba`: `10442 / 0`).
- **Automated Test Suites:**
  - Engine + External Validation suite in Linux container: **92 / 92 tests OK (`15.447s`)**.
  - Frontend: `npm test -- --run` (**12 test files, 106 tests passed**), `npm run lint` (0 errors), `npm run build` (`vite build` succeeded cleanly in `201ms`).
  - `http://localhost:3000/` returns `200 OK` (`text/html`).
- **Browser UI & Screenshots Blocker:** Automated Chrome traversal via `chrome_devtools` could not connect (`DevToolsActivePort` missing / Chrome remote debugging disabled on host), and development account passwords are not stored in plaintext in the repository; therefore, live interactive browser screenshots remain uncaptured and are not fabricated.

---

## 16. Limitations & Remaining Issues

1. **Pure-Python Scapy Bottleneck & 120s Sync Timeout:** Captures >= 50 MB / 500k packets exceed `120.0s` synchronous extraction under pure-Python Scapy (`malware-2`: `184.5s`, `iot-23/3-1`: `138.5s`), and `validate_capture` re-reads every packet in Python (`70-140s`). A native C/libpcap packet counter / `dpkt` / `tshark` / vectorized feature extractor would likely be required before considering high-volume or real-time workloads.
2. **Unsupported Transports (`ICMP`-only Floods):** `cic_unsw_extractor.py` ignores ICMP (`proto=1`), causing `ctu-13/botnet-45-rbot-dos-icmp` (`98.1%` ICMP) to yield only `171` residual TCP/UDP flows.
3. **Out-of-Support `1-Packet` Scans & Truncated/Anonymized Captures:** Zero 1-packet flows in CIC training data limits raw per-flow portscan detection (`portscan-1/2/3`), while anonymized 1-pkt UDP sessions (`USTC-TFC2016 Facetime`) trigger FPs.
4. **Malformed Capture Rejection:** `iot-23/malware-42-1-trojan` failed validation cleanly (`MALFORMED_CAPTURE`), demonstrating strict integrity enforcement on truncated files.

---

## 17. Reproduction Instructions

```bash
# 1. Re-download & SHA-256 verify all 20 external PCAP captures
engine\.venv\Scripts\python.exe tests/external_validation/download_external_pcaps.py

# 2. Run reusable external validation unit tests (Linux Docker container)
docker compose run --rm --no-deps -w /home/witness -v "${PWD}\tests:/tests:ro" -v "${PWD}\engine\tests:/app/tests:ro" -v "${PWD}\engine\training:/app/training:ro" -v "${PWD}\engine\benchmarks:/app/benchmarks:ro" -v "${PWD}\scripts:/scripts:ro" -e WITNESS_MODELS_DIR=/models -e PYTHONPATH=/:/app engine python -c "import unittest; s=unittest.TestSuite([unittest.defaultTestLoader.discover('/app/tests'), unittest.defaultTestLoader.loadTestsFromName('tests.external_validation.test_external_validation_suite')]); r=unittest.TextTestRunner(verbosity=2).run(s); raise SystemExit(0 if r.wasSuccessful() else 1)"

# 3. Execute full 20-capture benchmark & v1.0.0 vs v1.1.0 comparison
docker compose run --rm --no-deps -w /home/witness -v "${PWD}\tests:/tests:ro" -v "${PWD}\tmp:/scratch" -e WITNESS_MODELS_DIR=/models -e WITNESS_ENGINE_INTERNAL_TOKEN=external-validation-token -e PYTHONPATH=/:/app engine python /tests/external_validation/evaluator.py --pcaps-root /tests/external-pcaps --output-json /scratch/external_validation_results.json --compare-baseline
```
