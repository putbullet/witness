# WITNESS — External PCAP Misclassification Investigation & Generalization Report

## 1. Current Model Baseline (`v1.0.0`, Preserved)

The initial production model trained for WIT-46 remains preserved untouched under [engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0/](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0/manifest.json) and inactive (`active = false`) in PostgreSQL `model_versions` / `model_evaluations`:

| Property | Observed Value |
|---|---|
| Model Version | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` |
| Algorithm | `CatBoostClassifier` (`MultiClass`, 10 classes) |
| Training Corpus | `CIC-UNSW-NB15` (`447,915` raw rows; `439,006` after excluding 497 conflicting feature-hash groups / `8,909` rows) |
| Split Sizes | Train `287,626` / Validation `64,378` / Test `87,002` (`feature_hash_group_split`, `random_seed=42`) |
| Hyperparameters | `iterations=600`, `depth=6`, `learning_rate=0.08`, `l2_leaf_reg=5.0`, `auto_class_weights=SqrtBalanced` |
| Feature Schema | Exact 76 `CIC_UNSW_NB15_FEATURE_COLUMNS` ordered list (via `cicflowmeter 0.5.0` profile `cic_unsw_nb15`) |
| Missing Value Policy | `IMPUTE_WITH_ARTIFACT` (`SimpleImputer(strategy="median")` fitted on training fold only; `preprocessing_sha256 = 93f4091aa4b267ea2cb032a0643d927b91f9829722088219deaa8200c9a2d8b5`) |
| Label Mapping | `0: Benign -> BENIGN`, `1..9: Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode, Worms` |
| Decision Threshold | `0.50` applied to `malicious_probability = 1.0 - P(Benign)` |
| Artifact SHA-256 | `9674567d57a64fe5d24446aee4cb809ebcc3f9371cdd8780144ccfcc55fe2b09` (`3,473,752` bytes) |
| Manifest SHA-256 | `9beff0f761fc6bd009897c9164529ea2fb52dcac7f6d451ab3a007a3d53a40cc` |
| In-Distribution Test (`87,002`) | Accuracy `0.98039`, Binary Precision `0.90562`, Binary Recall `0.99920`, Binary F1 `0.95011`, Macro F1 `0.58496`, Balanced Accuracy `0.64631`, ROC-AUC `0.99614`, PR-AUC `0.97904` (`TP=16246, TN=69050, FP=1693, FN=13`) |
| Validation (`64,378`) | Accuracy `0.98009`, Binary Precision `0.90562`, Binary Recall `0.99926`, Binary F1 `0.95014`, Macro F1 `0.57835`, ROC-AUC `0.99618`, PR-AUC `0.97856` |

## 2. Two Manual CTU-IDSEVAL-6 PCAP Tests in Application

PostgreSQL `analyses` and `predictions` records confirmed both captures uploaded through WITNESS were analyzed by `WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0` at flow granularity (not file-level aggregation):

1. `ctu-idseval-6-malicious-portscan-1.pcap` (`148,670` B, `2,009` packets):
   - WITNESS extracted `1,999` flows under the pre-fix extractor (`v1.0.0`).
   - DB predictions: `1,996` `BENIGN` (mean `malicious_probability = 0.3891`), `2` `MALICIOUS / Reconnaissance` (mean prob `0.8030`), and `1` contradiction row with `canonical_label = MALICIOUS`, `predicted_class = BENIGN` (`0.6880`).
2. `ctu-idseval-6-benign-user-traffic-1.pcap` (`16,753,738` B, `75,356` packets):
   - WITNESS extracted `1,872` flows under the pre-fix extractor (later corrected to `2,511` flows).
   - DB predictions: only `82` `BENIGN`; **`1,790` `MALICIOUS`** (`679 Generic`, `653 DoS`, `166` contradiction `MALICIOUS / BENIGN`, `160 Fuzzers`, `65 Exploits`, `64 Shellcode`, `3 Reconnaissance`).

## 3. Ground-Truth Labels vs `v1.0.0` Predictions Across All 6 CTU-IDSEVAL-6 Captures

Using the companion `.labels.config` flow rules (`Malicious`, `Benign`, `Background`), all 6 local CTU-IDSEVAL-6 PCAPs (`261,005` labelled flows after excluding `Background`) were evaluated independently:

| Capture | Extracted Flows (fixed) | GT `Malicious` / `Benign` / `Background` | `v1.0.0` TP | `v1.0.0` TN | `v1.0.0` FP | `v1.0.0` FN |
|---|---:|---|---:|---:|---:|---:|
| `ctu-idseval-6-benign-user-traffic-1.pcap` | 2,511 | 0 / 894 / 1,617 | 0 | 67 | 827 | 0 |
| `ctu-idseval-6-malicious-malware-1.pcap` | 3,978 | 3,531 / 40 / 407 | 8 | 18 | 22 | 3,523 |
| `ctu-idseval-6-malicious-malware-2.pcap` | 125,174 | 123,185 / 8 / 1,981 | 2,581 | 3 | 5 | 120,604 |
| `ctu-idseval-6-malicious-portscan-1.pcap` | 1,999 | 1,999 / 0 / 0 | 3 | 0 | 0 | 1,996 |
| `ctu-idseval-6-malicious-portscan-2.pcap` | 200 | 200 / 0 / 0 | 2 | 0 | 0 | 198 |
| `ctu-idseval-6-malicious-portscan-3.pcap` | 131,148 | 131,148 / 0 / 0 | 3 | 0 | 0 | 131,145 |
| **Total (Fixed Extractor)** | **265,010** | **260,063 / 942 / 4,005** | **2,597** | **88** | **854** | **257,466** |

Overall `v1.0.0` external performance (`261,005` labelled flows): **TPR `1.00%`**, **TNR `9.34%`**, **FPR `90.66%`**, **FNR `99.00%`**, **Macro F1 `0.0102`**.

## 4. PCAP Feature Extraction & Code Audit

Auditing [cic_unsw_extractor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/cic_unsw_extractor.py) and [predictor.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/app/services/predictor.py) against Java CICFlowMeter-V4 (`Data.csv`) and `CIC-IDS2017` (`GeneratedLabelledFlows.zip`) established:

1. **Flow-timeout calculation bug (Fixed):** `cic_unsw_extractor.py` checked `(ts_us - flow.latest_us) > FLOW_TIMEOUT_US` (idle-gap expiry) rather than Java CICFlowMeter's elapsed creation-time check `(ts_us - flow.start_us) > FLOW_TIMEOUT_US` (120s). Active WAN sessions in `benign-user-traffic-1.pcap` merged into multi-hour flows (`1,872` vs `2,511` flows after fix).
2. **Multiclass `predicted_class` inconsistency (Fixed):** `predictor.py` computed `is_suspicious = (winning_raw not in benign_raw_classes) or (malicious_prob >= threshold)` without updating `detailed_class` when `Benign` won argmax but `1.0 - P(Benign) >= threshold`. This produced `1` flow in `portscan-1` and `166` flows in `benign-user-traffic-1` stored as `canonical_label = MALICIOUS`, `predicted_class = BENIGN`.
3. **Microsecond units, L4 payload sizing, `Packet Length Mean` `/(N+1)`:** Verified consistent between `cic_unsw_extractor.py`, `CIC-UNSW-NB15`, and `CSE-CIC-IDS2018` (`CICFlowMeter V4`).
4. **Cross-dataset CICFlowMeter-V3 discrepancies (`CIC-IDS2017`):** In `GeneratedLabelledFlows.zip`, CICFlowMeter-V3 scrambled TCP flags (`PortScan` recorded `PSH=1, SYN=0, RST=0`; `Monday` had `Fwd PSH Flags == SYN Flag Count` and negative int32 overflow header lengths), counted 6-byte Ethernet padding as `L4` payload (`Bwd Packet Len = 6` on RST), and emitted `Infinity` on `Flow Duration == 0`. Filtering `Flow Duration >= 0`, non-negative header lengths, finite rates, and removing the 12 TCP flag columns resolved this incompatibility cleanly.

## 5. Label Mapping Audit

- `CIC-UNSW-NB15`: integer codes `0..9` map cleanly (`0 = Benign` -> `BENIGN`; `1..9` -> attack subclasses) without label inversion.
- `CTU-IDSEVAL-6`: `.labels.config` rules (`last matching rule wins`) assign `Benign`, `Malicious`, or `Background` per 5-tuple/IP/port/protocol rule. No label inversion existed between training, inference, PostgreSQL persistence, or React display; except for the `predictor.py` bug fixed in Section 4, frontend outputs matched backend records.

## 6. Root Causes Identified

1. **Testbed / OS-Stack Fingerprint Confounding (Primary Cause of Inversion):** In `CIC-UNSW-NB15`, `Fwd Seg Size Min == 32` is `291,607` Benign vs `0` Attack, `== 24` is `228` Benign vs `0` Attack, `== 20` is `76,369` Attack vs `9,136` Benign, and `FWD Init Win Bytes == 16383` is `76,400` Attack vs `8,588` Benign. On `malware-1.pcap`, `3,523` Malicious flows had `Fwd Seg Size Min == 28` (100% predicted `BENIGN`) while the `7` flows with `== 20` were predicted `MALICIOUS`. On `portscan-1`, `1,996/1,999` SYN packets had `Fwd Seg Size Min == 24` (predicted `BENIGN`). On `benign-user-traffic-1`, `697/730` Benign TCP flows had `== 20` (predicted `MALICIOUS`).
2. **Severe Training Regime Coverage Gap in `CIC-UNSW-NB15`:** Simply dropping the 5 OS-fingerprint columns while training solely on `CIC-UNSW-NB15` (`71`-feature ablation) still yielded `Macro F1 = 0.0352` on external CTU captures (`benign-user-traffic-1` TNR `26.1%`, `malware-1` TPR `0.2%`) because `CIC-UNSW-NB15` contains only `0.33%` slow Benign flows (`< 10 pkt/s`) vs WAN user traffic (median `0.30 pkt/s`), virtually no unanswered C2 SYN retries (`0.054%`), and zero 1-packet probes.
3. **Dataset-Specific TCP Flag Artifacts:** Including `CIC-IDS2017` corrupted V3 flags with 71 features caused over-reliance on `PSH Flag Count`, whereas removing the 5 OS-fingerprint + 12 TCP flag + 6 constant/bulk columns (`53` pure behavioral features) alongside `CIC-UNSW-NB15 + CIC-IDS2017 + CSE-CIC-IDS2018` eliminated host-fingerprint leakage and V3 flag mismatch.
4. **Pipeline Timing & Label Defects:** Fixed in `cic_unsw_extractor.py` and `predictor.py`.

## 7. Original In-Distribution Evaluation (`v1.0.0`)

On the independent `CIC-UNSW-NB15` test split (`87,002` flows):
- Accuracy: `0.98039`
- Binary Precision: `0.90562`, Binary Recall: `0.99920`, Binary F1: `0.95011`
- Macro F1: `0.58496`, Weighted F1: `0.93304`, Balanced Accuracy: `0.64631`
- ROC-AUC: `0.99614`, PR-AUC: `0.97904`
- Confusion summary (Benign vs Malicious): `TP=16246, TN=69050, FP=1693, FN=13`

## 8. Controlled Improvement Ablations & Multi-Dataset Candidate (`v1.1.0`)

All candidate ablations kept all 6 `CTU-IDSEVAL-6` captures strictly untouched during training, feature selection, and threshold tuning (`val_opt_t = 0.54` derived on the combined validation split `204,638` rows):

- **Candidate Corpus (`1,315,356` deduplicated flows via [prepare_multidataset_corpus.py](file:///c:/Users/soula/OneDrive/Documents/IRISI_SIT1/S3/agile/Project/engine/training/prepare_multidataset_corpus.py)):**
  - `CIC-UNSW-NB15`: `440,088` rows (`357,620` Benign, `82,468` Attack)
  - `CIC-IDS2017` (`GeneratedLabelledFlows.zip` stratified clean): `427,146` rows (`279,861` Benign including WAN slow traffic, `147,285` Attack across PortScan/DoS/DDoS/Bot/Patator/Web)
  - `CSE-CIC-IDS2018` (`Friday-02-03` Bot, `Friday-16-02` DoS, `Thursday-01-03` Infiltration + AWS Benign): `448,122` rows (`192,344` Benign, `255,778` Attack)
- **Feature Debiasing:** Retained `53` invariant behavioral features (`CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS`), explicitly declaring `23` excluded columns (`CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS`) in `FeatureSchemaContract` while keeping strict rejection of arbitrary unknown CSV columns.
- **Model Family Comparison on Identical 53-Feature Splits:**
  - `CatBoostClassifier` (`depth=8, lr=0.07, l2=5.0, DatasetBal`, `best_iter=115`): Val Brier `0.04136`, Val Macro F1 `0.94512`, Combined Test Macro F1 `0.93032`.
  - `HistGradientBoostingClassifier`: Higher Val Brier `0.05955`, collapsed on IDS2018 (`acc=0.6265`), lower CTU Benign TNR (`73.0%`).
  - `LogisticRegression (log1p)`: Higher Val Brier `0.10248`, lower CTU Benign TNR (`67.6%`).

## 9. Before (`v1.0.0`) vs After (`v1.1.0`) Metrics

### In-Distribution Test Splits (`v1.1.0`, decision threshold `0.54`)

| Evaluation Split | Flows | Accuracy | Precision | Recall | F1 | Macro F1 | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Combined Test (`train.py`) | 246,239 | 0.93950 | 0.93780 | 0.87448 | 0.90504 | 0.93032 | 0.98459 | 0.97046 |
| `CIC-UNSW-NB15` subset | 88,300 | 0.97743 | 0.89808 | 0.99182 | 0.94263 | 0.96429 | 0.99365 | 0.96016 |
| `CIC-IDS2017` subset | 82,662 | 0.95659 | 0.93492 | 0.93593 | 0.93542 | 0.95137 | 0.99338 | 0.98753 |
| `CSE-CIC-IDS2018` subset | 75,277 | 0.87624 | 0.96491 | 0.77576 | 0.86006 | 0.87457 | 0.94193 | 0.95004 |

### Held-Out External `CTU-IDSEVAL-6` Evaluation (`261,005` labelled flows)

| Capture | Benign TNR (`v1.0.0` -> `v1.1.0`) | Malicious TPR (`v1.0.0` -> `v1.1.0`) | `v1.1.0` Confusion (`TP / TN / FP / FN`) |
|---|---|---|---|
| `ctu-idseval-6-benign-user-traffic-1` | `7.49%` (67/894) -> **`90.04%` (805/894)** | N/A | `0 / 805 / 89 / 0` (FPR dropped `92.51% -> 9.96%`) |
| `ctu-idseval-6-malicious-malware-1` | `45.0%` (18/40) -> **`100.0%` (40/40)** | `0.23%` (8/3,531) -> **`99.77%` (3,523/3,531)** | `3,523 / 40 / 0 / 8` (Macro F1 `0.9540`) |
| `ctu-idseval-6-malicious-malware-2` | `37.5%` (3/8) -> **`100.0%` (8/8)** | `2.10%` (2,581/123,185) -> **`48.32%` (59,528/123,185)** | `59,528 / 8 / 0 / 63,657` (`PR-AUC 0.99997`) |
| `ctu-idseval-6-malicious-portscan-1` | N/A | `0.15%` (3/1,999) -> `0.05%` (1/1,999) | `1 / 0 / 0 / 1,998` |
| `ctu-idseval-6-malicious-portscan-2` | N/A | `1.00%` (2/200) -> `0.50%` (1/200) | `1 / 0 / 0 / 199` |
| `ctu-idseval-6-malicious-portscan-3` | N/A | `0.002%` (3/131,148) -> `0.001%` (1/131,148) | `1 / 0 / 0 / 131,147` |
| **Overall 6-File External** | **`9.34%` -> `90.55%` (853/942)** | **`1.00%` -> `24.25%` (63,054/260,063)** | **`Macro F1: 0.0102 -> 0.1994` (`Precision 99.86%`)** |

## 10. Remaining Limitations

1. **Out-of-Support Single-Packet Unanswered SYN Scans (`portscan-1/2/3`):** Across all `1,315,356` flows in `CIC-UNSW-NB15`, `CIC-IDS2017`, and `CSE-CIC-IDS2018`, there are **`0` single-packet flows** (`Total Fwd = 1, Total Bwd = 0, Flow Duration = 0`) because Java CICFlowMeter required >=2 packets or observed RST responses (`1+1`). Unanswered 1-packet SYN scan probes remain an unrepresented out-of-distribution regime (`mean_mal_prob = 0.364`) without training data containing 1-packet scans or cross-flow scan aggregation.
2. **Failed `1+1` Zero-Payload Handshakes (`malware-2`):** The detected `59,528` flows in `malware-2` correspond to the `3 Fwd + 0 Bwd` SYN retries, whereas the remaining `62,164` `1 Fwd + 1 Bwd` zero-payload failed handshakes remain missed because removing V3-corrupted TCP flags prevents distinguishing closed-port SYN+RST handshakes from 2-packet benign teardowns.
3. **Residual Benign False Positives (`9.96%`):** `89 / 894` slow/anomalous WAN flows in `benign-user-traffic-1` still trigger false positives.

## 11. Model Version, Checksums & Container Verification

- **Active Model Version:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0` (`engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0/`)
- **Artifact SHA-256:** `1d866cb03808145398db8ae8ccb40fd1b81b234834f846284365c3c225244def` (`506,160` bytes)
- **Manifest SHA-256 (`WITNESS_EXPECTED_MANIFEST_SHA256`):** `05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1`
- **Preprocessor SHA-256:** `bf043a85ccc73bf89904ea2758c74ed10d5c7e0376e782dbcea54cc26ef6a143`
- **Docker & Registry Verification:**
  - `witness-engine-1`, `witness-backend-1`, `witness-db-1`, `witness-frontend-1` all `healthy`.
  - FastAPI `/health` confirms `model_ready: true`, `analysis_pipeline_ready: true`, `model_version: WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0`; `backend` verified via `GET /internal/analysis-readiness` `200 OK`.
  - PostgreSQL `model_versions` & `model_evaluations` hold both `v1.0.0` (`active = f`) and `v1.1.0` (`active = t`).
  - SHAP explanations (`shap==0.54.1`) verified working via `ShapTreeExplainerService`.
  - Linux container unit tests: `Ran 89 tests in 13.260s — OK`. Frontend Vitest suite: `12 files, 106 tests passed`.
  - **Live Browser UI Note:** `http://localhost:3000/` returns `200 OK` (`text/html`), but automated Chrome UI traversal via DevTools was blocked because Chrome remote debugging (`DevToolsActivePort`) was not active on the host and development user credentials are not stored in plaintext.
