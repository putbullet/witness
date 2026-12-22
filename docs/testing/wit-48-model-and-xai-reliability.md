# WIT-48 (T14) — Independent Model Performance & SHAP/LIME Reliability Report

**Date:** 2026-12-22  
**Branch:** `feature/WIT-48-model-xai-reliability-evaluation` (branched from `main` at `7751c4c`)  
**Approved Model Evaluated:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`witness-scan-no-win-58-v1`, `median-imputer-v1`, threshold `0.54`, calibration `none`)  
**Upstream Baselines Verified:** `WIT-57` (approved artifact, held-out split, XAI fixtures), `WIT-15` (`ShapTreeExplainerService`), `WIT-18` (`LimeExplanationService`), `WIT-58` (`docs/api/xai/v1/`)  
**Raw Evidence Output:** [wit-48-validation.json](wit-48-validation.json) *(and `evidence/wit-48-validation.json`)* -> [wit-48-validation.json](evidence/wit-48-validation.json)

---

## 1. Scope and Evaluation Objectives

`WIT-48` is an independent **model evaluation and XAI reliability audit**. No CatBoost retraining, threshold tuning, test-set fitting, label modification, or core `WIT-15`/`WIT-18` rewrites were performed.

Objectives verified in this report:
1. Verify model version, artifact SHA-256 checksums, report consistency, and PostgreSQL registration SQL consistency across the repository.
2. Independently recompute all held-out test metrics (`n = 28,823`) from the frozen `.cbm` model, frozen `-preprocessor.joblib`, and SHA-verified `corpus_v1_2_scan58_clean.csv` using the original leakage-free `group_id` split.
3. Audit documented `v1.2.0` limitations and independently reproduce external PCAP behavior across representative captures in `tests/external-pcaps/`.
4. Evaluate genuine **SHAP (`WIT-15`)** and **LIME (`WIT-18`)** reliability on common observations spanning both synthetic `WIT-57` fixtures (`SYNTHETIC_FIXTURE_ONLY`) and real held-out test flows (`HELD_OUT_TEST`).
5. Deliver a concise scientific limitations handoff for **`WIT-62`** (currently To Do) without implementing `WIT-62`.

---

## 2. Model Version and Artifact Hashes

All repository components reference **`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`**:

| Artifact / File | Verified Value / SHA-256 | Consistency Status |
|---|---|---|
| Model binary (`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm`, `457,104` B) | `12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221` | **Verified** across `manifest.json`, `.sql`, and `integrated-model-profile.json` |
| Preprocessor (`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0-preprocessor.joblib`, `2,247` B) | `29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a` | **Verified** (`median-imputer-v1`) |
| `manifest.json` (Git LF canonical bytes) | `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` | **Verified** in `integrated-model-profile.json` & Linux CI |
| `manifest.json` (Windows CRLF working-tree checkout bytes) | `84890e2b9843fb191c9a9f3101008babea4a1953bc32e420c13499183cc5b677` | **Verified** in local `.env` (`WITNESS_EXPECTED_MANIFEST_SHA256`) |
| Feature schema (`witness-scan-no-win-58-v1`) | `58` ordered features, `strict_column_order=true` | **Verified** |
| Class order & decision threshold | `class_to_index = {"ATTACK": 0, "BENIGN": 1}`, `decision_threshold = 0.54` | **Verified** |
| PostgreSQL registration script (`docs/testing/evidence/register-approved-model-v1.2.0.sql`) | `model_versions` + `model_evaluations` matching `.cbm`, preprocessor, `21314/3096/15/4398`, ROC-AUC, PR-AUC | **Verified statically** (live DB container was not running locally during this session) |

---

## 3. Dataset and Test-Set Provenance

1. **Clean Native PCAP Training/Validation/Test Corpus:** `corpus_v1_2_scan58_clean.csv` (`156,203` rows: `76,904` `BENIGN` / `79,299` `ATTACK`), verified SHA-256 `32731cbf8747aa4f96d298af4a31d00a9f26d7f36bd0511de96bfa8305e88561`.
2. **Exact Split Replay (`group_shuffle_split(group_id)`, `random_seed = 30`, `test_size = 0.18`, `validation_size = 0.12`):**
   - **Train (`87,042` flows):** `17` scenario groups (`51,944` `ATTACK`, `35,098` `BENIGN`).
   - **Validation (`40,338` flows):** `3` scenario groups (`1,643` `ATTACK`, `38,695` `BENIGN` — `95.93%` `BENIGN`).
   - **Held-Out Test (`28,823` flows):** `5` scenario groups (`ctu13_botnet_43`: `25,000`, `iot23_malware_21_1`: `2,048`, `ustc_bittorrent`: `1,191`, `ustc_outlook`: `583`, `ws_discovery_mdns_npc`: `1`) — **`25,712` `ATTACK` (`89.21%`) / `3,111` `BENIGN` (`10.79%`)**.
   - Disjointness verified programmatically: `train_groups ∩ test_groups = ∅`, `val_groups ∩ test_groups = ∅`, `train_groups ∩ val_groups = ∅`.
3. **External PCAP Validation Set (`tests/external-pcaps/manifest.json`):** `20` captures from `CTU-IDSEVAL-6`, `IoT-23`, `CTU-13 / CTU-Normal`, and `USTC-TFC2016`, disjoint from all `25` corpus training captures.
4. **WIT-57 Synthetic XAI Reference Fixtures (`engine/tests/fixtures/xai/`):** `4` synthetic JSON observations (`xai-normal-dns-01`, `xai-normal-https-02`, `xai-suspicious-syn-scan-01`, `xai-suspicious-rst-probe-02`) plus `background_reference.csv` (`8` rows). Strictly `SYNTHETIC_FIXTURE_ONLY` (`is_production_model_data: false`), never mixed into production metrics.

---

## 4. Evaluation Protocol

- Loaded frozen `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm` and frozen `-preprocessor.joblib` via `CatBoostPredictor` and `FlowPreprocessor` with zero retraining, refitting, or threshold adjustment.
- Positive class for binary detection metrics is **`ATTACK`** (mapped to canonical `"MALICIOUS"` at threshold `P(ATTACK) >= 0.54`, `class_to_index = {"ATTACK": 0, "BENIGN": 1}`).
- Confusion matrix orientation uses `labels = ["ATTACK", "BENIGN"]`: row 0 `[TP, FN]`, row 1 `[FP, TN]`.
- For LIME evaluation on held-out test observations, reference rows (`train_split_stratified_500`: `250 BENIGN + 250 ATTACK`, seed `42`) were sampled **strictly from `train_df` (`X_train`)** — never from `val_df` or `test_df`.

---

## 5. Model Performance Metrics & 6. Per-Class Metrics / Confusion Matrix

### 5.1 Held-Out Test Set (`n = 28,823`, `threshold = 0.54`) — Independently Recomputed

Every metric recomputed from the frozen model and split test data matched `evaluation_report.json`, `classification_report.json`, and `confusion_matrix.csv` with **`0.0` discrepancy**:

| Metric | Reported (`evaluation_report.json`) | Independently Recomputed | Absolute Diff | Verification Status |
|---|---:|---:|---:|---|
| **Sample Count** | `28,823` | `28,823` | `0` | **Independently Recomputed** |
| **TP / FN / FP / TN** | `21,314 / 4,398 / 15 / 3,096` | `21,314 / 4,398 / 15 / 3,096` | `0` | **Independently Recomputed** |
| **Accuracy** | `0.8468931061999098` | `0.8468931061999098` | `0.0` | **Independently Recomputed** |
| **Attack Precision** | `0.9992967321487177` | `0.9992967321487177` | `0.0` | **Independently Recomputed** |
| **Attack Recall** | `0.8289514623522091` | `0.8289514623522091` | `0.0` | **Independently Recomputed** |
| **Attack F1** | `0.9061882187878659` | `0.9061882187878659` | `0.0` | **Independently Recomputed** |
| **Macro F1** | `0.745031874599025` | `0.745031874599025` | `0.0` | **Independently Recomputed** |
| **Weighted F1** | `0.8713995162397977` | `0.8713995162397977` | `0.0` | **Independently Recomputed** |
| **Balanced Accuracy** | `0.9120649307903765` | `0.9120649307903765` | `0.0` | **Independently Recomputed** |
| **ROC-AUC** | `0.9232242212379663` | `0.9232242212379663` | `0.0` | **Independently Recomputed** |
| **PR-AUC** | `0.9905989444512383` | `0.9905989444512383` | `0.0` | **Independently Recomputed** |
| **False-Positive Rate (FPR)** | `0.0048216007714561235` | `0.0048216007714561235` | `0.0` | **Independently Recomputed** |
| **False-Negative Rate (FNR)** | `0.1710485376477909` | `0.1710485376477909` | `0.0` | **Independently Recomputed** |
| **Calibration Brier / ECE** | `0.149246 / 0.199209` | `0.149246 / 0.199209` | `0.0` | **Independently Recomputed** |

#### Confusion Matrix (`["ATTACK", "BENIGN"]`)

| True \ Predicted | `ATTACK` (`MALICIOUS`) | `BENIGN` | Support |
|---|---:|---:|---:|
| **`ATTACK`** | **`21,314`** (`TP`) | `4,398` (`FN`) | `25,712` (`89.21%`) |
| **`BENIGN`** | `15` (`FP`) | **`3,096`** (`TN`) | `3,111` (`10.79%`) |

#### Per-Class Metrics & Class Imbalance Impact

| Class | Precision | Recall | F1-Score | Support |
|---|---:|---:|---:|---:|
| **`ATTACK`** | `0.99930` | `0.82895` | `0.90619` | `25,712` |
| **`BENIGN`** | `0.41313` | `0.99518` | `0.58388` | `3,111` |
| **Macro avg / Total** | `0.70621` | `0.91206` | `0.74503` | `28,823` |

- **Class imbalance interpretation:** Held-out test is heavily attack-skewed (`89.21%` `ATTACK`, mostly `25,000` `ctu13_botnet_43` flows). That inflates `ATTACK` precision (`0.99930`) and `PR-AUC` (`0.99060`), while dragging `BENIGN` precision down to `0.41313` because `4,398` missed `ATTACK` flows (`FN`) outnumber the `3,096` true negatives (`3096 / (3096 + 4398) = 0.41313`). Conversely, the validation split is `95.93%` `BENIGN` (`38,695` `BENIGN` vs `1,643` `ATTACK`), which drops validation `ATTACK` precision to `0.14009` (`Acc=0.78209`, `Macro F1=0.55660`, `ROC-AUC=0.93119`, `FPR=0.22065`, recomputed with `0.0` discrepancy). Both partitions show why single-split accuracy is misleading under group-level class skew.
- **Binary vs. multiclass compatibility:** Verified `target_mode = "binary"` (`ATTACK`, `BENIGN`), with `multiclass_roc_auc_ovr = null` in `evaluation_report.json` as expected.

---

## 7. Independent Verification Status of Metrics

| Evaluation Source | Verification Category | Evidence |
|---|---|---|
| Held-out test (`28,823` flows) & Validation (`40,338` flows) | **Independently Recomputed** | Recomputed directly in `evaluate_wit48_reliability.py` & `test_held_out_corpus_independent_recomputation`; `0.0` diff against `evaluation_report.json` and `validation_report.json`. |
| `7` representative external PCAP captures (subset of 20-capture suite) | **Independently Reproduced in This Session** | Executed end-to-end via `validate_capture` + `extract_flows_from_capture(feature_profile='witness_v1_2')` + `v1.2.0` `CatBoostPredictor` on `tests/external-pcaps/`. |
| Remaining `13` external PCAP captures (incl. `69.9 MB` `malware-2`, `57.9 MB` `muhstik`) | **Verified Against Existing Report Artifacts Only** | Numbers documented in [WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md](../model-training/WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md); full multi-minute 20-capture campaign was not re-executed in full in this session. |
| PostgreSQL `model_versions` / `model_evaluations` live row state | **Not Live-Queried (Static SQL Verified)** | Local Docker Desktop daemon was offline during this session; `register-approved-model-v1.2.0.sql` matches `.cbm`, preprocessor, and `evaluation_report.json`. |

---

## 8. Model Limitations and Known Failure Patterns

| Limitation | Capture / Dataset | Model | Observations | Observed Behavior & Metric | Verification Status | Practical Impact & Verdict |
|---|---|---|---|---|---|---|
| **Elevated FPR on WAN HTTP/HTTPS browsing** | `ctu-idseval-6/benign-user-traffic-1`; `ustc-tfc2016/benign-gmail` | `v1.2.0` | `894` `BENIGN` TCP (`Cap B`); `1,617` `BACKGROUND` (`Cap B`); `8,629` (`Gmail`) | `257/894` `BENIGN` flagged `MALICIOUS` (`FPR = 28.75%`); only `1/1,617` `BACKGROUND` flagged (`0.06%`, **not** counted as confirmed FP); `2,139/8,629` (`24.79%`) on `Gmail` | **`Cap B` Independently Reproduced**; `Gmail` verified in existing report | **Confirmed limitation**: clean residential desktop HTTP/TLS flows overlap statistically with HTTP C2 in `SCAN58` (lacks desktop web browsing PCAPs in training). |
| **Elevated FPR on `IoT-23` Honeypot / infected-capture SSH** | `iot-23/honeypot-4-1-benign`; `iot-23/malware-3-1-muhstik` | `v1.2.0` | `1,578` (`Honeypot-4-1`); `3,393` benign / `84,638` total (`Muhstik`) | `Honeypot-4-1`: `655/1,578` (`FPR = 41.51%`, `923` TN). `Muhstik` benign port-22/background: reported `2,353/3,393` (`FPR = 69.35%`) | **`Honeypot-4-1` Independently Reproduced**; `Muhstik` verified in existing report | **Confirmed limitation**: repetitive IoT telemetry & benign SSH flows in infected captures trigger high false alarms. |
| **Low recall on stealth malware & DGA** | `ustc-tfc2016/malware-tinba`; `iot-23/malware-20-1-torii` | `v1.2.0` | `10,442` (`Tinba`); `713` `MALICIOUS` / `2,312` `BENIGN` (`Torii`) | `Tinba`: `0/10,442` flagged (`0.00%`); `Torii`: `154/713` TP (`Recall = 21.60%`, `559` FN, `0/2,312` FP) | **Both Independently Reproduced** in this session | **Confirmed limitation**: L4 flow stats without DNS/TLS SNI/payload inspection miss DGA DNS lookups and low-rate encrypted C2 beacons (note: `Tinba` uses capture-level labels so some flows may be OS background). |
| **IPv4 TCP/UDP only; skipped IPv6, ICMP, ARP, IGMP** | `ctu-13/botnet-45-rbot-dos-icmp`; `ctu-idseval-6/benign-user-traffic-1`; `malware-1` | `v1.2.0` | `28,826` pkts (`Rbot`); `75,356` pkts (`Cap B`) | `Rbot`: `28,329/28,826` pkts skipped (`28,282` ICMP, `45` ARP, `2` IPv6 -> `1.72%` supported, `171` flows, `19` MAL). `Cap B`: `46,526/75,356` skipped (`37,336` IPv6, `5,248` ARP, `3,919` IGMP, `23` OTHER -> `38.26%` supported) | **Both Independently Reproduced** via `CaptureCoverage` | **Confirmed architectural scope limit**: ICMP floods and IPv6-heavy captures are partially blind (surfaced via `CaptureCoverage`, never silently classified). |
| **Truncated / malformed captures rejected** | `iot-23/malware-42-1-trojan` | `v1.2.0` | `2.91 MB` raw capture | Explicitly rejected by Scapy validation (`VALIDATION_FAILED`, `MALFORMED_CAPTURE`) | **Independently Reproduced** | **Expected integrity guard**: malformed captures fail cleanly rather than emitting partial predictions. |
| **Uncalibrated CatBoost Logloss probabilities** | `v1.2.0` held-out test (`28,823`) & val (`40,338`) | `v1.2.0` | `28,823` test / `40,338` val | `calibration_method = "none"`; test `Brier = 0.149246`, `ECE = 0.199209`; val `Brier = 0.161394`, `ECE = 0.205081` | **Independently Recomputed** | **Confirmed limitation**: `maliciousProbability` / `confidence` are uncalibrated ranking scores, **not** true posterior intrusion probabilities. |
| *(Contrast check — scan detection)* | `ctu-idseval-6/malicious-portscan-1` | `v1.2.0` | `1,999` `MALICIOUS` flows | `1,999/1,999` detected (`Recall = 100.0%`, `3` ICMP packets skipped) | **Independently Reproduced** | Confirms `SCAN58` single-packet SYN scan fix operates as designed. |

---

## 9. SHAP Reliability Results (`WIT-15`)

Evaluated across **all 10 common observations** (`4` `WIT-57` synthetic fixtures + `6` held-out test flows: `2 TN`, `2 TP`, `1 FP`, `1 FN`) using `ShapTreeExplainerService` against `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`:

- **Declared Output Space & Method:** `"RAW"` log-odds/margin (`shap 0.54.1`, `TREE_PATH_DEPENDENT`, `approximate = false`). Probability outputs are explicitly distinguished (`sigmoid(modelOutput)` vs `RAW` margin); `classes_[0]` (`ATTACK`/`MALICIOUS`) negates baseline, model raw output, and SHAP contributions together.
- **Input & Provenance Binding:** Exact 58-feature `witness-scan-no-win-58-v1` order, `FlowPreprocessor` transformation, and `MODEL_VERSION_MISMATCH` enforcement verified.
- **Determinism:** `0.0` difference across repeated executions on all `10 / 10` observations.
- **Additivity Verification (`baseline + sum(SHAP) ≈ model.predict(RawFormulaVal)`):** **10 / 10 PASSED** (`4/4` synthetic fixtures, `6/6` held-out test flows):

| Observation ID | Provenance | True -> Pred (`P_mal`) | Class (`Idx`) | Baseline (`RAW`) | Model Output (`RAW`) | `|Residual|` | Tolerance | Pass |
|---|---|---|---|---:|---:|---:|---:|---|
| `xai-normal-dns-01` | `SYNTHETIC_FIXTURE` | `BENIGN -> BENIGN` (`0.007173`) | `BENIGN` (`1`) | `-1.589580` | `4.930252` | `1.776e-15` | `5.030e-05` | **PASS** |
| `xai-normal-https-02` | `SYNTHETIC_FIXTURE` | `BENIGN -> BENIGN` (`0.041882`) | `BENIGN` (`1`) | `-1.589580` | `3.130108` | `2.665e-15` | `3.230e-05` | **PASS** |
| `xai-suspicious-syn-scan-01` | `SYNTHETIC_FIXTURE` | `MALICIOUS -> MALICIOUS` (`0.999592`) | `MALICIOUS` (`0`) | `+1.589580` | `7.804678` | `8.882e-15` | `7.905e-05` | **PASS** |
| `xai-suspicious-rst-probe-02` | `SYNTHETIC_FIXTURE` | `MALICIOUS -> MALICIOUS` (`0.976245`) | `MALICIOUS` (`0`) | `+1.589580` | `3.715926` | `2.665e-15` | `3.816e-05` | **PASS** |
| `test-ustc-bittorrent-tn-01` | `HELD_OUT_TEST` (`idx 27061`) | `BENIGN -> BENIGN` (`0.133026`) | `BENIGN` (`1`) | `-1.589580` | `1.874467` | `2.442e-15` | `1.974e-05` | **PASS** |
| `test-ustc-outlook-tn-01` | `HELD_OUT_TEST` (`idx 28241`) | `BENIGN -> BENIGN` (`0.209856`) | `BENIGN` (`1`) | `-1.589580` | `1.325791` | `1.332e-15` | `1.426e-05` | **PASS** |
| `test-ctu13-neris-tp-01` | `HELD_OUT_TEST` (`idx 2647`) | `MALICIOUS -> MALICIOUS` (`0.972726`) | `MALICIOUS` (`0`) | `+1.589580` | `3.574181` | `3.553e-15` | `3.674e-05` | **PASS** |
| `test-iot23-21-1-tp-01` | `HELD_OUT_TEST` (`idx 4`) | `MALICIOUS -> MALICIOUS` (`0.850659`) | `MALICIOUS` (`0`) | `+1.589580` | `1.739782` | `6.661e-16` | `1.840e-05` | **PASS** |
| `test-heldout-fp-01` | `HELD_OUT_TEST` (`idx 27050`) | `BENIGN -> MALICIOUS` (`0.834525`) | `MALICIOUS` (`0`) | `+1.589580` | `1.618040` | `4.441e-16` | `1.718e-05` | **PASS** |
| `test-heldout-fn-01` | `HELD_OUT_TEST` (`idx 0`) | `MALICIOUS -> BENIGN` (`0.008755`) | `BENIGN` (`1`) | `-1.589580` | `4.729299` | `1.776e-15` | `4.829e-05` | **PASS** |

---

## 10. LIME Reliability Results (`WIT-18`)

Evaluated using `LimeExplanationService` (`outputSpace = "PROBABILITY"`, `discretizer = "quartile"`, `feature_selection = "none"`, `kernel_width = 0.75 * sqrt(58) = 5.7118`, `num_samples = 2000` baseline + `500 / 5000` sensitivity) across `5` seeds (`42, 7, 99, 1234, 2026`) and two distinct backgrounds:
- **`synthetic_wit57_8row`:** `WIT-57` `background_reference.csv` (`8` synthetic rows).
- **`train_split_stratified_500`:** `500` prepared rows (`250 BENIGN + 250 ATTACK`, `seed=42`) sampled **strictly from `train_df`** (zero test/validation leakage).

### 10.1 Reliability Summary (`5` Seeds @ `2,000` Samples)

| Observation ID | `R²` (`8-row synth`: min / mean / max) | `R²` (`500-row train`: min / mean / max) | Max `\|surr - prob\|` (`train 500`) | Surrogate Out of `[0,1]`? | Seed `42` Repeat Diff | Cross-Seed Top-5 Jaccard (`train 500` mean / min) | Cross-Seed `\|weight\|` Spearman (`train 500`) |
|---|---|---|---|---|---|---|---|
| `xai-normal-dns-01` | `0.5801 / 0.5919 / 0.5990` | `0.3324 / 0.3514 / 0.3785` | `0.3094` | No | `0.0` | `0.77 / 0.67` | `0.473` |
| `xai-normal-https-02` | `0.2520 / 0.2713 / 0.2835` | `0.2707 / 0.2906 / 0.3064` | **`0.5494`** | No | `0.0` | `0.77 / 0.67` | `0.547` |
| `xai-suspicious-syn-scan-01` | `0.3528 / 0.3712 / 0.3961` | `0.3404 / 0.3654 / 0.3914` | `0.2000` | **Yes (`1.162–1.288`)** | `0.0` | `0.77 / 0.67` | `0.587` |
| `xai-suspicious-rst-probe-02` | `0.3029 / 0.3191 / 0.3302` | `0.2889 / 0.3144 / 0.3441` | `0.1181` | No | `0.0` | `0.74 / 0.43` | `0.572` |
| `test-ustc-bittorrent-tn-01` | `0.6881 / 0.6956 / 0.7037` | `0.4114 / 0.4265 / 0.4502` | `0.1038` | No | `0.0` | `1.00 / 1.00` | `0.566` |
| `test-ustc-outlook-tn-01` | `0.4813 / 0.5019 / 0.5293` | `0.3717 / 0.3843 / 0.4050` | `0.1815` | No | `0.0` | `0.73 / 0.67` | `0.518` |
| `test-ctu13-neris-tp-01` | `0.4971 / 0.5132 / 0.5276` | `0.2988 / 0.3133 / 0.3261` | `0.3549` | No | `0.0` | **`0.58 / 0.43`** | `0.485` |
| `test-iot23-21-1-tp-01` | `0.6066 / 0.6156 / 0.6226` | `0.3492 / 0.3602 / 0.3781` | `0.2935` | No | `0.0` | `0.62 / 0.43` | `0.487` |
| `test-heldout-fp-01` | `0.6119 / 0.6226 / 0.6346` | `0.4460 / 0.4578 / 0.4796` | `0.0674` | No | `0.0` | `0.77 / 0.67` | `0.640` |
| `test-heldout-fn-01` | `0.6185 / 0.6235 / 0.6342` | `0.2294 / 0.2648 / 0.2847` | `0.2726` | No | `0.0` | `0.87 / 0.67` | `0.555` |

### 10.2 Key LIME Findings & Sampling Sensitivity

1. **Fixed-seed reproducibility passes cleanly:** Repeating `random_seed = 42` reproduces identical weights (`max diff = 0.0`) across all 10 observations and both backgrounds, and `model_probability` matches `predict_prepared_probabilities` to `1e-12`.
2. **Low local surrogate fidelity ($R^2$) & high surrogate prediction error:** Across all 10 observations with the realistic 500-row training background, local $R^2$ ranges from **`0.2294` to `0.4796`** (`mean ~0.35`). On `xai-normal-https-02`, the CatBoost probability for `BENIGN` is `0.9581`, while the LIME linear surrogate predicts **`0.4087`** (`error = 0.5494`).
3. **Unconstrained probability-space linear regression overshoot:** On `xai-suspicious-syn-scan-01` (`model_probability = 0.9996`), LIME's linear surrogate outputs **`1.1624`** (`train 500`) and **`1.1929`–`1.2877`** (`synth 8-row`) — values outside `[0, 1]`.
4. **Root causes:** (a) Fitting all `58` features simultaneously (`feature_selection="none"`) with `kernel_width = 5.71` in Euclidean distance over mixed binary flags (`0/1`) and unscaled microsecond/byte features prevents a tight local neighborhood; (b) `quartile` discretization collapses skewed/zero-inflated features (e.g., `tcp_has_rst = 0` or `Bwd IAT Min = 0` across >75% of rows), losing exact tree thresholds; (c) increasing `num_samples` (`500 -> 2000 -> 5000`) slightly stabilizes top-5 sets (`Jaccard 0.43–0.67` at `500` vs `0.43–1.00` at `5000`) but **does not raise $R^2$** (`R^2` at `5000` remains `0.2685–0.4636` on `train 500`), confirming the bottleneck is linear-surrogate / quartile representation bias rather than sample count alone.

---

## 11. Common-Observation Comparison (SHAP vs. LIME)

Comparisons preserve each method's mathematical scale (`RAW` log-odds vs `PROBABILITY` linear weights) and never equate contribution magnitudes. Results below use **`train_split_stratified_500`** (`seed=42`, `num_samples=2000`) alongside `SYNTHETIC_FIXTURE` vs `HELD_OUT_TEST` provenance:

| Observation ID | Shared Top-5 Features (`train 500`) | Top-5 Jaccard | Top-10 Jaccard | All-58 `\|val\|` Spearman | Non-Zero Same vs Opposite Sign | Notable Top-10 Direction Disagreements (for same `targetClass`) |
|---|---|---:|---:|---:|---|---|
| `xai-normal-dns-01` | `tcp_syn_ack_ratio`, `bwd_fwd_pkt_ratio`, `Average Packet Size` | `0.43` | `0.43` | `0.480` | `44 same / 13 opp` | `tcp_has_rst`: SHAP `#29` (`+0.049`) vs LIME `#4` (`-0.0788`) |
| `xai-normal-https-02` | `tcp_syn_ack_ratio`, `Fwd Packet Length Max`, `Average Packet Size` | `0.43` | `0.43` | `0.413` | `38 same / 19 opp` | `tcp_has_rst`: SHAP `#16` (`+0.150`) vs LIME `#5` (`-0.0705`); `Packet Length Variance`: SHAP `#40` (`-0.030`) vs LIME `#9` (`+0.0521`) |
| `xai-suspicious-syn-scan-01` | `tcp_syn_ack_ratio`, `bwd_fwd_pkt_ratio`, `Average Packet Size` | `0.43` | `0.25` | `0.460` | `41 same / 16 opp` | `Flow IAT Min`: SHAP `#27` (`-0.049`) vs LIME `#6` (`+0.0753`); `Flow IAT Mean`: SHAP `#8` (`+0.278`) vs LIME `#23` (`-0.0217`) |
| `xai-suspicious-rst-probe-02` | `tcp_syn_ack_ratio`, `Average Packet Size`, `tcp_has_rst` | `0.43` | `0.54` | `0.524` | `34 same / 23 opp` | `Flow Bytes/s`: SHAP `#8` (`+0.230`) vs LIME `#17` (`-0.0330`) |
| `test-ustc-bittorrent-tn-01` | `Fwd Packet Length Max`, `Average Packet Size`, `bwd_fwd_pkt_ratio`, `tcp_syn_ack_ratio` | `0.67` | `0.43` | `0.501` | `39 same / 18 opp` | `Packet Length Max`: SHAP `#5` (`+0.479`) vs LIME `#38` (`-0.0123`); `Flow IAT Min`: SHAP `#12` (`-0.234`) vs LIME `#9` (`+0.0581`) |
| `test-ustc-outlook-tn-01` | `tcp_syn_ack_ratio`, `Average Packet Size` | `0.25` | `0.25` | `0.388` | `32 same / 25 opp` | `Fwd Packet Length Max`: SHAP `#34` (`-0.038`) vs LIME `#3` (`+0.1138`); `Fwd Packet Length Std`: SHAP `#4` (`-0.298`) vs LIME `#32` (`+0.0147`); `tcp_has_rst`: SHAP `#29` (`+0.051`) vs LIME `#5` (`-0.0640`) |
| `test-ctu13-neris-tp-01` | `tcp_syn_ack_ratio`, `Average Packet Size` | `0.25` | `0.33` | **`0.226`** | `41 same / 16 opp` | `Fwd Packet Length Min`: SHAP `#31` (`+0.044`) vs LIME `#2` (`-0.0946`); `tcp_has_rst`: SHAP `#46` (`-0.015`) vs LIME `#5` (`+0.0660`); `Fwd IAT Std`: SHAP `#6` (`+0.220`) vs LIME `#47` (`-0.0059`) |
| `test-iot23-21-1-tp-01` | `tcp_syn_ack_ratio`, `Average Packet Size`, `bwd_fwd_pkt_ratio`, `Total Bwd packets` | `0.67` | `0.33` | `0.348` | `39 same / 18 opp` | `tcp_has_rst`: SHAP `#57` (`-0.002`) vs LIME `#7` (`+0.0654`); `Bwd Packet Length Std`: SHAP `#36` (`-0.051`) vs LIME `#10` (`+0.0482`) |
| `test-heldout-fp-01` | `tcp_syn_ack_ratio`, `Average Packet Size`, `bwd_fwd_pkt_ratio` | `0.43` | `0.43` | `0.481` | `38 same / 19 opp` | `Flow IAT Min`: SHAP `#57` (`-0.001`) vs LIME `#6` (`+0.0772`) |
| `test-heldout-fn-01` | `bwd_fwd_pkt_ratio`, `tcp_syn_ack_ratio`, `Average Packet Size` | `0.43` | `0.33` | `0.353` | `41 same / 16 opp` | `Total Bwd packets`: SHAP `#24` (`+0.080`) vs LIME `#7` (`-0.0702`); `tcp_has_rst`: SHAP `#26` (`+0.068`) vs LIME `#10` (`-0.0557`) |

**Comparison Verdict:**
- Both methods consistently highlight the strongest structural/flag discriminators (`tcp_syn_ack_ratio`, `Average Packet Size`, `bwd_fwd_pkt_ratio`) inside the top-5 on most observations (`top-5 Jaccard = 0.25–0.67`).
- However, secondary feature rankings and **signs diverge substantially** (`13–25` features have opposite directions; `Spearman = 0.226–0.524`) because TreeSHAP tracks exact non-linear tree splits in `RAW` log-odds while LIME projects 58 quartile-discretized bins onto a single `PROBABILITY`-space linear hyperplane with modest $R^2$ (`0.26–0.46`). Neither method implies causality, and disagreements must be presented transparently rather than suppressed.

---

## 12. Reproducibility Instructions

```powershell
# 1. Run automated WIT-48 tests (works without corpus CSV by skipping only corpus replay; runs all 7 locally when corpus CSV is present)
engine\.venv\Scripts\python.exe -m unittest discover -s engine\tests -p "test_wit48_model_and_xai_reliability.py" -v

# 2. Regenerate complete WIT-48 JSON evidence (including 28,823-flow corpus replay + train-split LIME study)
engine\.venv\Scripts\python.exe engine\training\evaluate_wit48_reliability.py `
  --corpus-csv "C:\path\to\corpus_v1_2_scan58_clean.csv" `
  --output-json docs\testing\evidence\wit-48-validation.json

# 3. Run full engine regression suite
engine\.venv\Scripts\python.exe -m unittest discover -s engine\tests -v
```

---

## 13. Known Limitations & Unresolved Issues

1. **Production LIME reference dataset not yet provisioned in Compose:** The 8-row `background_reference.csv` in `WIT-57` is `SYNTHETIC_FIXTURE_ONLY`; production deployment requires operator provisioning of an approved reference sample derived strictly from training data (`WITNESS_LIME_REFERENCE_PATH`, `WITNESS_LIME_REFERENCE_ID`) alongside `WITNESS_EXPLANATION_PROFILES_*` (flagged in `WIT-67`/`WIT-16`).
2. **Low LIME local fidelity (`R² ≈ 0.26–0.46`) & `>1.0` linear overshoot** under the current `WIT-18` configuration (`quartile` discretizer + `feature_selection="none"` across all `58` unscaled features). Reconfiguring `WIT-18` was out of scope for `WIT-48` and is escalated cleanly to `WIT-62` and future tuning work.
3. **Live Docker Compose runtime check:** Docker Desktop daemon was offline locally during this session, so PostgreSQL `model_evaluations` table contents were verified via static SQL parity against `register-approved-model-v1.2.0.sql` rather than a live SQL `SELECT`.
4. **Windows CRLF manifest SHA-256 nuance:** Checkout line endings change `manifest.json` SHA-256 on Windows (`84890e2b...`) vs Linux LF (`a50548bc...`).

---

## 14. WIT-62 Scientific Limitations Handoff (Actionable Evidence — Do Not Mark `WIT-62` Done)

For the owner of **`WIT-62 — Documenter les limites scientifiques de SHAP et LIME`**:

1. **What SHAP actually explains (`WIT-15`):** Deterministic `TREE_PATH_DEPENDENT` TreeSHAP decomposes `CatBoost RawFormulaVal` (`RAW` log-odds margin) for a selected target class relative to the tree-path baseline (`±1.589580`), satisfying `baseline + sum(SHAP) == modelOutput` within `<= 8.88e-15`. **Caveats:** `RAW` values are **not** probabilities or percentages (`+7.80` margin maps via `sigmoid` to `0.99959`), and `tree_path_dependent` attributes feature credit conditional on observed tree node sample counts rather than causal interventions on independent network features.
2. **What LIME actually approximates (`WIT-18`):** LIME fits a local weighted linear ridge model around quartile-discretized perturbations drawn from a separate `58`-feature background matrix in `PROBABILITY` space (`classes_[target_index]`). **Caveats:** LIME does **not** solve the tree ensemble, and its weights represent linear slopes across broad quartile bins rather than point derivatives.
3. **Output-space & calibration limitations:** SHAP operates in **unbounded `RAW` log-odds**, while LIME operates in **probability space** (`[0, 1]` target), where uncalibrated `CatBoost Logloss` (`ECE = 0.1992` on test) is already distorted and LIME's unconstrained linear regression can overshoot (`1.16–1.29` observed on `xai-suspicious-syn-scan-01`) or miss the true probability by up to **`0.5494`** (`xai-normal-https-02`). Never directly compare SHAP and LIME numerical magnitudes.
4. **Local fidelity & cross-seed / sample-size stability:** Even with a 500-row stratified training-split background and `5,000` samples, LIME local $R^2$ remained **`0.27–0.46`**, pairwise cross-seed top-5 Jaccard dropped as low as **`0.43`** (mean `0.58` on `test-ctu13-neris-tp-01`), and increasing `num_samples` (`500 -> 2000 -> 5000`) failed to raise $R^2$. Users and reviewers should treat LIME output with caution whenever `localFidelityR2 < 0.5`.
5. **Sensitivity to representation, sampling & quartile ties:** Zero-inflated protocol/flag features (`tcp_has_rst`, `is_single_packet`, `Bwd IAT Min`) tie across quartiles in skewed traffic corpora, distorting LIME bin thresholds and causing **`13` to `25` out of `57/58` features to flip sign relative to TreeSHAP** on the same observation and target class. Using the synthetic 8-row `WIT-57` fixture matrix gives artificially different `R²` (`0.25–0.70`) than real `500`-row traffic (`0.23–0.48`) and must never be treated as a production reference.
6. **Non-causality & unsupported conclusions:** Neither SHAP nor LIME proves causal attack origin, payload intent, or malicious ground truth; high attribution on `Average Packet Size` or `tcp_syn_ack_ratio` only explains why `v1.2.0` moved its score on that specific 58-feature vector (and does not mitigate corpus blind spots such as long WAN HTTPS FPs or skipped IPv6/ICMP traffic).
7. **Escalated anomalies requiring review:** (a) LIME surrogate error `0.5494` (`xai-normal-https-02`) and `> 1.0` linear overshoot (`xai-suspicious-syn-scan-01`); (b) LIME low $R^2$ (`0.23–0.48`) on real traffic; (c) opposite directions between top SHAP and LIME drivers on real held-out flows (`test-ctu13-neris-tp-01`: `Spearman = 0.226`, `Fwd Packet Length Min` SHAP `+0.044` vs LIME `-0.0946`).
