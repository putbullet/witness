# WIT-44 / WIT-45 — Real Technical Audit of CIC-UNSW-NB15

> **Audit Status:** Acquired and empirically inspected on `2026-12-12` (WIT-44).
> **Formal Validation Status (WIT-45):** **PENDING YASSINE'S VALIDATION** — this document provides empirical measurements and a structured handoff for WIT-45; it does not approve the dataset or experimental protocol on behalf of WIT-45 or the team.

---

## 1. Acquisition Summary & Integrity Checksums

Official documentation: <https://www.unb.ca/cic/datasets/cic-unsw-nb15.html>

- **Official server behavior (`cicresearch.ca`):** Direct CLI requests to `https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=...` return `HTTP 403 Forbidden` with body `Registration required.` until the user submits the interactive form at `https://cicresearch.ca/CICDataset/CIC-UNSW/` and supplies the issued `Token` session cookie.
- **Documented mirror used for reproducible non-interactive download:** <https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15> (note: upstream mirror spells `Label.csv` as `Lable.csv`; `dataset/download_cic_unsw_nb15.py` saves it locally as `Label.csv` and validates size, non-HTML content, and SHA-256).
- **Large files intentionally omitted:** `CICFlowMeter_out.csv` (~1.91 GB) and raw UNSW-NB15 PCAPs (~100 GB) were **not** downloaded, per acquisition strategy.

| Local File (`dataset/CIC-UNSW-NB15/raw/`) | Size (bytes) | SHA-256 |
|---|---:|---|
| `Data.csv` | `196,247,534` | `60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a` |
| `Label.csv` | `895,836` | `5b2fcf31dc2d03ac6a07f8791858e55d86306f05442c3a4528bcc67301956a56` |
| `Readme.txt` | `111` | `5850f5b8e82f5a2980030f10819dd25b8ddff9c66f753ae27e818becbeb0df31` |

---

## 2. File Shapes, Schema & Data Types

- **`Data.csv` shape:** `447,915` rows × `76` columns.
- **`Label.csv` shape:** `447,915` rows × `1` column (`Label`, `int64`).
- **Row alignment:** `Data.csv` and `Label.csv` have identical row counts (`447,915`), interleaved label transitions (`140,838` transitions across `447,915` rows — not sorted by class), and per-class totals matching UNB's published `CIC-UNSW-NB15` 80:20 table to the exact row.
- **Column dtypes in `Data.csv`:** All `76` columns are numeric (`31` `int64`, `45` `float64`); **0 non-numeric columns**.
- **Identifiers omitted:** `Data.csv` contains **no** `Flow ID`, `Src IP`, `Dst IP`, `Src Port`, `Dst Port`, `Protocol`, or `Timestamp` columns.

### Complete 76-Column Schema (`Data.csv`)

1. `Flow Duration` (`int64`)
2. `Total Fwd Packet` (`int64`)
3. `Total Bwd packets` (`int64`)
4. `Total Length of Fwd Packet` (`float64`)
5. `Total Length of Bwd Packet` (`float64`)
6. `Fwd Packet Length Max` (`float64`)
7. `Fwd Packet Length Min` (`float64`)
8. `Fwd Packet Length Mean` (`float64`)
9. `Fwd Packet Length Std` (`float64`)
10. `Bwd Packet Length Max` (`float64`)
11. `Bwd Packet Length Min` (`float64`)
12. `Bwd Packet Length Mean` (`float64`)
13. `Bwd Packet Length Std` (`float64`)
14. `Flow Bytes/s` (`float64`)
15. `Flow Packets/s` (`float64`)
16. `Flow IAT Mean` (`float64`)
17. `Flow IAT Std` (`float64`)
18. `Flow IAT Max` (`float64`)
19. `Flow IAT Min` (`float64`)
20. `Fwd IAT Total` (`float64`)
21. `Fwd IAT Mean` (`float64`)
22. `Fwd IAT Std` (`float64`)
23. `Fwd IAT Max` (`float64`)
24. `Fwd IAT Min` (`float64`)
25. `Bwd IAT Total` (`float64`)
26. `Bwd IAT Mean` (`float64`)
27. `Bwd IAT Std` (`float64`)
28. `Bwd IAT Max` (`float64`)
29. `Bwd IAT Min` (`float64`)
30. `Fwd PSH Flags` (`int64`)
31. `Bwd PSH Flags` (`int64`)
32. `Fwd URG Flags` (`int64`)
33. `Bwd URG Flags` (`int64`)
34. `Fwd Header Length` (`int64`)
35. `Bwd Header Length` (`int64`)
36. `Fwd Packets/s` (`float64`)
37. `Bwd Packets/s` (`float64`)
38. `Packet Length Min` (`float64`)
39. `Packet Length Max` (`float64`)
40. `Packet Length Mean` (`float64`)
41. `Packet Length Std` (`float64`)
42. `Packet Length Variance` (`float64`)
43. `FIN Flag Count` (`int64`)
44. `SYN Flag Count` (`int64`)
45. `RST Flag Count` (`int64`)
46. `PSH Flag Count` (`int64`)
47. `ACK Flag Count` (`int64`)
48. `URG Flag Count` (`int64`)
49. `CWR Flag Count` (`int64`)
50. `ECE Flag Count` (`int64`)
51. `Down/Up Ratio` (`float64`)
52. `Average Packet Size` (`float64`)
53. `Fwd Segment Size Avg` (`float64`)
54. `Bwd Segment Size Avg` (`float64`)
55. `Fwd Bytes/Bulk Avg` (`int64`)
56. `Fwd Packet/Bulk Avg` (`int64`)
57. `Fwd Bulk Rate Avg` (`int64`)
58. `Bwd Bytes/Bulk Avg` (`int64`)
59. `Bwd Packet/Bulk Avg` (`int64`)
60. `Bwd Bulk Rate Avg` (`int64`)
61. `Subflow Fwd Packets` (`int64`)
62. `Subflow Fwd Bytes` (`int64`)
63. `Subflow Bwd Packets` (`int64`)
64. `Subflow Bwd Bytes` (`int64`)
65. `FWD Init Win Bytes` (`int64`)
66. `Bwd Init Win Bytes` (`int64`)
67. `Fwd Act Data Pkts` (`int64`)
68. `Fwd Seg Size Min` (`int64`)
69. `Active Mean` (`float64`)
70. `Active Std` (`float64`)
71. `Active Max` (`float64`)
72. `Active Min` (`float64`)
73. `Idle Mean` (`float64`)
74. `Idle Std` (`float64`)
75. `Idle Max` (`float64`)
76. `Idle Min` (`float64`)

> **Important:** `CICFlowMeter_out.csv` (~1.91 GB) represents the pre-downsampled output (~3.54M flows before 80:20 sampling) and includes the inline label column and possibly flow metadata columns; it must **not** be assumed to share the exact 76-column layout of `Data.csv` without separate inspection.

---

## 3. Data Quality Findings

Measured directly across all `447,915` rows:

- **Missing values (`NaN`):** `0` across all 76 columns.
- **Infinite values (`+inf` / `-inf`):** `0` across all 76 columns.
- **Negative values:** `0` across all 76 columns.
- **Constant (zero-variance) columns (`9` columns, all identically `0`):**
  `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `URG Flag Count`, `CWR Flag Count`, `ECE Flag Count`, `Fwd Bytes/Bulk Avg`, `Fwd Packet/Bulk Avg`, `Fwd Bulk Rate Avg`.
- **Exact duplicate feature rows (`Data.csv`):** **`142,313` rows (`31.7723%`)** are exact duplicates of another row across all 76 features!
  - Exact `(features + label)` duplicates: `141,742` rows.
  - **Conflicting duplicate feature groups:** **`497`** unique feature vectors appear with **multiple distinct labels** across the dataset (label ambiguity on identical statistical signatures).
- **Per-class duplicate breakdown:**

| ID | Category (`Readme.txt`) | Total Rows | Unique Feature Rows | Duplicate Rate | Share of Dataset |
|---:|---|---:|---:|---:|---:|
| `0` | `Benign` | `358,332` | `225,003` | `37.21%` | `80.000%` |
| `1` | `Analysis` | `385` | `385` | `0.00%` | `0.086%` |
| `2` | `Backdoor` | `452` | `452` | `0.00%` | `0.101%` |
| `3` | `DoS` | `4,467` | `4,412` | `1.23%` | `0.997%` |
| `4` | `Exploits` | `30,951` | `30,910` | `0.13%` | `6.910%` |
| `5` | `Fuzzers` | `29,613` | `26,395` | `10.87%` | `6.611%` |
| `6` | `Generic` | `4,632` | `4,496` | `2.94%` | `1.034%` |
| `7` | `Reconnaissance` | `16,735` | `12,031` | `28.11%` | `3.736%` |
| `8` | `Shellcode` | `2,102` | `1,848` | `12.08%` | `0.469%` |
| `9` | `Worms` | `246` | `241` | `2.03%` | `0.055%` |
| **Total** | **All** | **`447,915`** | — | **`31.77%` overall** | **`100.000%`** |

---

## 4. Sampling Strategy & Leakage Risk Analysis

1. **Synthetic 80:20 class balance (`358,332` Benign / `89,583` Malicious):**
   UNB retained all CICFlowMeter-extracted malicious flows and **randomly downsampled benign flows** from `3,450,658` to `358,332` (~10.38% of original benign traffic).
   - *Evaluation impact:* Precision, PR-AUC, and false-positive rate per 1,000 flows measured on `Data.csv` reflect an artificial 20% attack prevalence rather than real production traffic (where benign traffic is typically >99%). Threshold calibration and false-alarm estimates must account for base-rate shift!
   - *Extreme multiclass imbalance within attacks:* `Worms` (`246`), `Analysis` (`385`), and `Backdoor` (`452`) are >100× rarer than `Exploits` (`30,951`) and `Fuzzers` (`29,613`).
2. **Duplicate-row leakage risk (`31.77%`):**
   A naive random `train_test_split` on `Data.csv` places ~37.2% of `Benign` and ~28.1% of `Reconnaissance` rows in both train and test as identical 76-feature copies. Evaluation **must** group identical feature vectors (e.g., `GroupShuffleSplit` keyed on row feature hash) or evaluate separately on deduplicated splits to avoid inflated test scores.
3. **Lack of session/host/time grouping keys:**
   Because `Timestamp`, `Src IP`, `Dst IP`, and `Flow ID` were stripped from `Data.csv`, temporal or host-disjoint splits cannot be reconstructed from `Data.csv` alone (only from `CICFlowMeter_out.csv` or raw UNSW-NB15 PCAPs if needed).

---

## 5. Feature-Extraction Compatibility (`Data.csv` vs. Python `cicflowmeter==0.5.0`)

Although `Data.csv` (`76` columns) and `cicflowmeter==0.5.0` (`76` non-metadata columns out of `82` total) cover the same 76 statistical concepts, **they are NOT directly compatible at inference without aligning extractors**:

1. **Timing units ($10^6\times$ mismatch):** Empirical check on `Data.csv` row `0` confirms `Flow Duration = 214,392` and `30` total packets yield `30 / (214,392 / 1e6) = 139.9306 = Flow Packets/s`. Thus `Data.csv` stores all 22 duration/IAT/active/idle columns in **microseconds**, whereas Python `cicflowmeter==0.5.0` computes them in **seconds**.
2. **Packet length definition (L4 payload vs. full L2 frame):** In `Data.csv` row `0`, `Packet Length Min = 0.0` and `(388 + 24,564) / 30 = 831.7333 = Average Packet Size` (L4 TCP/UDP payload bytes). In `cicflowmeter==0.5.0` (`PacketLength.get_packet_length`), `len(packet)` measures full Ethernet frames (minimum ~54 bytes).
3. **Header length definition (L4 transport vs. L3 IP):** In `Data.csv` row `0`, `Fwd Header Length = 212` for `9` TCP packets (TCP header bytes including options). In `cicflowmeter==0.5.0` (`FlowBytes._header_size`), `packet["IP"].ihl * 4` measures only the 20-byte IPv4 header.
4. **Column names, ordering & bugs:** Title Case vs. snake_case, different column ordering, and `cicflowmeter==0.5.0`'s bug setting `cwr_flag_count = fwd_urg_flags` (`flow.py`).

**Implication:** A model trained directly on `CIC-UNSW-NB15/Data.csv` **cannot** be scored directly on `cicflowmeter==0.5.0` CSVs without either (a) adopting the same Java CICFlowMeter / equivalent extractor semantics in `engine` or (b) re-extracting flows from raw PCAPs with WITNESS's exact inference extractor.

---

## 6. Handoff Package for WIT-45 (Yassine)

This section summarizes the verified inputs prepared for **WIT-45 (Dataset and Experimental Protocol Validation)**:

1. **Downloaded files & checksums:** Recorded in `dataset/CIC-UNSW-NB15/manifests/raw-manifest.json` (`Data.csv` 196,247,534 B; `Label.csv` 895,836 B; `Readme.txt` 111 B).
2. **Feature schema:** `76` numeric columns (`31` `int64`, `45` `float64`); 9 constant zero columns identified.
3. **Label mapping:** `Readme.txt` (`0=Benign`, `1=Analysis`, `2=Backdoor`, `3=DoS`, `4=Exploits`, `5=Fuzzers`, `6=Generic`, `7=Reconnaissance`, `8=Shellcode`, `9=Worms`).
4. **Data-quality findings:** `0` NaN, `0` Inf, `0` negative values; `142,313` (`31.77%`) duplicate feature rows; `497` conflicting-label duplicate groups.
5. **Class distribution:** `80.000%` Benign (`358,332`), `20.000%` Attack (`89,583`) across 9 attack families (`246`–`30,951` rows per attack class).
6. **Proposed splitting methodology:** Group splits keyed by exact feature-vector hash (preventing duplicate leakage across train/val/test), stratified by class at the group level, plus reporting both deduplicated and full-support metrics.
7. **Known leakage risks:** `31.77%` duplicate feature vectors; lack of `Timestamp`/`Src IP`/`Dst IP` in `Data.csv`; synthetic 80:20 benign downsampling.
8. **Feature-extraction compatibility findings:** Microseconds vs. seconds, L4 payload vs. L2 frame bytes, L4 TCP/UDP header vs. L3 IP header, and `cwr_flag_count` bug between `Data.csv` and Python `cicflowmeter==0.5.0`.
9. **Questions requiring Yassine's (WIT-45) & collective team validation:**
   1. Do we approve `CIC-UNSW-NB15` as the primary dataset (and/or combine with `CIC-IDS2017`)?
   2. Should duplicate feature vectors be deduplicated/grouped before splitting, and how should the 497 conflicting-label duplicate groups be handled?
   3. Should the 9 constant-zero columns in `Data.csv` be retained in the canonical schema or pruned?
   4. How do we resolve the Java CICFlowMeter (`Data.csv`) vs. Python `cicflowmeter==0.5.0` semantics mismatch (upgrade/replace `engine` extractor to Java CICFlowMeter / equivalent L4-payload + microsecond extractor, or re-extract raw PCAPs with the inference extractor)?
   5. Binary (`BENIGN`/`MALICIOUS`) vs. 10-class (`Benign` + 9 attack categories) target configuration for WIT-46 & US12?
