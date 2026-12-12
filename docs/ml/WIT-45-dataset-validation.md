# WIT-45 — CIC-UNSW-NB15 Dataset and Protocol Validation

> **Status: Dataset and protocol validated.** The dataset integrity checks passed, the grouped splits were generated and checked, and the team confirmed the proposed labels, duplicate handling, and requirement to keep the model experimental until inference features are aligned.

## Dataset source and permission

The candidate is the CIC-UNSW-NB15 augmented dataset, release `dataset-cic-unsw-nb15-v1`. UNB CIC describes the dataset as CICFlowMeter flows generated from UNSW-NB15 traffic, labeled against ground truth, with nine attack categories and benign traffic. Its published 80:20 version randomly downsamples benign flows. UNB’s dataset FAQ permits redistribution, republication, and mirroring when the dataset and listed research paper are cited. Required citations are recorded in `docs/ml/cic-unsw-dataset-audit.md`.

Sources: https://www.unb.ca/cic/datasets/cic-unsw-nb15.html and https://www.unb.ca/cic/datasets/index.html

The team distributes the selected files through the GitHub release archive. The official UNB download requires registration. The repository setup script downloads the release archive, verifies the archive checksum, extracts safely, then verifies each file checksum and CSV structure.

## Local integrity verification

On 2026-12-12, `python3.12 scripts/setup_dataset.py` downloaded and verified the release. A second `--verify-only` run confirmed the extracted files against the manifest.

| File | Size | SHA-256 |
|---|---:|---|
| `Data.csv` | 196,247,534 bytes | `60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a` |
| `Label.csv` | 895,836 bytes | `5b2fcf31dc2d03ac6a07f8791858e55d86306f05442c3a4528bcc67301956a56` |
| `Readme.txt` | 111 bytes | `5850f5b8e82f5a2980030f10819dd25b8ddff9c66f753ae27e818becbeb0df31` |

The verified manifest records 447,915 rows and 76 feature columns. `Data.csv` and `Label.csv` have aligned row counts. The raw files are locally ignored by Git. The tracked manifest contains their provenance and checksums, with its verification timestamp refreshed during this run.

## Schema, labels, and data quality

The audit in `docs/ml/cic-unsw-dataset-audit.md` records 76 numeric feature columns and a separate integer label file. `Readme.txt` maps labels as `0=Benign`, `1=Analysis`, `2=Backdoor`, `3=DoS`, `4=Exploits`, `5=Fuzzers`, `6=Generic`, `7=Reconnaissance`, `8=Shellcode`, and `9=Worms`. The audited distribution is 358,332 benign rows and 89,583 attack rows across nine attack families.

The recorded audit reports no missing, infinite, or negative feature values, and nine constant-zero columns. It also finds 142,313 duplicate feature rows and 497 feature vectors associated with conflicting labels. These findings make an ordinary row-random split unsuitable. The 80:20 class ratio is a constructed sampling ratio, so metrics measured on it do not directly represent production prevalence.

## Split and inference compatibility

The project splitter `split_leakage_free` with `feature_hash_group` was executed on the verified files using seed 42, a 20% test size, and a 15% validation size. The outer split uses seed 42 and the inner split uses seed 43. Identical feature-hash groups are kept in one partition. Conflicting groups were identified by computing the repository feature hashes, grouping rows by hash, and selecting hashes with more than one distinct label. The primary split excludes all 497 such groups, removing 8,909 rows (1.99% of the source). To reproduce, load the two source CSVs, map labels using `Readme.txt`, apply the exclusion above, then call `split_leakage_free` with `feature_hash_group`, `test_size=0.2`, `validation_size=0.15`, and `random_seed=42`. All ten classes appear in all three partitions, and pairwise feature-hash group intersections are empty.

| Primary split | Rows |
|---|---:|
| Train | 285,708 |
| Validation | 65,474 |
| Test | 87,824 |
| Excluded conflicting-label groups | 8,909 |

| Class | Train | Validation | Test |
|---|---:|---:|---:|
| Analysis | 264 | 57 | 64 |
| Backdoor | 279 | 73 | 100 |
| Benign | 232,536 | 53,303 | 71,781 |
| DoS | 2,823 | 638 | 867 |
| Exploits | 20,135 | 4,595 | 6,132 |
| Fuzzers | 17,262 | 3,951 | 5,136 |
| Generic | 2,907 | 673 | 879 |
| Reconnaissance | 8,203 | 1,880 | 2,452 |
| Shellcode | 1,158 | 261 | 357 |
| Worms | 141 | 43 | 56 |

A sensitivity split with all rows retained was also generated using the same grouping strategy and seeds. Its train, validation, and test partitions contain 289,361, 67,119, and 91,435 rows. Feature-hash groups are disjoint across those partitions as well. These are split counts only. No model was trained and no evaluation metrics are claimed. Threshold selection belongs on validation data only, with final metrics calculated on the held-out test partition.

The feature CSV omits source/destination addresses, ports, timestamps, and flow IDs, so host- or time-disjoint splits cannot be reconstructed from these files. The audit also finds that the dataset’s CICFlowMeter features differ from the engine’s pinned Python `cicflowmeter==0.5.0` in timing units, packet and header length definitions, naming, and a known CWR counter bug. A model trained on these CSVs cannot safely consume engine features until the team resolves that mismatch.

## Confirmed protocol

The team confirmed the following WIT-45 protocol:

1. Use CIC-UNSW-NB15 as the primary benchmark and retain all ten labels. Map `Benign` to `BENIGN` and the nine attack labels to `ATTACK` for the binary normal/suspicious result, while retaining the detailed class for US12.
2. Split by exact feature hash with a fixed seed so identical feature rows remain in one partition.
3. Exclude feature-hash groups with conflicting labels from the primary training and evaluation, document their counts, and report a separate sensitivity check that includes them.
4. Retain the nine constant columns in the source record and document them. Decide separately whether the approved model schema should omit them.
5. Do not treat a model trained on these CSVs as valid for application inference until the inference extractor produces compatible features.

The feature schema retains the nine constant columns in the dataset record. The model remains experimental and must not be treated as valid for app inference until the extractor mismatch is resolved. The WIT-46 configuration remains blocked until training and evaluation are ready. The grouped splits were executed with the repository implementation in `engine/training/train.py`. The raw data files remain local and ignored by Git. The verified checksum manifest is tracked. This report records the split procedure and aggregate counts so the run can be reproduced. The inference-feature mismatch remains unresolved, so these training data cannot yet support a validated production model.
