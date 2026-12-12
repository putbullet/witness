# WITNESS Dataset Directory (`CIC-UNSW-NB15` Candidate)

> **Status: Acquired & Audited for WIT-44 — Pending Collective Team Approval & Formal WIT-45 Validation (Yassine)**

This directory documents the **CIC-UNSW-NB15 Augmented Dataset** distribution strategy, directory layout, checksum verification, and licensing for the four-member WITNESS team.

---

## 1. Distribution Strategy & Comparison

| Option | Measured Size / Quota | Reliability & Reproducibility | Legal / Git Impact | Decision |
|---|---|---|---|---|
| **GitHub Releases (`dataset-cic-unsw-nb15-v1`)** | `cic-unsw-nb15-v1.zip`: **`45,875,625` B (`43.75 MiB`)** (well below 2 GiB/asset limit; uncompressed: `188.01 MiB`) | Single HTTPS download via `python scripts/setup_dataset.py`, resumable (`curl -C -`), dual SHA-256 verification (ZIP + extracted files) | Zero Git history bloat; zero LFS quota; UNB CIC permits redistribution with citation | **Chosen Primary Method** |
| **Official UNB portal (`cicresearch.ca`)** | `197,143,481` B (`188.01 MiB`) across 3 files | Direct CLI requests return `HTTP 403 Registration required.` without a manual browser registration cookie (`Token=...`) | Authoritative primary source | Supported fallback (`--source official --cookie "Token=..."`) |
| **Hugging Face mirror (`bencorn/CIC-UNSW-NB15`)** | `197,143,481` B across 3 files (`Lable.csv` filename typo upstream) | Public non-interactive HTTPS download | Community mirror | Supported fallback (`--source mirror`) |
| **Ordinary Git commit (raw or ZIP)** | `187.16 MiB` raw (>100 MiB rejected by GitHub); `43.75 MiB` compressed | Bloats every `git clone` and CI checkout forever | Violates Git hygiene | **Rejected** |
| **Git LFS** | `188.01 MiB` raw / `43.75 MiB` zipped | Eats GitHub free 1 GB bandwidth quota across 4 developers + CI; extra client setup | Requires explicit team approval | **Rejected** |

---

## 2. Quick Teammate Setup

From the repository root (requires Python 3.12+ and >= 1 GiB free disk space; `curl` recommended for automatic retries/resume):

```bash
python scripts/setup_dataset.py
```

This command:
1. Checks whether `Data.csv`, `Label.csv`, and `Readme.txt` already exist and pass SHA-256 + row-alignment checks (skipping unnecessary downloads).
2. Downloads `cic-unsw-nb15-v1.zip` (`43.75 MiB`) from [GitHub Release `dataset-cic-unsw-nb15-v1`](https://github.com/putbullet/witness/releases/tag/dataset-cic-unsw-nb15-v1).
3. Verifies the archive SHA-256 (`72bb4c21ae40664acd221f6af99254f99375c74752fee624e005f03eb995c91b`) and Zip Slip path safety before extracting.
4. Verifies every extracted file's exact byte size, SHA-256 checksum, CSV headers, and `447,915`-row alignment.
5. Writes `dataset/CIC-UNSW-NB15/manifests/raw-manifest.json`.

Alternative options:
- Verify local files without downloading: `python scripts/setup_dataset.py --verify-only`
- Official UNB source (after web registration at `https://cicresearch.ca/CICDataset/CIC-UNSW/`): `python scripts/setup_dataset.py --source official --cookie "Token=<your-session-token>"`
- Hugging Face mirror fallback: `python scripts/setup_dataset.py --source mirror`

---

## 3. Expected Directory Structure

```text
dataset/
├── README.md
├── download_cic_unsw_nb15.py          # Backward-compatible wrapper -> scripts/setup_dataset.py
└── CIC-UNSW-NB15/
    ├── raw/                           # Excluded from Git (.gitignore)
    │   ├── Data.csv                   # 196,247,534 bytes (447,915 rows x 76 features)
    │   ├── Label.csv                  # 895,836 bytes (447,915 integer labels 0..9)
    │   └── Readme.txt                 # 111 bytes (class name <-> integer mapping)
    ├── processed/                     # Excluded from Git (.gitignore)
    ├── samples/                       # Excluded from Git (.gitignore; deterministic local smoke tests)
    └── manifests/                     # Tracked in Git
        └── raw-manifest.json
```

---

## 4. Exact Verified Checksums (`CIC-UNSW-NB15` v1)

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `cic-unsw-nb15-v1.zip` (GitHub Release asset) | `45875625` | `72bb4c21ae40664acd221f6af99254f99375c74752fee624e005f03eb995c91b` |
| `Data.csv` | `196247534` | `60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a` |
| `Label.csv` | `895836` | `5b2fcf31dc2d03ac6a07f8791858e55d86306f05442c3a4528bcc67301956a56` |
| `Readme.txt` | `111` | `5850f5b8e82f5a2980030f10819dd25b8ddff9c66f753ae27e818becbeb0df31` |

*(Large optional file `CICFlowMeter_out.csv` ~1.91 GB and original ~100 GB UNSW-NB15 PCAPs are excluded.)*

---

## 5. License, Redistribution & Required Citations

UNB CIC's official dataset policy (<https://www.unb.ca/cic/datasets/index.html>) states:

> *"With any of our datasets, you may redistribute, republish, and mirror our datasets in any form. However, any use or redistribution of the data must include a citation to the dataset and the research paper listed."*

Required citations for `CIC-UNSW-NB15`:
1. H. Mohammadian, A. H. Lashkari, A. Ghorbani, *"Poisoning and Evasion: Deep Learning-Based NIDS under Adversarial Attacks,"* 21st Annual International Conference on Privacy, Security and Trust (PST), 2024. (<https://www.unb.ca/cic/datasets/cic-unsw-nb15.html>)
2. N. Moustafa and J. Slay, *"UNSW-NB15: a comprehensive data set for network intrusion detection systems,"* Military Communications and Information Systems Conference (MilCIS), 2015.

Raw CSVs remain excluded from ordinary Git history via `.gitignore` to keep cloning and CI fast.
