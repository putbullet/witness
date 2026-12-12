# WITNESS Dataset Directory (`CIC-UNSW-NB15` Candidate)

> **Status: Acquired for Technical Audit (WIT-44) — Pending Team Approval & WIT-45 Formal Validation**

This directory documents how to acquire and verify the **CIC-UNSW-NB15 Augmented Dataset** for WITNESS without committing large raw data files to GitHub.

---

## 1. Dataset Source & Provenance

- **Dataset:** CIC-UNSW-NB15 (UNSW-NB15 Augmented Dataset)
- **Authors / Origin:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB) — derived by extracting CICFlowMeter flows from the original UNSW-NB15 raw packet captures and matching them against UNSW-NB15 ground truth.
- **Official documentation:** <https://www.unb.ca/cic/datasets/cic-unsw-nb15.html>
- **Required academic citation:**
  > H. Mohammadian, A. H. Lashkari, A. Ghorbani, *"Poisoning and Evasion: Deep Learning-Based NIDS under Adversarial Attacks,"* 21st Annual International Conference on Privacy, Security and Trust (PST), 2024.
- **Official download endpoints (`cicresearch.ca`):**
  - `Data.csv`: `https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=Data.csv`
  - `Label.csv`: `https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=Label.csv`
  - `Readme.txt`: `https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=Readme.txt`
  - *(Not downloaded by default)* `CICFlowMeter_out.csv` (~1.91 GB): `https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=CICFlowMeter_out.csv`

### Official Server Access Note & Documented Mirror

Direct unauthenticated CLI requests to `cicresearch.ca/CICDataset/CIC-UNSW/download.php` return `HTTP 403 Forbidden: Registration required.` because UNB requires submitting the registration form at <https://cicresearch.ca/CICDataset/CIC-UNSW/> to obtain a `Token` session cookie.

For automated/non-interactive reproduction when a registration cookie is unavailable, `download_cic_unsw_nb15.py` also supports the verified public Hugging Face mirror:
- **Mirror:** <https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15> (note: upstream mirror spells `Label.csv` as `Lable.csv`; the script saves it locally as `Label.csv` and verifies exact byte sizes and SHA-256 digests).
- **LFS / checksum consistency:** The mirror's `Data.csv` SHA-256 (`60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a`) and row counts (`447,915` flows) match the UNB documentation table exactly.

---

## 2. Expected Directory Structure

```text
dataset/
├── README.md
├── download_cic_unsw_nb15.py
└── CIC-UNSW-NB15/
    ├── raw/                      # Ignored by Git — original downloaded files
    │   ├── Data.csv
    │   ├── Label.csv
    │   └── Readme.txt
    ├── processed/                # Ignored by Git — cleaned/split outputs (post WIT-45)
    ├── samples/                  # Ignored by Git — deterministic local smoke-test subsets
    └── manifests/                # Tracked in Git — SHA-256 checksums & file sizes
        └── raw-manifest.json
```

---

## 3. How to Download & Reproduce Setup

Run from the repository root (requires Python 3.12+ and `curl`, plus >= 1 GiB free disk space):

1. **Option A — Official UNB portal (after completing UNB registration in your browser and copying your `Token=...` session cookie):**
   ```bash
   python dataset/download_cic_unsw_nb15.py --source official --cookie "Token=<your-session-token>"
   ```

2. **Option B — Documented Hugging Face mirror (no registration required):**
   ```bash
   python dataset/download_cic_unsw_nb15.py --source mirror
   ```

3. **Verify existing local files without re-downloading:**
   ```bash
   python dataset/download_cic_unsw_nb15.py --verify-only
   ```

The script automatically:
- Checks available disk space before downloading.
- Follows redirects, fails on HTTP errors, retries transient failures, and supports resume (`curl -C -`) into `.part` temporary files.
- Rejects HTML / registration-error pages before saving.
- Verifies exact file sizes and SHA-256 checksums.
- Generates `dataset/CIC-UNSW-NB15/manifests/raw-manifest.json`.

---

## 4. Verified Checksums (`raw/`)

| File | Size (bytes) | SHA-256 |
|---|---:|---|
| `Data.csv` | `196247534` | `60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a` |
| `Label.csv` | `895836` | `5b2fcf31dc2d03ac6a07f8791858e55d86306f05442c3a4528bcc67301956a56` |
| `Readme.txt` | `111` | `5850f5b8e82f5a2980030f10819dd25b8ddff9c66f753ae27e818becbeb0df31` |

---

## 5. Why Raw Files Are Excluded from Git

- `Data.csv` alone is **187.16 MiB** (`196,247,534` bytes), which exceeds GitHub's 100 MiB per-file limit, and Git LFS is intentionally not used without explicit team approval.
- `.gitignore` excludes `dataset/CIC-UNSW-NB15/raw/`, `dataset/CIC-UNSW-NB15/processed/`, `dataset/CIC-UNSW-NB15/samples/`, temporary `.part`/`.download` files, and trained model binaries.
- Only documentation, downloader/verification scripts, SHA-256 manifests, and tiny synthetic CI fixtures (`engine/tests/fixtures/`) are committed to Git.

---

## 6. Access, Licensing & Redistribution Notes

- **UNB / UNSW Terms:** UNB CIC datasets and the underlying UNSW-NB15 traffic are distributed for **academic and research purposes** with mandatory citation (Mohammadian et al., PST 2024; plus Moustafa & Slay, 2015 for underlying UNSW-NB15).
- **Mirror metadata caveat:** The Hugging Face mirror card displays `license: cc`, whereas the authoritative UNB terms govern academic/research redistribution. Do **not** redistribute raw or sampled dataset records inside this public GitHub repository without verifying licensing compliance and obtaining explicit team approval.
