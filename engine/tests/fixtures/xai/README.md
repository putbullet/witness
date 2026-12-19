# WITNESS XAI Reference Fixtures (`WIT-57`)

> **Important Distinction:** Every fixture in this directory is **`SYNTHETIC_FIXTURE_ONLY`** (`is_production_model_data: false`), generated deterministically from invented Scapy packets using RFC 5737 documentation IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
> They contain **no real network captures**, **no PII**, and **no ground-truth claims about live production networks**. Never use synthetic fixture models as production inference substitutes.

---

## 1. Schema, Provenance & Versioning

- **Fixture Suite Version:** `witness-xai-fixtures-v1.0.0`
- **Aligned Feature Schema:** `witness-scan-no-win-58-v1` (`58` `float64` features in exact order of `WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS` from `engine/app/services/schemas.py`)
- **Aligned Target Model Contract:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`binary`: `BENIGN` / `MALICIOUS`, `decision_threshold = 0.54`)
- **Extractor Profile Used:** `cic_unsw_extractor.py` (`feature_profile="witness_v1_2"`, matching `cicflowmeter==0.5.0` flow keys with Java-V4 L4 units)
- **Intended Team Consumers:**
  - **SE (Soulaimane):** CatBoost / SHAP verification (`WIT-57`, `WIT-48`)
  - **OB (Othmane):** Spring Boot explanation API / persistence integration payloads (`WIT-15`, `WIT-18`)
  - **YM (Yassine):** Individual SHAP / LIME explanation service & UI contract integration (`WIT-15`, `WIT-18`)
  - **AA (Amine):** Explanation evaluation / cross-service validation tests (`WIT-48`, `WIT-47`)

### Units & Semantics Summary

| Feature Group | Count | Units / Domain | Handling of Edge Cases |
|---|---:|---|---|
| **Base Flow Stats (`INVARIANT_49`)** | `49` | Timing (`Flow Duration`, `IAT`, `Active`, `Idle`) in **microseconds**; lengths in **L4 payload bytes** (`ddof=1`); rates in **units/sec** | Zero-duration / 1-packet flows set duration = `0` and rates = `0.0` (never `NaN`/`Inf` or dropped) |
| **Structural Scan Indicators** | `4` | Binary `{0.0, 1.0}` (`is_single_packet`, `has_bwd_response`, `zero_payload_flow`) + continuous `bwd_fwd_pkt_ratio` | Denominator `0` maps `bwd_fwd_pkt_ratio` deterministically to `0.0` |
| **TCP Transport Indicators** | `5` | Binary `{0.0, 1.0}` (`is_tcp`, `tcp_syn_only`, `tcp_has_rst`, `tcp_has_fin`) + `tcp_syn_ack_ratio` | Computed from real Scapy TCP flags; non-TCP flows yield `0.0` (`tcp_syn_ack_ratio = syn / max(ack, 1)`) |

---

## 2. Included Fixture Files

| Observation ID | Label (`fixture` / `canonical`) | Path | Pattern Description |
|---|---|---|---|
| `xai-normal-dns-01` | `normal` / `BENIGN` | `normal/xai-normal-dns-01.json` | 2-packet UDP DNS query/response (`192.0.2.10:54000 -> 192.0.2.53:53`) |
| `xai-normal-https-02` | `normal` / `BENIGN` | `normal/xai-normal-https-02.json` | 11-packet bidirectional TCP handshake, payload exchange & FIN teardown (`:51200 -> :443`) |
| `xai-suspicious-syn-scan-01` | `suspicious` / `MALICIOUS` | `suspicious/xai-suspicious-syn-scan-01.json` | Single-packet unanswered TCP SYN probe (`:58777 -> :22`, `is_single_packet=1.0`, `tcp_syn_only=1.0`) |
| `xai-suspicious-rst-probe-02` | `suspicious` / `MALICIOUS` | `suspicious/xai-suspicious-rst-probe-02.json` | Multi-packet TCP SYN probe closed with `RST+ACK` (`:49100 -> :8080`, `tcp_has_rst=1.0`) |
| *(8-row tabular matrix)* | `4` `BENIGN` + `4` `MALICIOUS` | `background_reference.csv` | Balanced 8-row `witness-scan-no-win-58-v1` CSV matrix for **WIT-18** (`LimeTabularExplainer` perturbation background) & **WIT-15** / **WIT-48** batch tests |

Checksum verification and exact file list are tracked in `manifest.json` and validated by `engine/tests/test_xai_fixtures.py`.

---

## 3. Consuming Fixtures in WIT-15 (SHAP) and WIT-18 (LIME)

```python
import json
from pathlib import Path
import pandas as pd

XAI_DIR = Path("engine/tests/fixtures/xai")
manifest = json.loads((XAI_DIR / "manifest.json").read_text(encoding="utf-8"))
feature_order = manifest["feature_order"]

normal_obs = json.loads((XAI_DIR / "normal/xai-normal-dns-01.json").read_text(encoding="utf-8"))
suspicious_obs = json.loads((XAI_DIR / "suspicious/xai-suspicious-syn-scan-01.json").read_text(encoding="utf-8"))

# Build strict 58-column DataFrame in exact schema order
obs_frame = pd.DataFrame(
    [
        [normal_obs["features"][c] for c in feature_order],
        [suspicious_obs["features"][c] for c in feature_order],
    ],
    columns=feature_order,
    dtype="float64",
)

# Balanced synthetic background for LIME (WIT-18):
bg_df = pd.read_csv(XAI_DIR / "background_reference.csv")[feature_order]
```

Run integrity and schema compatibility tests from `engine/`:

```bash
python -m unittest discover -s tests -p "test_xai_fixtures.py" -v
```
