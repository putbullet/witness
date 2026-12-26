# WITNESS — Explainable AI Network Intrusion Detection System

![Status](https://img.shields.io/badge/status-under%20development-yellow)
![Methodology](https://img.shields.io/badge/methodology-Scrum-blue)
![Docker](https://img.shields.io/badge/deployment-Docker%20Compose-2496ED)

WITNESS is an Explainable Artificial Intelligence (XAI) Network Intrusion Detection System (NIDS). It enables security analysts and authorized users to upload network packet captures (`.pcap` / `.pcapng`), validate and inspect captures, classify extracted network flows as normal or suspicious, and understand model decisions through feature-level explanations.

---

## Project Overview

- **Purpose:** Combine automated network-flow intrusion detection with transparent, inspectable AI explanations (`SHAP`) inside an auditable, role-isolated web platform.
- **Intended users:**
  - **`USER` accounts:** Upload and manage their own PCAP/PCAPNG captures, inspect packet previews, and submit/review intrusion analyses (strict owner-only isolation).
  - **`ADMIN` accounts:** Manage user accounts and monitor analysis job status across the platform. Capture data and prediction results remain owner-only.
- **Main workflow:** Authenticate via session cookie → upload `.pcap`/`.pcapng` capture → asynchronous integrity & structural validation → capture becomes `AVAILABLE` → inspect packet preview or submit analysis (`POST /api/analyses`) → extract flows, preprocess, classify (`CatBoost`), explain (`SHAP`), and persist/present results.

---

## Application Architecture

WITNESS runs as a four-service Docker Compose stack on a private bridge network; only Nginx is exposed to the host (`http://localhost:3000`).

```mermaid
flowchart LR
    Browser[Browser] -->|HTTP :3000| Nginx[Frontend: Nginx + React]
    Nginx -->|/api/* REST| Backend[Backend: Spring Boot 4.2 / Java 21]
    Backend -->|Authenticated internal HTTP| Engine[AI Engine: FastAPI / Python 3.12]
    Backend -->|JDBC + Flyway + Workers| Database[(PostgreSQL 16)]
    Backend -->|Read/Write| Captures[(witness-captures volume)]
    Engine -->|Read-Only| Captures
    Engine -->|Read/Write| Results[(witness-results volume)]
    Backend -->|Read-Only| Results
```

| Service | Responsibility |
| --- | --- |
| Frontend | Nginx serves React and proxies same-origin API calls. Analysts manage captures, follow analyses, filter and export predictions, and inspect individual explanations. |
| Backend | Spring Boot enforces session, role and ownership checks, manages analysis jobs, and stores results and explanation snapshots in PostgreSQL. |
| AI engine | FastAPI validates and prepares captures, runs CatBoost inference, and computes explanations when the required model inputs are available. |
| Database | PostgreSQL stores accounts, capture metadata, analyses, model evaluations and results. The backend applies the [Flyway migrations](database/migrations/) at startup. |

- **Frontend ↔ Spring Boot:** Browser requests go to `/api/*` (proxied by Nginx in Docker or Vite in local dev) using the `JSESSIONID` HttpOnly session cookie and a fresh `X-CSRF-TOKEN` from `GET /api/auth/csrf` on write operations.
- **Spring Boot ↔ FastAPI:** Backend calls `ENGINE_BASE_URL` (`http://engine:8000`) over the private Docker bridge network using `Authorization: Bearer <WITNESS_ENGINE_INTERNAL_TOKEN>`; the browser never calls FastAPI directly.

See [docs/infrastructure.md](docs/infrastructure.md) and [docs/database.md](docs/database.md) for deployment and schema details.

---

## AI / ML Architecture

```mermaid
flowchart LR
    P["1. PCAP / PCAPNG<br/>(Implemented)"] --> V["2. Scapy Validation<br/>(Implemented)"]
    V --> F["3. PCAP Flow Extraction<br/>cic_unsw_extractor + cicflowmeter 0.5.0<br/>+ CaptureCoverage telemetry"]
    F --> PR["4. Schema & Preprocessing<br/>witness-scan-no-win-58-v1<br/>median-imputer-v1"]
    PR --> M["5. CatBoost v1.2.0 Inference<br/>Logloss, calibration=none<br/>threshold=0.54 (247k+ flows/s)"]
    M --> C["6. Binary Classification<br/>normal / suspicious<br/>BENIGN / MALICIOUS + score"]
    C --> DB["7. Backend Persistence & UI<br/>(Implemented)"]
    M -->|"Retained inputs + configured profile"| S["Individual SHAP / LIME"]
```

### Training vs. Inference vs. Validation vs. Explainability

- **Training (offline, `engine/training/`):** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`train.py`, `witness_v1_2_config.json`) trains a binary `CatBoostClassifier` (`Logloss`) directly on **`156,203` PCAP-extracted flows** across `25` scenario-disjoint captures (`7` sources) using `group_shuffle_split(group_id)` so capture flows never leak across splits. It fits `SimpleImputer(strategy="median")` (`median-imputer-v1`) on the training partition only and exports the `.cbm` model, `.joblib` preprocessor, `feature_catalog.json`, `evaluation_report.json`, and SHA-256 `manifest.json`.
- **Online Inference & Capture Coverage (`engine/app/services/`):** Newly uploaded `.pcap`/`.pcapng` captures pass through `cic_unsw_extractor.py` (preserving single-packet and zero-duration flows via `normalize_zero_duration_rates`), strict 58-feature validation (`witness-scan-no-win-58-v1`: `49` pure flow stats + `4` structural scan indicators + `5` verified TCP transport features), frozen median imputation, and SHA-256-verified CatBoost loading (`predictor.py`). Non-IPv4/non-TCP-UDP packets (`IPv6`, `ICMP`, `ARP`, `IGMP`, `OTHER`) are transparently accounted for in `CaptureCoverage` rather than silently classified.
- **CatBoost Cross-Validation & External PCAP Validation (`tests/external_validation/`):** Model progression (`v1.0.0` → `v1.1.0` → `v1.2.0`) was verified through `5-fold StratifiedGroupKFold` cross-validation (peaking at `0.9267` Macro F1 at `threshold=0.54`), held-out internal split evaluation (`28,823` flows), and an independent **20-capture External PCAP Validation Campaign** (`evaluator.py`, `353,824` flow-level ground-truth flows across `CTU-IDSEVAL-6`, `IoT-23`, `CTU-13` / `CTU-Normal`, and `USTC-TFC2016`) executed end-to-end inside the `witness-engine` container.
- **Individual explanations:** The results page requests SHAP or LIME for a selected observation. The gateway checks the analysis owner and the historical model inputs, then saves the response for later viewing. The [XAI contract](docs/api/xai/v1/README.md) defines the provenance and units for each method.

### AI Pipeline Stage Status

| Stage | Component | Current Status | Notes |
|---|---|---|---|
| 1–2. Capture upload & validation | `CaptureController`, `CaptureValidationWorker`, `/internal/captures/*/validate` | **Implemented** | Scapy structural + SHA-256 validation (`400` bad format, async `REJECTED` on malformed captures) |
| 3. Flow extraction | `engine/app/services/cic_unsw_extractor.py`, `flow_extractor.py` | **Implemented** | `PcapReader` + `FlowSession` (`cicflowmeter 0.5.0`), 1-packet/0-duration normalization, and `CaptureCoverage` telemetry |
| 4. Feature preparation (`WIT-9`) | `engine/app/services/schemas.py`, `preprocessing.py` | **Implemented** | Enforces strict `witness-scan-no-win-58-v1` order/dtypes/finiteness + SHA-256-verified `median-imputer-v1` |
| 5–6. CatBoost classification (`WIT-11`, `WIT-46`) | `engine/app/services/predictor.py`, `/internal/predictions/classify` | **Implemented (`v1.2.0` Tracked)** | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`0.44 MB` `.cbm`) included in repo; returns `normal`/`suspicious` + uncalibrated score (`threshold=0.54`) |
| 7. External PCAP validation | `tests/external_validation/evaluator.py`, `tests/external-pcaps/manifest.json` | **Implemented & Audited** | Benchmarks `v1.0.0` → `v1.1.0` → `v1.2.0` across 20 independent real-world captures (`353,824` labelled flows) |
| 8. Individual explanations | React, Spring explanation gateway, FastAPI | Implemented, requires XAI provisioning | [Local SHAP/LIME validation and prerequisites](docs/testing/wit-49-xai-integration-performance.md) |
| 9. Backend persistence & UI (`WIT-14`, `WIT-20`, `WIT-21`) | `DatabaseAnalysisResultService`, `AnalysisResultsReader`, `AnalysisHistoryReader`, React | **Implemented** | Capture preview, submission, live polling history, filtered results, and CSV export integrated |

---

## CatBoost Model & External PCAP Validation (`v1.2.0`)

`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` solves the key inference failures of `v1.0.0` (legacy 76-feature CSV schema mismatch) and `v1.1.0` (dropped single-packet SYN scans and flagged LAN mDNS/SSDP discovery UDP traffic as attacks) without hardcoding IP/port rules.

### External PCAP Validation Progression (`353,824` Disjoint Labelled Flows)

```mermaid
xychart-beta
    title "External 20-Capture Validation: v1.0.0 -> v1.1.0 -> v1.2.0 (%)"
    x-axis ["Macro F1", "Accuracy", "Recall", "Precision", "Balanced Acc", "FPR (lower=better)"]
    y-axis "Score (%)" 0 --> 100
    bar [3.25, 3.25, 1.54, 59.94, 32.57, 36.41]
    bar [32.35, 41.72, 40.58, 98.75, 61.21, 18.17]
    bar [74.07, 96.34, 97.19, 99.03, 81.84, 33.52]
```

> *Grouped bars left-to-right in each category: **`v1.0.0`** (Baseline) → **`v1.1.0`** (53-feat CSV) → **`v1.2.0`** (58-feat PCAP-native active model).*

| Metric | `v1.0.0` Baseline | `v1.1.0` CSV-53 | **`v1.2.0` Active** | Measured Outcome / Scope |
|---|---:|---:|---:|---|
| **External Macro F1** | `3.25%` (`0.03252`) | `32.35%` (`0.32353`) | **`74.07%` (`0.74066`)** | `+41.71 pp` over `v1.1.0` across 353,824 external flows |
| **External Malicious Recall** | `1.54%` (`0.01543`) | `40.58%` (`0.40584`) | **`97.19%` (`0.97188`)** | `-21x` false-negative rate reduction (`FNR 59.42% -> 2.81%`) |
| **External Malicious Precision** | `59.94%` (`0.59935`) | `98.75%` (`0.98748`) | **`99.03%` (`0.99032`)** | Strong precision across seen scan/malware families |
| **External Accuracy** | `3.25%` (`0.03252`) | `41.72%` (`0.41720`) | **`96.34%` (`0.96342`)** | `+54.62 pp` over `v1.1.0` |
| **External FPR (all benign external flows)** | `36.41%` (`0.36411`) | **`18.17%` (`0.18170`)** | `33.52%` (`0.33518`) | Higher FPR driven by infected IoT SSH flows (`Muhstik`) & long WAN TCP sessions (`Capture B`) |
| **PortScan-3 (`131,148` SYN sweeps)** | `0.002%` (`3` TP) | `0.001%` (`1` TP) | **`99.982%` (`131,125` TP, `0` FP)** | Restored single-packet & short-sweep scan detection |
| **Benign User Traffic (`Capture B` UDP discovery)** | `2,325` total alerts | `938` alerts (`849` UDP FPs) | **`258` alerts (`0` mDNS/SSDP/NBNS/DHCP FPs)** | Eliminated 100% of UDP LAN discovery false alarms |
| **Internal Held-Out Split (`28,823` flows)** | — | — | **`74.50%` Macro F1 / `92.32%` ROC-AUC / `99.06%` PR-AUC** | `Precision 99.93%`, `Recall 82.90%`, `FPR 0.48%` (`4.82 / 1,000` benign flows) |

### Honest Known Limitations (`v1.2.0`)

- **IPv4 TCP/UDP scope only:** `IPv6`, `ICMP` floods (`ctu-13/botnet-45-rbot-dos-icmp`), `ARP`, and `IGMP` frames cannot form IPv4 transport flow vectors; `CaptureCoverage` surfaces skipped packet counts explicitly.
- **Residual false positives on residential HTTPS & IoT telemetry:** `v1.2.0` reduced UDP discovery FPs to zero but flags a subset of long-lived WAN HTTP/TLS sessions (`Capture B BENIGN` TCP `28.75%` FPR, `USTC Gmail` `24.79%`) and infected-capture SSH flows (`IoT-23 Muhstik` `69.35%`).
- **Stealth C2 / DGA traffic:** Pure flow headers without DNS/TLS SNI inspection miss DGA lookups (`USTC Tinba` `0%`) and low-rate encrypted beaconing (`IoT-23 Torii` `21.60%` recall).
- **Uncalibrated ranking scores:** Post-hoc Platt/Isotonic calibration degraded out-of-distribution Brier/ECE, so `calibration_method = "none"` is kept and scores represent uncalibrated `CatBoost Logloss` margin rankings rather than true probabilities.
- **Extraction latency:** Vectorized CatBoost inference runs at `247k–731k flows/s` (`< 10.2 ms` for benchmark captures), whereas single-process Python Scapy validation and flow extraction account for `88%–97%` of end-to-end wall time.

For full benchmarks, confusion matrices, per-capture breakdowns, and ablations, see [docs/model-training/WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md](docs/model-training/WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md), [docs/ai-architecture.md](docs/ai-architecture.md), [docs/ml/model-and-dataset-study.md](docs/ml/model-and-dataset-study.md), and [docs/analysis-api.md](docs/analysis-api.md).

---

## Training Data & Baseline Dataset (`CIC-UNSW-NB15`)

- **`v1.2.0` PCAP-native corpus (`156,203` flows):** Extracted directly via `cic_unsw_extractor.py` from `25` scenario-disjoint captures across `7` public sources (`IoT-23-Train`, `IoT-23-Honeypot`, `CTU-13-Train`, `CTU-Normal`, `USTC-TFC2016-Train`, `Wireshark-Discovery`, `NMap-Captures`), kept strictly disjoint from all `20` external validation captures.
- **Initial `v1.0.0` / `v1.1.0` benchmark dataset (`CIC-UNSW-NB15`):** `447,915` labelled flows (`cic-unsw-nb15-v1.zip`, **`43.75 MiB`** via [GitHub Release `dataset-cic-unsw-nb15-v1`](https://github.com/putbullet/witness/releases/tag/dataset-cic-unsw-nb15-v1)) remains supported for reproducible CSV audits (`python scripts/setup_dataset.py --verify-only`), with raw CSVs excluded from Git via `.gitignore` (see [dataset/README.md](dataset/README.md)).

---

## Repository Structure

```text
witness/
├── frontend/                           # React application and Nginx image
├── backend/                            # Spring Boot modular monolith
├── engine/                             # FastAPI engine, extractors, CatBoost inference, training
│   └── training/artifacts/
│       └── WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/  # Active tracked v1.2.0 model (~0.50 MB)
├── database/migrations/                # Flyway-managed PostgreSQL schema
├── dataset/                            # Dataset docs, SHA-256 manifests, local raw/ (ignored)
├── scripts/
│   ├── setup_dataset.py                # Download & checksum-verify CIC-UNSW-NB15
│   └── register_model.py               # Register & activate a model version in PostgreSQL
├── tests/
│   ├── external_validation/            # 20-capture external PCAP evaluation & regression suite
│   └── external-pcaps/                 # Capture manifest & source URLs (raw PCAPs ignored)
├── infrastructure/nginx/               # Reverse proxy configuration
├── docs/                               # Architecture, model reports, audit evidence, API contracts
├── compose.yml
├── .env.example
├── CONTRIBUTING.md
└── README.md
```

---

## Developer Setup

For a fresh local installation, use Git, Docker with Compose v2 or later, and Python 3.10+ for the registration script. Run these commands from a shell on the Docker host.

1. Clone the repository and create the local settings file.

   ```sh
   git clone https://github.com/putbullet/witness.git
   cd witness
   cp .env.example .env
   ```

2. Set a fresh `POSTGRES_PASSWORD` and a separate random `WITNESS_ENGINE_INTERNAL_TOKEN` in `.env`. Keep the template's database name and user for the commands below. The local demo uses the bundled model. Its registration script can print the SQL and model settings before startup.

   ```sh
   model_dir=engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0
   python3 scripts/register_model.py --version-dir "$model_dir"
   ```

   In `.env`, fill in the three values from the final JSON object as plain `KEY=value` entries. Check the version and manifest digest against the [delivery record](docs/delivery.md). Keep the default `WITNESS_MODEL_HOST_DIR` for this artifact.

3. Start the stack and wait for the backend to finish database migrations. Then register the evaluated model in the **local demo database**. Registration activates this version and replaces its evaluation record.

   ```sh
   docker compose config --quiet
   docker compose up -d --build --wait
   python3 scripts/register_model.py --version-dir "$model_dir" --apply-docker
   docker compose ps
   ```

   If you changed the template's database user or name, pass the matching `--db-user` and `--db-name` to the registration command. Check the engine separately. Both readiness fields should be `true` and the model version should match the delivery record.

   ```sh
   docker compose exec -T engine python -c 'import json, urllib.request; h=json.load(urllib.request.urlopen("http://127.0.0.1:8000/health")); print(h["model_ready"], h["analysis_pipeline_ready"], h["model_version"])'
   ```

4. Open `http://localhost:3000/login` (adjust for `FRONTEND_PORT`). Follow the [demo walkthrough and first-login instructions](docs/delivery.md#demo-walkthrough) to upload a synthetic capture, inspect its predictions and export a CSV. To stop the local stack while retaining its data, run `docker compose down`.

### Component checks

Run each command from the repository root. The engine suite uses Python 3.12 with its pinned dependencies in a virtual environment. The backend tests use Java 21 and Docker for Testcontainers. The frontend CI uses Node.js 22.

```sh
(cd engine && python -m pip install -r requirements-lock.txt && python -m unittest discover -s tests -v)
(cd backend && ./mvnw -B -ntp clean verify)
(cd frontend && npm ci && npm test && npm run lint && npm run build)
```

[Delivery record and demo](docs/delivery.md) · [API contracts and local Swagger UI](docs/api/README.md#generated-documentation-and-swagger-ui) · [Infrastructure](docs/infrastructure.md) · [Contribution workflow](CONTRIBUTING.md)

---

## Academic Context

WITNESS is an academic engineering project at the Faculty of Sciences and Technology of Marrakech (FST Guéliz), Cadi Ayyad University, Morocco.
