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
  - **`ADMIN` accounts:** Create and manage user accounts without implicit access to user capture data.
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

| Service | Technology & Responsibility | Implementation Status |
|---|---|---|
| **Frontend** (`frontend/`) | React 19, Vite, Nginx reverse proxy. Login/logout, admin user creation, capture upload, validation polling, packet preview, analysis submission, live analysis history, filtered results, CSV export, and SHAP status notice. | **Implemented** (auth, admin, captures, analysis submission, history, results & CSV export); SHAP charts await backend explanation API |
| **Backend** (`backend/`) | Java 21, Spring Boot 4.2.0, Spring Modulith 2.2.0. Session/CSRF auth, RBAC & owner isolation, capture storage, `CaptureValidationWorker`, `AnalysisSubmissionService`, `AnalysisLifecycleService`, `AnalysisEngineClient`, `DatabaseAnalysisResultService`, `AnalysisHistoryReader`, `AnalysisResultsReader`. | **Implemented** (auth, capture lifecycle, analysis submission, persistence, history, results, CSV export); SHAP API endpoints **Planned** |
| **AI Engine** (`engine/`) | Python 3.12.16, FastAPI, Scapy, CICFlowMeter `0.5.0`, CatBoost `1.2.10`, SHAP `0.54.1`. Internal validation, preview, flow extraction, preprocessing, classification, and SHAP helper. | **Validation, preview, preparation & classification routes implemented**; awaiting approved trained model (`WIT-44`/`WIT-45`/`WIT-46`) |
| **Database** (`database/migrations/`) | PostgreSQL 16.16 + Flyway (`V1`–`V12`). 11 tables (`users`, `captures`, `model_versions`, `model_evaluations`, `analyses`, `analysis_events`, `flow_predictions`, `shap_explanations`, `analysis_feature_importance`, `analysis_artifacts`, `audit_logs`) + `model_evaluation_metrics` view. | **Implemented** (`V1`–`V12`, including `predicted_class`, `confidence`, and `observation_id`) |

- **Frontend ↔ Spring Boot:** Browser requests go to `/api/*` (proxied by Nginx in Docker or Vite in local dev) using the `JSESSIONID` HttpOnly session cookie and a fresh `X-CSRF-TOKEN` from `GET /api/auth/csrf` on write operations.
- **Spring Boot ↔ FastAPI:** Backend calls `ENGINE_BASE_URL` (`http://engine:8000`) over the private Docker bridge network using `Authorization: Bearer <WITNESS_ENGINE_INTERNAL_TOKEN>`; the browser never calls FastAPI directly.

See [docs/infrastructure.md](docs/infrastructure.md) and [docs/database.md](docs/database.md) for deployment and schema details.

---

## AI / ML Architecture

```mermaid
flowchart LR
    P["1. PCAP / PCAPNG<br/>(Implemented)"] --> V["2. Scapy Validation<br/>(Implemented)"]
    V --> F["3. Flow Extraction<br/>CICFlowMeter 0.5.0<br/>(Engine Implemented)"]
    F --> PR["4. Feature Validation &<br/>Preprocessing<br/>(Scaffolded; Schema Blocked)"]
    PR --> M["5. CatBoost Inference<br/>(Endpoint Ready; No Model)"]
    M --> C["6. Normal / Suspicious +<br/>Detailed Class<br/>(Contract Ready)"]
    C --> S["7. SHAP TreeExplainer<br/>(Helper Ready; API Planned)"]
    S --> DB["8. Backend Persistence & UI<br/>(Implemented)"]
```

### Training vs. Inference vs. Explainability

- **Training (offline, `engine/training/`):** Learns intrusion patterns from a labelled flow dataset (candidate: **CIC-UNSW-NB15** `Data.csv` + `Label.csv`), fits preprocessing strictly on the training split, evaluates on leakage-free held-out splits, and exports a versioned `.cbm` model, `.joblib` preprocessor, and SHA-256 `manifest.json`.
- **Inference (online, `engine/app/services/`):** Processes newly uploaded `.pcap`/`.pcapng` captures through flow extraction and the frozen preprocessing contract, classifying each flow without ever fitting or mutating schemas at runtime.
- **Explainability (`engine/app/services/explainer.py`):** Uses `shap.TreeExplainer` (`RAW` log-odds output space) to quantify how each feature contributed to a prediction; explanations are descriptive attributions, not causal proof.

### AI Pipeline Stage Status

| Stage | Component | Current Status | Notes |
|---|---|---|---|
| 1–2. Capture upload & validation | `CaptureController`, `CaptureValidationWorker`, `/internal/captures/*/validate` | **Implemented** | Scapy structural + SHA-256 validation on `main` |
| 3. Flow extraction | `engine/app/services/flow_extractor.py` | **Implemented (in PR / engine)** | Uses `PcapReader` + `FlowSession` (avoids broken `cicflowmeter==0.5.0` CLI & missing `tcpdump`) |
| 4. Feature preparation (`WIT-9`) | `engine/app/services/preprocessing.py` | **In Progress / Schema Blocked** | Schema-contract validator ready; final production feature list & extractor parity blocked by `WIT-44`/`WIT-45` |
| 5–6. Classification (`WIT-11`) | `engine/app/services/predictor.py`, `/internal/predictions/classify` | **In Progress / No Approved Model** | Returns `503 MODEL_NOT_READY` until a validated model is loaded; preserves `normal`/`suspicious` + `predictedClass` |
| 7. SHAP explanations (`US12`) | `engine/app/services/explainer.py` | **Helper Implemented / Orchestration Planned** | `TreeExplainer` verified locally; persistence & UI planned |
| 8. Model training (`WIT-46`) | `engine/training/` | **Blocked** | Guarded by `BLOCKED_PENDING_WIT_44_AND_WIT_45`; awaiting Yassine's `WIT-45` & team `WIT-44` approval |
| 9. Backend result orchestration (`WIT-14`) | `DatabaseAnalysisResultService`, `EngineAnalysisObservationPreparer`, `AnalysisResultsReader`, `AnalysisHistoryReader` | **Implemented** | Observation preparation, prediction persistence, history, filtering, and CSV export are merged; live inference still requires an approved model (`WIT-46`) |

For the deep technical specification, see [docs/ai-architecture.md](docs/ai-architecture.md), [docs/ml/model-and-dataset-study.md](docs/ml/model-and-dataset-study.md), [docs/ml/cic-unsw-dataset-audit.md](docs/ml/cic-unsw-dataset-audit.md), and [docs/analysis-api.md](docs/analysis-api.md).

---

## Dataset (`CIC-UNSW-NB15` Candidate)

- **Dataset:** **CIC-UNSW-NB15 Augmented Dataset** (Canadian Institute for Cybersecurity, UNB; <https://www.unb.ca/cic/datasets/cic-unsw-nb15.html>).
- **Contents:** `447,915` labelled bidirectional network flows (`80.000%` Benign / `20.000%` Attack across 9 attack families: `Analysis`, `Backdoor`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`) with `76` numeric flow features.
- **Files & disk space:**
  - Downloaded archive `cic-unsw-nb15-v1.zip`: `45,875,625` bytes (**`43.75 MiB`**) from [GitHub Release `dataset-cic-unsw-nb15-v1`](https://github.com/putbullet/witness/releases/tag/dataset-cic-unsw-nb15-v1)
  - Extracted raw files (`197,143,481` bytes / **`188.01 MiB`** total; require at least **1 GiB** free disk space for setup):
    - `dataset/CIC-UNSW-NB15/raw/Data.csv` (`196,247,534` bytes) — `76` numeric CICFlowMeter features
    - `dataset/CIC-UNSW-NB15/raw/Label.csv` (`895,836` bytes) — aligned integer labels (`0`–`9`)
    - `dataset/CIC-UNSW-NB15/raw/Readme.txt` (`111` bytes) — integer-to-class mapping
- **Setup & checksum verification:**
  ```bash
  python scripts/setup_dataset.py
  python scripts/setup_dataset.py --verify-only
  ```
- **License & Git policy:** UNB CIC permits redistribution/mirroring with required citations (Mohammadian et al., PST 2024; Moustafa & Slay, MilCIS 2015). Raw CSVs remain excluded from Git via `.gitignore`; see [dataset/README.md](dataset/README.md) for full checksums, directory layout, and fallback sources.

---

## Repository Structure

```text
witness/
├── frontend/                 # React application and Nginx image
├── backend/                  # Spring Boot modular monolith
├── engine/                   # FastAPI engine, ML services, training scaffold, tests
├── database/migrations/      # Flyway migrations (V1–V12)
├── dataset/                  # Dataset documentation, SHA-256 manifests, local raw/ (ignored)
├── scripts/                  # Team setup scripts (setup_dataset.py)
├── infrastructure/nginx/     # Reverse proxy configuration
├── docs/                     # Architecture, database, infrastructure, API, and ML studies
├── compose.yml
├── .env.example
├── CONTRIBUTING.md
└── README.md
```

---

## Developer Setup

Detection endpoints and the current integration blockers are documented in the
[WIT-43 API contracts](docs/api/README.md).

1. **Clone and prepare environment:**
   ```bash
   git clone https://github.com/putbullet/witness.git
   cd witness

   cp .env.example .env
   # Set POSTGRES_PASSWORD and generate WITNESS_ENGINE_INTERNAL_TOKEN in .env
   ```
2. **Download and verify the local dataset (Python 3.12+):**
   ```bash
   python scripts/setup_dataset.py
   ```
3. **Start the four-container stack:**
   ```bash
   docker compose up -d --build
   docker compose ps
   ```
4. **Run component tests locally:**
   - Engine: `cd engine && python -m pip install -r requirements-lock.txt && python -m unittest discover -s tests -v`
   - Backend (Docker required for Testcontainers): `cd backend && ./mvnw -B -ntp clean verify`
   - Frontend: `cd frontend && npm ci && npm test && npm run lint && npm run build`

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for branching, commit formatting (`WIT-<number> <prefix>: <description>`), and Pull Request conventions.

---

## Academic Context

WITNESS is an academic engineering project at the Faculty of Sciences and Technology of Marrakech (FST Guéliz), Cadi Ayyad University, Morocco.
