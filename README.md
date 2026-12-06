# WITNESS — Explainable AI Intrusion Detection System

![Status](https://img.shields.io/badge/status-under%20development-yellow)
![Methodology](https://img.shields.io/badge/methodology-Scrum-blue)
![Docker](https://img.shields.io/badge/deployment-Docker%20Compose-2496ED)

WITNESS is an Explainable Artificial Intelligence (XAI) network intrusion detection system (NIDS). It is being developed to analyze packet captures, classify network flows and explain model predictions.

---

## 📑 Table of Contents

1. [Project Overview](#-project-overview)
2. [Proposed Architecture](#-proposed-architecture)
3. [Technology Stack](#-technology-stack)
4. [Main Features](#-main-features)
5. [Repository Structure](#-repository-structure)
6. [Development](#-development)
7. [Project Status](#-project-status)
8. [Academic Context](#-academic-context)

---

## 🎯 Project Overview

Traditional signature-based intrusion detection systems rely on predefined rules and known attack patterns. While effective for detecting recognized threats, they may struggle with previously unseen or modified attack patterns.

**WITNESS** aims to identify potentially malicious network activity with Machine Learning and Explainable AI.

### Core components

| Component | Role |
|---|---|
| 🌊 **CICFlowMeter candidate** | Candidate extraction of network flow features from PCAP files; model-schema compatibility is pending |
| 🌲 **CatBoost** | Machine Learning classification of network flows |
| 🔍 **SHAP** | Explanation of Machine Learning predictions |

> 💡 **Objective:** not only to detect suspicious network activity, but also to help users understand **why** a flow was classified as potentially malicious.

---

## 🏗️ Proposed Architecture

The system uses a Spring Boot backend as the sole business and orchestration layer. A separate FastAPI service is reserved for future AI processing.

```mermaid
flowchart LR
    Browser[Browser] --> Nginx[Nginx placeholder]
    Nginx -->|REST and future SSE| Backend[Spring Boot backend]
    Backend -->|Internal HTTP| Engine[FastAPI AI engine]
    Backend -->|JDBC| Database[(PostgreSQL)]
    Backend --> Captures[(Capture volume)]
    Engine --> Captures
    Engine --> Results[(Results volume)]
    Backend --> Results
```

The frontend is currently a static Nginx placeholder. The AI engine currently exposes infrastructure health only; no capture extraction, model, prediction, or explanation pipeline is implemented.

> ⚠️ *This is the proposed architecture and may evolve during development.*

---

## 🧰 Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| 🖥️ Frontend | Nginx placeholder; React + TypeScript planned | Browser entry point and reverse proxy |
| ⚙️ Backend | Java 21, Spring Boot 4.2.0, Spring Modulith 2.2.0 | Business logic, authentication, persistence and orchestration |
| 🤖 AI engine | Python 3.12, FastAPI | Future AI processing only; health endpoint is implemented |
| 🌊 Flow extraction | CICFlowMeter candidate | Extractor and model-schema compatibility pending validation |
| 🌲 ML classifier | CatBoost | Planned flow classification |
| 🔍 Explainability | SHAP | Planned interpretation of model predictions |
| 🗄️ Database | PostgreSQL 16.16, Flyway | Persistent application data and migrations |
| 🐳 Deployment | Docker Compose | Local development infrastructure |

---

## ✨ Main Features

Planned capabilities include:

- [ ] PCAP file upload and analysis
- [ ] Network flow extraction and feature preprocessing
- [ ] Machine Learning-based traffic classification
- [ ] Explainable predictions using SHAP
- [ ] Centralized visualization of detection results
- [ ] Comparison of signature-based and ML-based detection results

---

## 📁 Repository Structure

The repository structure will evolve as the project develops.

```text
witness/
├── frontend/
├── backend/
├── engine/
├── database/migrations/
├── infrastructure/nginx/
├── docs/
├── compose.yml
├── .gitignore
├── CONTRIBUTING.md
└── README.md
```

---

## 👥 Development

The project is developed collaboratively by a **four-member team** following the **Scrum** methodology.

### Start the development infrastructure

```bash
cp .env.example .env
docker compose up --build -d
```

Open [http://localhost:3000](http://localhost:3000). See [docs/infrastructure.md](docs/infrastructure.md) for service details, healthchecks and troubleshooting.

### Development practices

- 🗓️ Sprint-based planning and task tracking
- 🌿 Git feature branches
- 📝 Conventional commit messages including task identifiers
- 🔀 Pull Requests and peer code reviews
- ✅ Shared Definition of Ready (DoR) and Definition of Done (DoD)

> 📖 See [CONTRIBUTING.md](CONTRIBUTING.md) for the team's development and Git conventions.

---

## 🚧 Project Status

| | |
|---|---|
| **Status** | 🚧 Under development |

The architecture, technology choices, and implementation details are progressively being finalized throughout the development sprints.

---

## 🎓 Academic Context

Developed as part of an academic engineering project at the **Faculty of Sciences and Technology of Marrakech (FST Guéliz), Cadi Ayyad University, Morocco**.

**Team:** WITNESS
