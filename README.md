# 🛡️ WITNESS — Explainable AI Network Intrusion Detection System

![Status](https://img.shields.io/badge/status-under%20development-yellow)
![Methodology](https://img.shields.io/badge/methodology-Scrum-blue)
![Docker](https://img.shields.io/badge/deployment-Docker%20Compose-2496ED)

**WITNESS** is an Explainable Artificial Intelligence (XAI) based Network Intrusion Detection System (NIDS) designed to analyze network traffic captures (`PCAP`/`PCAPNG`), classify potentially malicious activity, and provide interpretable explanations for every prediction.

---

## 📑 Table of Contents

1. [Project Overview](#-project-overview)
2. [Architecture](#-architecture)
3. [Technology Stack](#-technology-stack)
4. [Main Features](#-main-features)
5. [Repository Structure](#-repository-structure)
6. [Development](#-development)
7. [Project Status](#-project-status)
8. [Academic Context](#-academic-context)

---

## 🎯 Project Overview

Traditional rule-based intrusion detection relies on predefined signatures and may miss novel or modified attack patterns. **WITNESS** leverages Machine Learning and Explainable AI to inspect captured network traffic and explain the underlying flow features driving each detection.

### Core pipeline

| Component | Role |
|---|---|
| 🌊 **CICFlowMeter** | Extraction of network flow features (`CSV`) from `PCAP`/`PCAPNG` captures |
| ⚙️ **Preprocessing** | Cleaning, normalization, and feature preparation for inference |
| 🌲 **CatBoost** | Machine Learning classification of network flows |
| 🔍 **SHAP** | Explainable AI attribution for model predictions |

> 💡 **Objective:** not only to detect suspicious network activity, but also to help users understand **why** a flow was classified as potentially malicious.

---

## 🏗️ Architecture

The system runs as a **Docker Compose** stack with **4 containers** and **3 persistent volumes**. Only `witness-frontend` is exposed to users via the browser (`HTTP/HTTPS`); `witness-backend`, `witness-engine`, and `witness-db` remain internal to the Docker Compose network.

```mermaid
flowchart TD
    User(["User - Browser HTTP/HTTPS"]) -->|HTTP/HTTPS| FE

    subgraph DC["Docker Compose"]
        FE["witness-frontend - React + TypeScript + Nginx"]
        BE["witness-backend - Java 21 + Spring Boot Modular Monolith"]
        ENG["witness-engine - Python + FastAPI AI Pipeline"]
        DB[("witness-db - PostgreSQL")]

        V_CAP[("witness-captures: /data/captures")]
        V_RES[("witness-results: /data/results")]
        V_PG[("witness-postgres-data: /var/lib/postgresql/data")]

        FE -->|"REST API (upload, tracking)"| BE
        BE -->|"SSE (real-time result updates)"| FE

        BE <-->|"JDBC"| DB
        BE <-->|"Internal HTTP REST (launch / track analysis)"| ENG

        BE <-->|"RW"| V_CAP
        ENG -->|"RO"| V_CAP

        BE <-->|"RW"| V_RES
        ENG <-->|"RW"| V_RES

        DB <--> V_PG
    end
```

### Containers

| Container | Technology | Exposure | Role & Responsibilities |
|---|---|---|---|
| `witness-frontend` | React + TypeScript + Nginx | Exposed (`HTTP/HTTPS`) | Web interface, `PCAP`/`PCAPNG` upload, and results visualization via `REST API` and `SSE` |
| `witness-backend` | Java 21 + Spring Boot | Internal | Modular monolith (`Identity`, `Capture`, `Analysis`, `Integration`, `Explanation`, `Reporting`) with `Spring Events`, `Async Worker + Thread Pool`, `SSE`, `JDBC` database access, and internal `HTTP REST` calls to the AI engine |
| `witness-engine` | Python + FastAPI | Internal | AI analysis pipeline: `CICFlowMeter → Preprocessing → CatBoost → SHAP` |
| `witness-db` | PostgreSQL | Internal | Persistent business data storage |

### Persistent Volumes

| Volume | Mount Path | Access | Role |
|---|---|---|---|
| `witness-captures` | `/data/captures` | `witness-backend` (`RW`), `witness-engine` (`RO`) | Stores uploaded network captures (`PCAP`/`PCAPNG`) |
| `witness-results` | `/data/results` | `witness-backend` (`RW`), `witness-engine` (`RW`) | Stores analysis results (predictions + SHAP explanations) |
| `witness-postgres-data` | `/var/lib/postgresql/data` | `witness-db` (only) | Stores persistent PostgreSQL data |

### End-to-End Data Flow

```text
Network Captures (PCAP/PCAPNG) → Features CSV (CICFlowMeter traffic features) → Analysis Results (CatBoost predictions + SHAP explanations)
```

---

## 🧰 Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| 🖥️ Frontend (`witness-frontend`) | React + TypeScript + Nginx | Web UI, capture upload, and real-time visualization (`REST` + `SSE`) |
| ⚙️ Backend (`witness-backend`) | Java 21 + Spring Boot | Modular monolith for business logic, async orchestration, and reporting |
| 🧠 AI Engine (`witness-engine`) | Python + FastAPI | Internal HTTP API running the ML/XAI inference pipeline |
| 🌊 Flow Extraction | CICFlowMeter | Network flow feature extraction from `PCAP`/`PCAPNG` files |
| 🌲 ML Classifier | CatBoost | Network traffic classification |
| 🔍 Explainability | SHAP | Interpretable feature attributions for predictions |
| 🗄️ Database (`witness-db`) | PostgreSQL | Persistent storage of business and analysis data |
| 🐳 Deployment | Docker / Docker Compose | Multi-container orchestration and volume management |

---

## ✨ Main Features

Planned and in-progress capabilities include:

- [ ] `PCAP`/`PCAPNG` capture upload and management
- [ ] Automated flow extraction (`CICFlowMeter`) and feature preprocessing
- [ ] Asynchronous analysis orchestration between `witness-backend` and `witness-engine`
- [ ] Machine Learning-based traffic classification (`CatBoost`)
- [ ] Explainable predictions using `SHAP`
- [ ] Real-time analysis progress and result updates via `SSE`
- [ ] Centralized visualization and reporting in the React dashboard

---

## 📁 Repository Structure

```text
witness/
├── frontend/               # witness-frontend (React + TypeScript + Nginx)
├── backend/                # witness-backend (Spring Boot modular monolith)
├── ml-service/             # witness-engine (Python + FastAPI AI pipeline)
├── infrastructure/         # Docker Compose and environment configuration
├── docs/                   # Development conventions and Docker documentation
├── .gitignore
├── CONTRIBUTING.md
└── README.md
```

> 📖 See [docs/docker.md](docs/docker.md) for the Docker Compose ports, volumes, and local startup instructions.

---

## 👥 Development

The project is developed collaboratively by a **four-member team** following the **Scrum** methodology.

### Development practices

- 🗓️ Sprint-based planning and task tracking (`WIT-*` Jira issues)
- 🌿 Git feature branches off `develop`
- 📝 Conventional commit messages including `WIT-*` task identifiers
- 🔀 Pull Requests targeting `develop` with peer code reviews
- ✅ Shared Definition of Ready (DoR) and Definition of Done (DoD)

> 📖 See [CONTRIBUTING.md](CONTRIBUTING.md) for Git conventions and [docs/development-conventions.md](docs/development-conventions.md) for DoR/DoD proposals.

---

## 🚧 Project Status

| | |
|---|---|
| **Status** | 🚧 Under active development |

The overall architecture is established, and core infrastructure and service foundations are being progressively built across sprints.

---

## 🎓 Academic Context

Developed as part of an academic engineering project at the **Faculty of Sciences and Technology of Marrakech (FST Guéliz), Cadi Ayyad University, Morocco**.

**Team:** WITNESS
