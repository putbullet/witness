# 🧬 Genesis — Explainable AI Intrusion Detection System

![Status](https://img.shields.io/badge/status-under%20development-yellow)
![Methodology](https://img.shields.io/badge/methodology-Scrum-blue)
![Docker](https://img.shields.io/badge/deployment-Docker%20Compose-2496ED)

An Explainable Artificial Intelligence (XAI) based Network Intrusion Detection System (NIDS) designed to analyze network traffic, identify potentially malicious activity, and provide interpretable explanations for its predictions.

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

**Genesis** aims to complement traditional detection mechanisms with Machine Learning and Explainable AI.

### Core components

| Component | Role |
|---|---|
| 🛡️ **Suricata** | Signature-based network intrusion detection |
| 🌊 **CICFlowMeter** | Extraction of network flow features from PCAP files |
| 🌲 **CatBoost** | Machine Learning classification of network flows |
| 🔍 **SHAP** | Explanation of Machine Learning predictions |

> 💡 **Objective:** not only to detect suspicious network activity, but also to help users understand **why** a flow was classified as potentially malicious.

---

## 🏗️ Proposed Architecture

The system follows **two independent detection paths** that process the same PCAP input.

```mermaid
flowchart TD
    A[PCAP File] --> B[Backend API]

    B --> C[Suricata]
    B --> D[CICFlowMeter]

    C --> E[EVE JSON Alerts]
    D --> F[Flow Features CSV]

    F --> G[Preprocessing]
    G --> H[CatBoost Classifier]
    H --> I[Predictions]
    H --> J[SHAP Explanations]

    E --> K[Results Aggregation]
    I --> K
    J --> K

    K --> L[(PostgreSQL)]
    L --> M[React Dashboard]
```

| Path | Flow |
|---|---|
| **Signature-based** | PCAP → Suricata → EVE JSON alerts |
| **ML-based** | PCAP → CICFlowMeter → Preprocessing → CatBoost → Predictions + SHAP explanations |

Both paths are merged during **results aggregation**, stored in PostgreSQL, and displayed in the React dashboard.

> ⚠️ *This is the proposed architecture and may evolve during development.*

---

## 🧰 Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| 🖥️ Frontend | React | User interface and dashboard |
| ⚙️ Backend | *To be finalized* | API and processing orchestration |
| 🛡️ NIDS | Suricata | Signature-based detection |
| 🌊 Flow extraction | CICFlowMeter | Network flow feature extraction |
| 🌲 ML classifier | CatBoost | Traffic classification |
| 🔍 Explainability | SHAP | Interpretation of ML predictions |
| 🗄️ Database | PostgreSQL | Storage of analysis results |
| 🐳 Deployment | Docker / Docker Compose | Containerization and deployment |

---

## ✨ Main Features

Planned capabilities include:

- [ ] PCAP file upload and analysis
- [ ] Network traffic inspection using Suricata
- [ ] Network flow extraction and feature preprocessing
- [ ] Machine Learning-based traffic classification
- [ ] Explainable predictions using SHAP
- [ ] Centralized visualization of detection results
- [ ] Comparison of signature-based and ML-based detection results

---

## 📁 Repository Structure

The repository structure will evolve as the project develops.

```text
genesis-xai-ids/
├── frontend/
├── backend/
├── ml-service/
├── suricata/
├── docs/
├── docker-compose.yml
├── .gitignore
├── CONTRIBUTING.md
└── README.md
```

---

## 👥 Development

The project is developed collaboratively by a **four-member team** following the **Scrum** methodology.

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

**Team:** Genesis
