# WITNESS — Explainable AI Network Intrusion Detection System

![Status](https://img.shields.io/badge/status-under%20development-yellow)
![Methodology](https://img.shields.io/badge/methodology-Scrum-blue)
![Docker](https://img.shields.io/badge/deployment-Docker%20Compose-2496ED)

WITNESS is an Explainable Artificial Intelligence (XAI) network intrusion detection system (NIDS). The project aims to analyze packet captures, classify network flows, and explain model predictions.

## Project overview

WITNESS is being developed as a four-service Docker Compose stack. The frontend is currently a static Nginx placeholder. The Spring Boot backend is the only service intended to own business logic, authentication, authorization, database access, and analysis orchestration. The FastAPI engine currently provides infrastructure health checks only; no extraction, prediction, or explanation pipeline is implemented.

```mermaid
flowchart LR
    Browser[Browser] -->|HTTP| Nginx[Nginx placeholder]
    Nginx -->|REST and future SSE| Backend[Spring Boot backend]
    Backend -->|Internal HTTP| Engine[FastAPI AI engine]
    Backend -->|JDBC| Database[(PostgreSQL)]
    Backend -->|Read/write| Captures[(Capture volume)]
    Engine -->|Read-only| Captures
    Engine -->|Read/write| Results[(Results volume)]
    Backend -->|Read-only| Results
```

Only Nginx is published to the host, at <http://localhost:3000>. PostgreSQL, Spring Boot, and FastAPI remain on Compose's private default bridge network.

## Technology stack

| Component | Technology | Current status |
|---|---|---|
| Frontend | Nginx; React + TypeScript planned | Static placeholder only |
| Backend | Java 21, Spring Boot 4.2.0, Spring Modulith 2.2.0 | Infrastructure foundation; no business endpoints yet |
| AI engine | Python 3.12, FastAPI | `/health` only |
| Flow extraction | CICFlowMeter 0.5.0 candidate | Compatibility with model training data pending |
| Classifier | CatBoost 1.2.10 | Planned; no trained model |
| Explanations | SHAP 0.54.1 | Planned; no explanation pipeline |
| Database | PostgreSQL 16.16, Flyway | Persistent database; 11 application tables and evaluation metrics view |
| Deployment | Docker Compose | Four services and three named volumes |

## Planned capabilities

- [ ] PCAP and PCAPNG upload and analysis
- [ ] Network flow extraction and feature preprocessing
- [ ] Machine learning classification
- [ ] SHAP explanations
- [ ] Results visualization and future SSE updates

## Repository structure

```text
witness/
├── frontend/                 # Nginx placeholder
├── backend/                  # Spring Boot modular monolith
├── engine/                   # FastAPI infrastructure foundation
├── database/migrations/      # Flyway migration source
├── infrastructure/nginx/     # Reverse proxy configuration
├── docs/
├── compose.yml
├── .env.example
├── CONTRIBUTING.md
└── README.md
```

## Development

The project is developed by a four-member Scrum team. Start the local infrastructure with:

```bash
git clone https://github.com/putbullet/witness.git
cd witness

cp .env.example .env
# Set a local development password in .env

docker compose up -d --build
docker compose ps
```

`.env.example` is the shared, safe template. `.env` contains local credentials and is ignored by Git. Changing `POSTGRES_PASSWORD` after the database volume has been initialized does not change the password stored in PostgreSQL.

`docker compose down -v` deletes the persistent volumes. See [docs/infrastructure.md](docs/infrastructure.md) for the full command reference, service health, and volume permissions. Follow [CONTRIBUTING.md](CONTRIBUTING.md) for branch, commit, and pull request conventions.

## Academic context

WITNESS is an academic engineering project at the Faculty of Sciences and Technology of Marrakech (FST Guéliz), Cadi Ayyad University, Morocco.
