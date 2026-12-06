# WITNESS Infrastructure

## Architecture

Docker Compose runs four services on the private `witness-network` bridge:

| Service | Image or build | Container port | Host port |
| --- | --- | ---: | ---: |
| `frontend` | Nginx `1.30.0-alpine3.23` placeholder | 80 | 3000 |
| `backend` | Spring Boot, Java 21 | 8080 | Not published |
| `engine` | FastAPI, Python 3.12 | 8000 | Not published |
| `db` | PostgreSQL `16.16-bookworm` | 5432 | Not published |

The browser reaches Nginx at `http://localhost:3000`. Nginx proxies `/api/` to
the backend and configures unbuffered, long-timeout HTTP/1.1 proxying for future
SSE event and stream routes. It does not expose Actuator endpoints. The backend
owns business logic, authentication, database access and analysis orchestration.
It calls `engine:8000` over internal HTTP and connects to `db:5432` over JDBC.
The engine is an AI processing service only and has no database credentials.

## Persistent volumes and access

All volumes are Docker-managed outside the Git repository. Backend and engine
use UID/GID `10001:10001` so newly created data volumes have compatible ownership.

| Volume | Mount path | Backend | Engine | PostgreSQL |
| --- | --- | --- | --- | --- |
| `witness-captures` | `/data/captures` | Read/write | Read-only | — |
| `witness-results` | `/data/results` | Read-only | Read/write | — |
| `witness-postgres-data` | `/var/lib/postgresql/data` | — | — | Read/write |

The backend is the only application that writes captures. The engine is the only
application that writes results. PostgreSQL alone writes its physical database
volume. The volume permissions are enforced by Docker read-only mounts as well
as the shared non-root UID/GID.

## Verified versions and images

| Component | Selected version |
| --- | --- |
| Docker Engine | 29.8.2, verified locally; 29.x recommended |
| Docker Compose plugin | 5.6.0, verified locally |
| Spring Boot | 4.2.0, retained from the existing backend; supports Java 21 |
| Java | Eclipse Temurin 21 |
| Spring Modulith | 2.2.0; compatible with Spring Boot 4.2.x |
| Maven Wrapper and build image | 3.9.16, Eclipse Temurin 21 |
| FastAPI | 0.165.1 |
| Uvicorn | 0.55.0 |
| Python base | `python:3.12.16-slim-bookworm` |
| CICFlowMeter candidate | PyPI `cicflowmeter` 0.5.0 |
| CatBoost | 1.2.10 |
| SHAP | 0.54.1 |
| Pandas / NumPy | 2.2.3 / 2.3.4 |
| Scikit-learn / Pydantic / Scapy | 1.9.1 / 2.12.5 / 2.6.1 |
| Nginx | `nginx:1.30.0-alpine3.23` |
| PostgreSQL | `postgres:16.16-bookworm` |
| Backend runtime | `eclipse-temurin:21.0.13.1_2-jre-jammy` |

The backend POM keeps Spring Boot's dependency management and imports the Spring
Modulith BOM. Modulith 2.1.3 is for the Boot 4.1 line, so 2.2.0 is selected for
the retained Boot 4.2.0. Maven dependency resolution and Python installation
must be validated by the builds before these versions are considered tested.

`engine/requirements.txt` pins direct dependencies. The generated
`engine/requirements-lock.txt` pins their resolved dependency set; the engine
image runs `pip check` and import smoke checks during its build.

## AI and model status

The FastAPI service currently provides only `/health`, runtime dependency checks,
and storage-path checks. It reports `model_ready: false` and
`analysis_pipeline_ready: false`. No model, prediction, feature extraction or
SHAP output is implemented.

`cicflowmeter==0.5.0` is a verified PyPI release for Python 3.12, but the package
maintainer describes it as not actively maintained. Its output has not been
compared with the model training feature schema. The final extractor choice and
compatibility with training data remain pending; do not treat the current
candidate as validated for inference.

## Environment variables

Copy `.env.example` to `.env` before starting. The example contains local-only
development credentials and is safe to commit; `.env` is ignored by Git.

| Variable | Default | Used by |
| --- | --- | --- |
| `POSTGRES_DB` | `witness` | PostgreSQL and backend JDBC URL |
| `POSTGRES_USER` | `witness` | PostgreSQL and backend JDBC credentials |
| `POSTGRES_PASSWORD` | `witness_dev_password` | PostgreSQL and backend JDBC credentials |
| `DB_URL` | `jdbc:postgresql://localhost:5432/witness` | Spring Boot, overridden by Compose |
| `DB_USERNAME` | `witness` | Spring Boot, overridden by Compose |
| `DB_PASSWORD` | `witness_dev_password` | Spring Boot, overridden by Compose |
| `ENGINE_BASE_URL` | `http://localhost:8000` | Spring Boot, set to `http://engine:8000` in Compose |
| `CAPTURE_STORAGE_PATH` | `/data/captures` | Backend and engine |
| `RESULTS_STORAGE_PATH` | `/data/results` | Backend and engine |

The host port is intentionally fixed at `3000`; database, backend and engine
ports are not published.

## Run and inspect

From the repository root:

```bash
cp .env.example .env
docker compose config -q
docker compose build --pull
docker compose up -d
docker compose ps
docker compose logs --tail=100
```

Open <http://localhost:3000>. Stop containers without deleting persistent data:

```bash
docker compose down
```

`docker compose down -v` removes persistent volumes and is not a routine
shutdown command.

## Healthchecks

- `frontend`: Nginx's local `/nginx-health` response.
- `backend`: `curl` against `/actuator/health`; the runtime image installs curl.
- `engine`: Python's standard library calls `/health`; the endpoint verifies
  direct dependency versions and capture/results volume access.
- `db`: `pg_isready` with the configured database and username.

Compose waits for healthy `db` and `engine` before starting `backend`, then for a
healthy backend before starting `frontend`.

## Migrations

`database/migrations/` is the only migration source directory. Maven packages its
SQL files at `classpath:db/migration`, where Flyway reads them. The directory is
currently empty; no application schema is invented here. Hibernate schema
handling is set to `validate`.

## Troubleshooting

```bash
docker compose ps
docker compose logs --tail=100 db backend engine frontend
docker compose exec backend curl -fsS http://127.0.0.1:8080/actuator/health
docker compose exec engine python -c "from urllib.request import urlopen; print(urlopen('http://127.0.0.1:8000/health').read().decode())"
docker network inspect witness-network
docker volume inspect witness-captures witness-results witness-postgres-data
```

If host port 3000 is busy, stop the conflicting process before starting WITNESS.
If the backend is unhealthy, check the PostgreSQL health and datasource values.
If the engine is unhealthy, inspect its health payload for package-version or
volume permission failures. Never remove the named volumes to troubleshoot a
startup problem unless their data is intentionally being discarded.
