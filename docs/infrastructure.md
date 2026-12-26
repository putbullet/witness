# WITNESS Development Infrastructure

## Start the stack

For a working classification demo on a fresh database, follow the [model setup and registration sequence](../README.md#developer-setup). The commands below start the services.

```bash
git clone https://github.com/putbullet/witness.git
cd witness
test -e .env || cp .env.example .env
# Set a local database password and generate WITNESS_ENGINE_INTERNAL_TOKEN in .env
docker compose up -d --build
docker compose ps
```

`.env.example` is the safe, shared template committed to Git. `.env` contains
machine-local settings and credentials, is ignored by Git, and must not be
committed. The database image reads `POSTGRES_PASSWORD` only when it initializes
an empty volume; changing `.env` later does not rotate an existing database
password. Keep the local value consistent with that database.

## Services and network

| Service | Image | Internal port | Host access |
| --- | --- | ---: | --- |
| `frontend` | `nginx:1.30.0-alpine3.23` (`frontend/Dockerfile`) | 80 | `127.0.0.1:${FRONTEND_PORT:-3000}:80` |
| `backend` | Spring Boot, Java 21 | 8080 | Not published |
| `engine` | FastAPI, Python 3.12.16 | 8000 | Not published |
| `db` | `postgres:16.16-bookworm` | 5432 | Not published |

Compose provides one private default bridge network. Services use the DNS names
`backend`, `engine`, and `db`. Nginx proxies `/api/` to Spring Boot and supports
future SSE routes with buffering disabled. Actuator endpoints are not proxied.
Spring calls FastAPI over the private Compose network for validation and
preview; the engine port is not published to the host. The frontend image
copies in `infrastructure/nginx/default.conf` and the built React application;
it does not mount repository files at runtime. All three Dockerfiles build from the repository root so the engine can also package the shared XAI schema.
The root `.dockerignore` excludes local environment files and key material.
Dockerfile `EXPOSE` declarations do not publish host ports.

The table applies to `compose.yml` alone and with `compose.production.yml`.
The opt-in local `compose.docs.yml` overlay enables backend API documentation
and adds `127.0.0.1:${ENGINE_DOCS_PORT:-8000}:8000` for the engine. This
publishes the entire engine listener. Keep the overlay out of delivery and
leave `WITNESS_API_DOCS_ENABLED=false`. Review any machine-specific overrides
separately.

## Environment variables

Base Compose requires nonempty `POSTGRES_DB`, `POSTGRES_USER`,
`POSTGRES_PASSWORD` and `WITNESS_ENGINE_INTERNAL_TOKEN`. The template
intentionally leaves both secrets blank. Use separate, randomly generated
values. Keep secrets out of build arguments and all `VITE_*` variables,
which are public browser configuration. The frontend defaults to
`VITE_API_BASE_URL=/api`.

| Variable | Purpose |
| --- | --- |
| `COMPOSE_PROJECT_NAME` | Names the local Compose project; the shared template sets it to `witness`. |
| `FRONTEND_PORT` | Host port for Nginx; defaults to `3000`. |
| `POSTGRES_DB` | Database created by PostgreSQL and used in the backend JDBC URL. |
| `POSTGRES_USER` | Database user passed to PostgreSQL and Spring Boot. |
| `POSTGRES_PASSWORD` | Local development password passed to PostgreSQL and Spring Boot. |
| `WITNESS_UPLOAD_MAX_FILE_SIZE` | Maximum individual upload; defaults to `50MB` (50 MiB). |
| `WITNESS_UPLOAD_MAX_REQUEST_SIZE` | Maximum multipart request; defaults to `55MB` (55 MiB). |
| `WITNESS_ENGINE_INTERNAL_TOKEN` | Shared bearer credential for Spring-to-engine routes; generate a random value and keep it in ignored `.env`. |
| `WITNESS_SESSION_COOKIE_SECURE` | Defaults to false for local HTTP. The production overlay forces true. |
| `WITNESS_VALIDATION_ENABLED`, `WITNESS_MAX_CAPTURE_PACKETS` | Validation worker switch and engine packet limit. |
| `WITNESS_EXPORT_MAX_ROWS` | Export row limit. |
| `WITNESS_ANALYSIS_MAX_PENDING`, `WITNESS_ANALYSIS_MAX_RUNNING` | Queue and concurrency limits. |
| `WITNESS_ANALYSIS_DEADLINE_SECONDS`, `WITNESS_ANALYSIS_PREPARATION_TIMEOUT_SECONDS`, `WITNESS_ANALYSIS_CLASSIFICATION_TIMEOUT_SECONDS` | Analysis deadline and stage timeouts in seconds. |

Spring Boot applies the upload limits to both multipart parsing and the capture
streaming limit. Nginx allows `55m` in `infrastructure/nginx/default.conf` and
returns JSON for proxy-generated 413 responses. Keep the request limit at least
as large as the file limit and no larger than the Nginx limit. To change the
development values, update the two variables in `.env`; if the request limit
changes, update `client_max_body_size` to the same value. Compose passes the
file-size value to the frontend build as `VITE_CAPTURE_MAX_FILE_SIZE`; rebuild
the frontend after changing either value so its Nginx and client-side limits
match the backend. For local Vite development, set the same file-size value in
`frontend/.env.local`.

### Delivery checks

- Use `compose.yml` with `compose.production.yml` behind an HTTPS proxy
  that can reach the loopback frontend. The base PostgreSQL variables remain
  required for database initialization. Supply `WITNESS_RUNTIME_DB_USER` and
  `WITNESS_RUNTIME_DB_PASSWORD` for Spring, plus `WITNESS_MIGRATION_DB_USER`
  and `WITNESS_MIGRATION_DB_PASSWORD` for Flyway. The overlay does not create
  roles or grant privileges. Verify the [role transition plan](database-role-transition.md)
  before delivery.
- Compose can start without an approved model. For inference, verify the
  [registered model](../README.md#developer-setup) and read-only mount from
  `WITNESS_MODEL_HOST_DIR` to `/models`. Supply `WITNESS_MODEL_MANIFEST_PATH`,
  `WITNESS_EXPECTED_MODEL_VERSION` and `WITNESS_EXPECTED_MANIFEST_SHA256` together.
  For explanations, verify the approved `WITNESS_EXPLANATION_PROFILES_PATH`
  and `WITNESS_EXPLANATION_PROFILES_SHA256` in both services. Check engine
  access to `WITNESS_EXPLANATION_CATALOG_PATH`, the matching
  `WITNESS_EXPLANATION_PIPELINE_REVISION`, and the LIME reference specified by
  `WITNESS_LIME_REFERENCE_PATH` and `WITNESS_LIME_REFERENCE_ID` where used.
- With required inputs supplied privately, validate without printing resolved
  secrets or starting services. These checks verify Compose configuration only.

```bash
docker compose -f compose.yml config --quiet
docker compose -f compose.yml -f compose.production.yml config --quiet
```

## Persistent volumes

Docker manages these volumes outside the Git repository. Their explicit names
are kept stable to reuse existing local data.

| Volume | Mount path | Backend | Engine | Database |
| --- | --- | --- | --- | --- |
| `witness-captures` | `/data/captures` | Read/write | Read-only | — |
| `witness-results` | `/data/results` | Read-only | Read/write | — |
| `witness-postgres-data` | `/var/lib/postgresql/data` | — | — | Read/write |

Backend and engine run as UID/GID `10001:10001`; the image directories initialize
fresh application volumes with compatible ownership. Docker read-only mounts
enforce the cross-service write boundaries. Spring writes the capture volume;
the engine reads it during validation, preview and flow extraction.

## Common commands

```bash
docker compose up -d
docker compose stop
docker compose down
docker compose logs -f
docker compose ps
docker compose build
```

`stop` halts containers but keeps them and their volumes. `down` removes
containers and the project network but keeps the named volumes. **`docker
compose down -v` deletes the persistent capture, results, and database volumes.**

## Health checks and tests

- `db`: `pg_isready` checks the configured database.
- `engine`: `/health` checks pinned package versions and storage access. Inspect
  `model_ready` and `analysis_pipeline_ready` in its JSON response before submitting the demo analysis.
- `backend`: Actuator health checks Spring Boot and its database connection.
- `frontend`: Nginx's local `/nginx-health` response.

Startup waits for healthy `db` and `engine` before starting `backend`, then for
a healthy backend before starting `frontend`.

Run backend tests separately from the Docker image build:

```bash
cd backend
./mvnw -B -ntp clean verify
```

Check engine dependencies and its health endpoint with:

```bash
docker compose exec engine python -m pip check
docker compose run --rm --no-deps -v ./engine/tests:/tmp/tests:ro,Z engine \
  python -m unittest discover -s /tmp/tests -v
```

## Version baseline

- Backend: Spring Boot 4.2.0, Spring Modulith 2.2.0, Java 21, Maven 3.9.16.
- Engine: Python 3.12.16; FastAPI 0.165.1; Uvicorn 0.55.0; CICFlowMeter
  0.5.0; CatBoost 1.2.10; SHAP 0.54.1; Pandas 2.2.3; NumPy 2.3.4;
  scikit-learn 1.9.1; Pydantic 2.12.5; Scapy 2.6.1.
- Database and frontend: PostgreSQL 16.16 and Nginx 1.30.0.

Python direct pins are in `engine/requirements.txt`;
`engine/requirements-lock.txt` contains the verified resolved set. CICFlowMeter
output compatibility with the eventual model training schema remains pending.
No model, extractor pipeline, prediction, or SHAP implementation is included.
