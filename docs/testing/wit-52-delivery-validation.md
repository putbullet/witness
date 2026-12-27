# WIT-52 delivery validation

## Release candidate

| Item | Value |
| --- | --- |
| Source | [`56fee0d`](https://github.com/putbullet/witness/commit/56fee0dda8c278f2c7629096edc18a1f6c111aa2) on `main` |
| Model | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` |
| Manifest SHA-256 | `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` |
| Demo input | [Synthetic reference capture](../../engine/tests/fixtures/witness_v1_2_reference.pcap), 1,006 bytes |
| Required tooling | Git, Docker with Compose v2 or later, Python 3.10+, and `htpasswd` for the demo account |

## Reproduce on a clean environment

Create a fresh checkout of the candidate revision.

```sh
git clone https://github.com/putbullet/witness.git witness-wit52
cd witness-wit52
git switch --detach 56fee0dda8c278f2c7629096edc18a1f6c111aa2
cp .env.example .env
```

Follow the [developer setup](../../README.md#developer-setup). Supply a fresh PostgreSQL
password and a separate engine token in the ignored local `.env`. Keep the local
database name and user at their template defaults for the commands below. Set
the three model approval values from the registration script's dry run and
compare the manifest SHA-256 with the release candidate table.
Keep the checkout readable with normal source-file permissions. The engine's
non-root process needs read access to the files copied into its image and to
the model directory mounted at `/models`.

On a Docker host that already runs WITNESS, give the rehearsal its own
`COMPOSE_PROJECT_NAME` and free `FRONTEND_PORT` in `.env`. The base Compose
file gives the volumes explicit names. Use a local override to namespace each
volume for this run. From the checkout root, in a shell dedicated to the rehearsal:

```sh
rehearsal_dir=$(mktemp -d)
cat > "$rehearsal_dir/volumes.yml" <<'YAML'
volumes:
  witness-captures:
    name: "${COMPOSE_PROJECT_NAME:?Set a unique rehearsal name}-captures"
  witness-results:
    name: "${COMPOSE_PROJECT_NAME:?Set a unique rehearsal name}-results"
  witness-postgres-data:
    name: "${COMPOSE_PROJECT_NAME:?Set a unique rehearsal name}-postgres"
YAML
export COMPOSE_FILE="compose.yml:$rehearsal_dir/volumes.yml"
```

Ensure the selected project and volumes are new, then boot the stack and
register the evaluated model after Flyway has run.

```sh
model_dir=engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0
docker compose config --quiet
docker compose up -d --build --wait
docker compose ps
docker compose exec -T db psql -U witness -d witness -Atc \
  'SELECT version FROM flyway_schema_history WHERE success ORDER BY installed_rank'
python3 scripts/register_model.py --version-dir "$model_dir" --apply-docker
docker compose exec -T engine python -c 'import json, urllib.request; h=json.load(urllib.request.urlopen("http://127.0.0.1:8000/health")); print(h["model_ready"], h["analysis_pipeline_ready"], h["model_version"])'
```

Compare Flyway output with the candidate's migrations. Check that all four
services are healthy and that both engine readiness flags are true. Follow the
[demo walkthrough](../delivery.md#demo-walkthrough) through the loopback
frontend. Expect two predictions and one row in the suspicious CSV. To verify
durability, run `docker compose down`, then `docker compose up -d --wait`
with the same project and volume settings. Sign in again and reopen the
completed analysis and its export.

For the provider-neutral deployment configuration, supply provisioned database
roles and credentials privately and run
`docker compose -f compose.yml -f compose.production.yml config --quiet`.
See [delivery configuration](../infrastructure.md#delivery-checks) and the
[database-role and HTTPS requirements](../database-role-transition.md).

## Observed results

On 27 December 2026, Docker Engine 29.10.1 on Linux arm64 and Docker Compose
5.8.1 ran this candidate from its tracked files with a separate project, fresh
named volumes and a loopback frontend. [CI on the candidate revision](https://github.com/putbullet/witness/actions/runs/52142645725)
also passed.

| Check | Result |
| --- | --- |
| Startup and database | Compose waited for all four services to become healthy. Flyway applied V1 through V14. Model registration ran after migrations and produced one active evaluated version. |
| Engine | The model directory was configured as a read-only mount. The manifest digest matched the delivery record. The engine reported the expected version with `model_ready=true` and `analysis_pipeline_ready=true`. |
| Configuration and network | Compose rejected a missing PostgreSQL password or engine token. The successful run supplied separate generated values through a private, untracked environment file. The Nginx port was bound to loopback. Docker reported no host-port bindings for PostgreSQL, Spring Boot, or FastAPI. Nginx health and the login bundle were reachable. Actuator and disabled API documentation were unavailable through Nginx. |
| Analyst demo | HTTP requests through Nginx exercised CSRF and login, capture upload, asynchronous validation, packet preview, and the analysis history. The completed job stored two observations, one normal and one suspicious. The CSV's single suspicious row matched the filtered result. |
| Admin smoke check | The new job appeared in administrator history. The account export matched one total and one active USER with zero inactive accounts. The administrator could see job status and received 403 from the owner's predictions endpoint. |
| Durability | After `down` and another `up -d --wait` with the same volumes, all services were healthy. A fresh login retrieved the same completed results and identical filtered CSV. |

The first scratch export inherited permissions that prevented the engine's
non-root user from reading its Python source. The successful rehearsal used
normal readable source permissions and newly created volumes.

The production overlay passed configuration validation with separate database
credentials and Secure session cookies. Live verification covered the
base Compose profile on local HTTP. Production database grants, the HTTPS
proxy, and the optional provisioned XAI walkthrough were outside this run.
