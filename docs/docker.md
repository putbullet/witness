# Docker environment

The canonical Compose file is `compose.yml` in the repository root. See
[docs/infrastructure.md](infrastructure.md) for the complete architecture,
version baseline, health checks, and troubleshooting reference.

## Start

```bash
cp .env.example .env
docker compose up --build -d
```

Never commit `.env`. Only `.env.example` is versioned.

## Services and ports

| Service  | Role                 | Port                 |
|----------|----------------------|----------------------|
| frontend | Nginx placeholder    | 3000 (host) -> 80    |
| backend  | Spring Boot API      | 8080 (internal only) |
| engine   | FastAPI AI service   | 8000 (internal only) |
| db       | PostgreSQL 16.16     | 5432 (internal only) |

## Volumes

| Volume                | Role                              |
|-----------------------|-----------------------------------|
| witness-captures      | Network captures (PCAP files)     |
| witness-results       | Predictions, reports, exports     |
| witness-postgres-data | Persistent PostgreSQL data        |

## Stop the stack

```bash
docker compose down
```

`docker compose down -v` deletes the persistent database, capture, and result
volumes. It is not a routine shutdown command.
