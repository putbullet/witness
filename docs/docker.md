# Docker environment

## Start

```powershell
cd infrastructure
copy .env.example .env
docker compose up --build
```

Never commit `.env`. Only `.env.example` is versioned.

## Services and ports

| Service  | Role                 | Port                 |
|----------|----------------------|----------------------|
| frontend | React + Nginx        | 3000 (host) -> 80    |
| backend  | Spring Boot API      | 8080 (internal only) |
| engine   | FastAPI AI service   | 8000 (internal only) |
| db       | PostgreSQL 16.16     | 5432 (internal only) |

## Volumes

| Volume                | Role                              |
|-----------------------|-----------------------------------|
| witness-captures      | Network captures (PCAP files)     |
| witness-results       | Predictions, reports, exports     |
| witness-postgres-data | Persistent PostgreSQL data        |

## Reset everything

```powershell
docker compose down -v
```