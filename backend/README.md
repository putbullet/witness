# WITNESS Backend

The backend targets Java 21 with Spring Boot 4.2.0 and Spring Modulith 2.2.0.
The Maven Wrapper is pinned to 3.9.16.

Run the existing backend tests from this directory:

```bash
./mvnw -B -ntp clean verify
```

Compose sets `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, and
`SPRING_DATASOURCE_PASSWORD` from the root PostgreSQL variables. The internal
engine URL is `http://engine:8000`.

Flyway reads SQL files from the repository's single migration source,
`database/migrations/`, packaged at `classpath:db/migration`. Six migrations
create the 11 persistence tables and the model evaluation metrics view. Hibernate
uses `ddl-auto=validate`, and Open EntityManager in View is disabled.

Run `./mvnw -B -ntp clean verify` from this directory to build the backend and
run its PostgreSQL Testcontainers persistence tests. Docker must be available
for those tests. See [../docs/database.md](../docs/database.md) for the schema,
module mapping, migration workflow, and JavaDoc instructions.

The backend health endpoint is `/actuator/health` and is internal to the
Compose network. See [../docs/infrastructure.md](../docs/infrastructure.md)
for startup and troubleshooting instructions.
