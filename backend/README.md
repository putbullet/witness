# Backend Development

The backend targets Java 21 and uses Spring Boot 4.2.0, Spring Modulith 2.2.0,
and the Maven Wrapper pinned to Maven 3.9.16. Spring Boot 4.2.0 remains in place
from the existing backend initialization. Modulith 2.2.x is the compatible line
for Spring Boot 4.2.x.

Run the existing backend verification from this directory:

```bash
./mvnw -B -ntp verify
```

The current `BackendApplicationTests` uses the `init` profile, which disables
the database auto-configuration for that test. The normal application profile
uses PostgreSQL. IntelliJ should import `pom.xml` as a Maven project and use a
Java 21 JDK and the Maven Wrapper.

`.mvn/maven.config` selects the project Maven Central mirror in
`.mvn/settings.xml`. Run the wrapper from `backend/` so its relative settings
path resolves correctly.

## Database and runtime configuration

The Compose environment configures `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD`.
The local defaults are `jdbc:postgresql://localhost:5432/witness`, `witness`,
and `witness_dev_password`. Override them through the root `.env` file for local
development. Do not use these development values outside a local environment.

Hibernate uses `ddl-auto=validate`; Flyway migrations are loaded from the
repository's single source directory, `database/migrations/`, packaged into
`classpath:db/migration` by the Maven build. No schema migration is present yet.

For the full local stack, run `docker compose up --build -d` from the repository
root. The backend health endpoint is available internally at
`/actuator/health`; Nginx does not proxy management endpoints publicly.
