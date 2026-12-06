FROM maven:3.9.16-eclipse-temurin-21 AS build

WORKDIR /workspace
COPY backend/.mvn/ ./backend/.mvn/
COPY backend/mvnw ./backend/mvnw
COPY backend/pom.xml ./backend/pom.xml

WORKDIR /workspace/backend
RUN chmod +x ./mvnw && ./mvnw -B -ntp dependency:go-offline

WORKDIR /workspace
COPY backend/src/ ./backend/src/
COPY database/migrations/ ./database/migrations/

WORKDIR /workspace/backend
RUN ./mvnw -B -ntp clean verify

FROM eclipse-temurin:21.0.13.1_2-jre-jammy AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 witness \
    && useradd --system --uid 10001 --gid witness --home-dir /app --shell /usr/sbin/nologin witness \
    && mkdir -p /app /data/captures /data/results \
    && chown -R witness:witness /app /data/captures /data/results \
    && chmod 2770 /data/captures /data/results

WORKDIR /app
COPY --from=build --chown=witness:witness /workspace/backend/target/witness-backend.jar ./witness-backend.jar

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=45s --retries=6 \
    CMD curl --fail --silent http://127.0.0.1:8080/actuator/health || exit 1

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/witness-backend.jar"]
