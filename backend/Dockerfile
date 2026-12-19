FROM maven:3.9.16-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build

WORKDIR /workspace/backend
COPY backend/pom.xml ./
COPY backend/src/ src/
COPY docs/api/xai/v1/schemas.json /workspace/docs/api/xai/v1/schemas.json
COPY database/migrations/ /workspace/database/migrations/
RUN mvn -B -ntp -DskipTests package

FROM eclipse-temurin:21.0.13.1_2-jre-jammy@sha256:c49679030e6d840bd2ec87f6f0fe4bef44f788db4b80128c2b09f71563aa1a7f

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 witness \
    && useradd --uid 10001 --gid witness --no-create-home --shell /usr/sbin/nologin witness \
    && mkdir -p /data/captures /data/results \
    && chown 10001:10001 /data/captures /data/results \
    && chmod 2770 /data/captures /data/results

WORKDIR /app
COPY --from=build --chown=10001:10001 /workspace/backend/target/witness-backend.jar ./witness-backend.jar

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/witness-backend.jar"]
