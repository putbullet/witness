FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS build

WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
COPY docs/api/xai/v1/schemas.json /docs/api/xai/v1/schemas.json

ARG VITE_API_BASE_URL=/api
ARG VITE_CAPTURE_MAX_FILE_SIZE=50MB
RUN VITE_API_BASE_URL="$VITE_API_BASE_URL" \
    VITE_CAPTURE_MAX_FILE_SIZE="$VITE_CAPTURE_MAX_FILE_SIZE" \
    npm run build

FROM nginx:1.30.0-alpine3.23@sha256:0272e4604ed93c1792f03695a033a6e8546840f86e0de20a884bb17d2c924883

COPY infrastructure/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist/ /usr/share/nginx/html/

EXPOSE 80
