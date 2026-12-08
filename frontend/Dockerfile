FROM node:24-bookworm-slim AS build

WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./

ARG VITE_API_BASE_URL=/api
ARG VITE_CAPTURE_MAX_FILE_SIZE=50MB
RUN VITE_API_BASE_URL="$VITE_API_BASE_URL" \
    VITE_CAPTURE_MAX_FILE_SIZE="$VITE_CAPTURE_MAX_FILE_SIZE" \
    npm run build

FROM nginx:1.30.0-alpine3.23

COPY infrastructure/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist/ /usr/share/nginx/html/

EXPOSE 80
