# WIT-26 — US26: Model Information and Version

## Summary

Implemented the admin-only model information endpoint (`GET /api/admin/models/current`) and the React administration page (`/admin/models`) so administrators can inspect the active PostgreSQL-registered model metadata alongside live FastAPI engine runtime health and version consistency.

## Backend Changes (`com.witness.backend.modelregistry`)

- **Endpoint:** `GET /api/admin/models/current` (`ModelInfoController`), restricted to `ROLE_ADMIN` under `/api/admin/**`.
- **Service (`ModelInfoService`):**
  - Reads the active `ModelVersion` and registered version history from `ModelVersionRepository`, plus persisted evaluation counts from `ModelEvaluationRepository`.
  - Probes the FastAPI engine `GET /health` endpoint with a 2-second timeout, explicitly handling HTTP `503` JSON bodies (`model_ready: false`) to distinguish `MODEL_NOT_LOADED` from `ENGINE_UNAVAILABLE` without leaking internal URLs or stack traces.
  - Compares the active PostgreSQL model version, loaded engine `model_version`, and optional configured expected version (`witness.model.expected-version` / `WITNESS_EXPECTED_MODEL_VERSION`) to classify `consistencyStatus` as `CONSISTENT`, `VERSION_MISMATCH`, `MODEL_NOT_LOADED`, `ENGINE_UNAVAILABLE`, or `NO_ACTIVE_MODEL`.
  - Extracts ordered `featureNames` and `featureCount`, artifact/preprocessing SHA-256 digests, extractor versions, training dataset metadata, and decision threshold.
- **Documentation & OpenAPI:**
  - Updated `backend/README.md` with `/api/admin/models/current`.
  - Updated `backend/src/test/java/com/witness/backend/ApiDocumentationIntegrationTests.java` with `/api/admin/models/current`.

## Frontend Changes

- Added `frontend/src/services/modelInfoService.js` (`getCurrentModelInfo`).
- Added `frontend/src/pages/AdminModelInfoPage.jsx` and `AdminModelInfoPage.css` displaying consistency status, registered PostgreSQL model card, live ML engine runtime card, expandable feature schema list, and registered version history table.
- Registered `/admin/models` in `frontend/src/App.jsx` and added navigation entries in `UserPageShell.jsx`, `AdminDashboard.jsx`, and `WorkspaceIcon.jsx`.

## Verification

- Backend unit & architecture tests (`ModuleStructureTests`, `ModelInfoServiceTests`): **6 passed, 0 failed** (`CONSISTENT`, `VERSION_MISMATCH`, HTTP `503` -> `MODEL_NOT_LOADED`, unreachable -> `ENGINE_UNAVAILABLE`, and `NO_ACTIVE_MODEL`).
- `ModelInfoIntegrationTests` (`@Testcontainers`): compiled cleanly via `mvnw test`; execution requires a running Docker daemon (verified in CI / Phase 11 Docker run).
- Frontend tests (`npm test`), ESLint (`npm run lint`), and production build (`npm run build`): verified clean.
