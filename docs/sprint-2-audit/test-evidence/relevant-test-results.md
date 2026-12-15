# WITNESS Sprint 2 Audit — Test Evidence

**Audit date:** 2026-12-15  
**Branch:** `feature/sprint2-frontend-integration`  
**Application entry point:** `http://localhost:3000/login` (Docker Compose `frontend` Nginx reverse proxy -> `backend:8080` -> `engine:8000` / `db:5432`)

> **Confidentiality notice:** Passwords, `WITNESS_ENGINE_INTERNAL_TOKEN`, `SESSION` cookies, and CSRF token values were intentionally redacted and excluded from all recorded evidence.

---

## 1. Frontend Automated Verification (Post-Fix)

Executed inside `frontend/`:

### ESLint
```powershell
npm run lint
```
- **Exit code:** `0`
- **Result:** `eslint .` passed with 0 errors and 0 warnings.

### Vitest Unit & Component Tests
```powershell
npm test
```
- **Exit code:** `0`
- **Test files:** `12 passed (12)`
- **Tests:** `106 passed (106)`
- **Duration:** `15.92s` (Vitest `v5.1.2`, `jsdom`)
- **Suites executed:**
  - `src/components/CreateUserForm.test.jsx` (`4` tests)
  - `src/components/captures/CaptureImportForm.test.jsx` (`9` tests)
  - `src/components/LoginForm.test.jsx` (`6` tests)
  - `src/pages/AccountPage.test.jsx` (`7` tests)
  - `src/pages/AnalysisResultsPage.test.jsx` (`11` tests, including the added link assertion on unavailable/error state)
  - `src/pages/AnalysisHistoryPage.test.jsx` (`5` tests)
  - `src/components/captures/CaptureWorkspace.test.jsx` (`21` tests)
  - `src/services/analysisResultsService.test.js` (`21` tests)
  - `src/services/analysisService.test.js` (`5` tests)
  - `src/services/sessionService.test.js` (`4` tests)
  - `src/services/captureService.test.js` (`11` tests)
  - `src/components/ProtectedRoute.test.jsx` (`2` tests)

### Production Vite Build
```powershell
npm run build
```
- **Exit code:** `0`
- **Result:** `vite v8.4.1` transformed `123` modules and built `dist/index.html` (`0.49 kB`), `dist/assets/index-DhAslPtB.css` (`34.50 kB`), and `dist/assets/index-DZ87PHE7.js` (`322.84 kB`) in `245ms`.

---

## 2. Backend Automated Verification (`backend/`)

Executed in `backend/` (Spring Boot + PostgreSQL / Testcontainers integration suites; code untouched during audit):

```powershell
.\mvnw.cmd -B -ntp test
```
- **Exit code:** `0`
- **Result:** `Tests run: 123, Failures: 0, Errors: 0, Skipped: 0 — BUILD SUCCESS`
- **Coverage highlights:** Auth & CSRF lifecycle, RBAC (`ADMIN` / `USER`), owner isolation, PCAP/PCAPNG upload/validation/preview/metadata, analysis submission & polling, `503 MODEL_UNAVAILABLE` handling, results persistence & CSV export contract tests (controller/service tests use seeded test records or mocked internal engine responses where appropriate).

---

## 3. ML Engine Automated Verification (`engine/`)

Executed against the `witness-engine` container image (`backend`/`engine` code untouched during audit):

### Dependency integrity
```powershell
docker compose exec -T engine python -m pip check
```
- **Exit code:** `0`
- **Result:** `No broken requirements found.`

### Engine unit & pipeline integration tests
```powershell
docker compose run --rm --no-deps -w /home/witness -e PYTHONPATH=/tmp/repo/engine:/tmp/repo -v "${PWD}:/tmp/repo:ro" engine python -m unittest discover -s /tmp/repo/engine/tests -v
```
- **Exit code:** `0`
- **Result:** `Ran 82 tests in 10.531s — OK`
- **Important scope caveat:** Pipeline integration tests (`engine/tests/test_pipeline_integration.py`) use a **disposable test CatBoost artifact** and synthetic CSV fixtures (`engine/tests/fixtures/synthetic_flows_*.csv`). No approved `WIT-46` production model artifact is currently deployed in the runtime container.

---

## 4. Docker Compose Runtime Status

Verified via `docker compose ps`:

| Container | Image / Service | Status | Exposed Ports |
|---|---|---|---|
| `witness-frontend-1` | `witness-frontend` (`frontend`) | Up (healthy) | `0.0.0.0:3000->80/tcp` |
| `witness-backend-1` | `backend` | Up (healthy) | `8080/tcp` (internal) |
| `witness-engine-1` | `engine` | Up (healthy) | `8000/tcp` (internal) |
| `witness-db-1` | `postgres:16.16-bookworm` (`db`) | Up (healthy) | `5432/tcp` (internal) |

Flyway migrations `V1` through `V12` applied cleanly (`success = t`).

---

## 5. Live Chromium Browser Verification (Post-Fix)

Automated Chromium walkthrough executed via Playwright against `http://localhost:3000` (after rebuilding `witness-frontend-1` with CSS/JSX fixes):

- **Unhandled page errors (`pageerror`):** `0` (`page_errors: []`)
- **Unexpected React / JS console errors:** `0` (only standard browser network status logs corresponding to intentional negative/blocked HTTP responses: `401` on `/login` anonymous `/api/auth/me`, `503` on `POST /api/analyses`, `404` on `/api/analyses/11111111-1111-4111-8111-111111111111/results?page=0`).
- **Network requests observed:**
  - `GET /api/auth/me` (anonymous) -> `401` -> redirects to `/login`
  - `GET /api/auth/csrf` -> `200`
  - `POST /api/auth/login` -> `204`
  - `GET /api/auth/me` (authenticated) -> `200`
  - `GET /api/captures` -> `200`
  - `GET /api/captures/{id}/preview` -> `200` (displays 5 packets, `TCP: 3`, `UDP: 2`, `SHA-256`, `scapy-2.6.1`)
  - `POST /api/analyses` -> `503` (`MODEL_UNAVAILABLE` banner displayed clearly in UI)
  - `GET /api/analyses?page=0` -> `200` (Analysis History empty state displayed cleanly)
  - `GET /api/analyses/11111111-1111-4111-8111-111111111111/results?page=0` -> `404` (`No completed analysis results were found.` + history recovery link)
- **Additional live checks completed earlier on the same live backend & database:**
  - `ADMIN` login, reload session persistence, RBAC `/espace` -> `/admin` redirect, `ADMIN` account provisioning (`POST /api/admin/users` `201`), logout (`204`), post-logout access denial (`401`).
  - `USER` reload session persistence, RBAC `/admin` -> `/espace` redirect.
  - Non-PCAP rejection (`POST /api/captures` `400`).
  - Truncated PCAP upload (`POST /api/captures` `201`) -> async worker transition to `Rejected` (`This PCAP/PCAPNG file is malformed or truncated.`).
  - Valid 5-packet `.pcap` upload (`POST /api/captures` `201`) -> async polling transition to `Available`.
- **Responsive layout checks (post-fix):**
  - Desktop `1920x1080` (`workspace_desktop_1920x1080`): `scrollWidth: 1920`, `horizontalOverflow: false`, `brokenImgs: 0`
  - Laptop `1366x768` (`workspace_1366x768`, `history_1366x768`, `results_404_1366x768`): `scrollWidth: 1366`, `horizontalOverflow: false`, `brokenImgs: 0`
  - Tablet `768x1024` (`workspace_tablet_768x1024`): `scrollWidth: 768`, `horizontalOverflow: false`, `brokenImgs: 0`
  - Mobile `390x844` (`workspace_mobile_390x844`): `scrollWidth: 390`, `horizontalOverflow: false`, `brokenImgs: 0`
