# WITNESS — Sprint 2 Frontend Audit, Visual QA & Integration Report

**Audit Date:** 2026-12-15  
**Repository Branch:** `feature/sprint2-frontend-integration` (base commit `b39ec5b`, open PR `#38` targeting `main`)  
**Application Entry Point Verified:** `http://localhost:3000/login` (Docker Compose full stack)

> **Evaluation Scope Note:** Direct access to the external Jira workspace was not available during this audit. Each Jira item was therefore evaluated against its official Sprint 2 ticket title and the repository's actual API contracts (`docs/analysis-api.md`, `docs/api/README.md`), Spring Boot controllers/services, FastAPI ML engine, PostgreSQL Flyway schema (`V1`–`V12`), React frontend code, and live Chromium runtime behavior. **No acceptance criteria were guessed or fabricated.**

---

## A. Executive Summary

- **Application Startup:** **Yes.** All four Docker Compose services (`witness-frontend-1`, `witness-backend-1`, `witness-engine-1`, `witness-db-1`) start cleanly, pass container health checks, and run Flyway migrations `V1`–`V12`.
- **Authentication & Root-Cause Resolution:** **Yes.** The earlier `"Unable to verify your session"` error occurred because the previous check targeted a standalone Vite dev server (`http://127.0.0.1:5173/login`) while the Docker Compose backend container was stopped and `.env` lacked `WITNESS_ENGINE_INTERNAL_TOKEN`, causing `GET /api/auth/me` to return `HTTP 500`. Through the intended Docker Nginx entrypoint (`http://localhost:3000/login`) with a properly configured local `.env`, CSRF initialization, session login, role-based access control (`ADMIN` / `USER`), reload persistence, and logout all work as designed.
- **Main Sprint 2 Workflows:** Capture upload, signature checking, async Scapy validation, metadata inspection, 5-tuple packet preview, analysis submission (`POST /api/analyses`), personal analysis history (`GET /api/analyses`), and graceful unavailability handling (`503 MODEL_UNAVAILABLE`, `404` results) are implemented and verified in Chromium.
- **AI Pipeline Operational Status:** **Blocked.** End-to-end live PCAP classification and persisted result/export browsing cannot run in the live Docker stack because PostgreSQL `model_versions` contains `0` rows, `engine/training/config.yaml` remains blocked pending feature-extractor parity between dataset `CIC-UNSW-NB15` and `cicflowmeter==0.5.0` (`WIT-44`/`WIT-45`), and no approved `WIT-46` model artifact is mounted in `engine`. In addition, no backend API endpoint currently exposes SHAP explanations (`shap_explanations`).
- **Frontend Visual Defects Fixed:** 5 targeted frontend UI/UX & test files were refined (`DashboardLayout.css`, `CaptureWorkspace.css`, `AnalysisHistoryPage.css`, `AnalysisResultsPage.css`, `AnalysisResultsPage.jsx`, and `AnalysisResultsPage.test.jsx`) to eliminate mobile navigation clipping, action-button wrapping, preview table crowding at `1366x768`, unstyled recovery/back links, and missing error-state history navigation.
- **Demonstration Readiness:** **Ready with known limitations.** Authentication, capture upload/validation/preview, history navigation, honest `503` unavailability feedback, and full responsive UX are demonstrable live in Chromium; live AI inference, result persistence/filtering/CSV export on real captures, and SHAP remain honestly blocked on the ML model artifact and SHAP API exposure.

---

## B. User Story Verification Matrix

| Jira ID | User Story | Frontend implemented | Browser tested | Backend integrated | Result |
|---|---|---|---|---|---|
| WIT-9 | Data preparation (PCAP upload, validation, metadata/preview, preprocessing visibility) | Yes (`CaptureImportForm`, `CaptureWorkspace`, `CaptureList`) | Yes (`400` bad file, `201` -> `Rejected` truncated file, `201` -> `Available` valid capture, metadata & packet preview) | Partial (Upload/Scapy validation & packet preview integrated; flow extraction via `cicflowmeter` runs inside engine during analysis, blocked by missing model) | **PARTIAL** |
| WIT-10 | Launch AI analysis | Yes (`Analyze capture` button, duplicate-submit guard, inline status & `503` banner) | Yes (`POST /api/analyses` tested on `AVAILABLE` capture -> `503 MODEL_UNAVAILABLE` surfaced clearly) | Yes (`POST /api/analyses`, CSRF, ownership check, active model gate, status handling) | **PASS** |
| WIT-11 | Classification of observations (`normal` vs `suspicious`, flow details) | Yes (`AnalysisResultsPage` class badges, 5-tuple flow table, protocol labels; covered by 11 Vitest specs) | Route & empty/404 UI verified; live classified rows not testable without active model | Yes (`GET /api/analyses/{id}/results` + DB reader implemented; awaiting `WIT-46` model) | **BLOCKED** |
| WIT-12 | Predicted class and associated score | Yes (Maps `predictedLabel` and `maliciousProbability` with honest `"Malicious score (%)"` / probability formatting; covered by unit tests) | Not live-testable end-to-end due to missing approved model | Yes (DTO contract fields present in `AnalysisResultsResponse`; awaiting `WIT-46` model) | **BLOCKED** |
| WIT-13 | Results summary | Yes (Total flows, malicious/benign counts, status badge, model version summary cards; SHAP marked unavailable) | Route verified (`404`/loading); live summary cards blocked by missing model | Yes (Summary counters returned by `GET /api/analyses/{id}/results`; awaiting `WIT-46` model) | **BLOCKED** |
| WIT-14 | Result persistence | Yes (History & results views load exclusively from `/api/analyses` and `/api/analyses/{id}/results` with reload persistence) | History `GET /api/analyses?page=0` & reload verified; persisted completed analysis rows cannot be created via UI without model | Yes (Flyway schema `analysis_jobs`, `flow_predictions`, `DatabaseAnalysisResultService`) | **BLOCKED** |
| WIT-20 | Personal analysis history | Yes (`AnalysisHistoryPage`, status badges, pagination, 2.5s polling for active jobs, refresh, open-results action, empty state) | Yes (`GET /api/analyses?page=0` -> `200`, empty state, back navigation, reload persistence, route isolation) | Yes (`GET /api/analyses` scoped by owner user) | **PASS** |
| WIT-21 | Filtering and CSV export | Yes (Prediction/search filter controls, filter apply/clear, CSV download wired to `GET /api/analyses/{id}/results/export.csv`) | Route & UI code audited and unit-tested (`analysisResultsService.test.js`, `AnalysisResultsPage.test.jsx`); live rows unavailable without model | Yes (`AnalysisController` filter params & `/export.csv` endpoint implemented) | **BLOCKED** |

> **Honest Status Note on `WIT-9` and `WIT-10`:**
> - `WIT-9` is marked **PARTIAL** rather than `PASS` because upload, magic-byte validation, Scapy validation, metadata display, and packet preview work completely end-to-end, whereas automatic ML flow-feature preparation (`CICFlowMeter -> Preprocessing`) only executes inside `witness-engine` once an active approved model permits analysis submission.
> - `WIT-10` is marked **PASS** because the entire analysis submission workflow (`Analyze capture` -> `POST /api/analyses` with CSRF -> clear error handling for `503 MODEL_UNAVAILABLE`, duplicate guard, and capture eligibility) works properly and accurately reflects backend state.
> - `WIT-11`, `WIT-12`, `WIT-13`, `WIT-14`, and `WIT-21` are **BLOCKED** from live browser pass solely by the absent `WIT-46` model artifact; their frontend components and service mapping layers were verified via Vitest integration unit tests (`106` passing).

---

## C. Technical Task Verification Matrix

| Jira ID | Technical Task | Frontend relevance | Integration verified | Result |
|---|---|---|---|---|
| WIT-43 | Define inter-service API contracts | **High** | **Yes** — Frontend endpoints, request shapes, DTO fields (`maliciousProbability`, `predictedLabel`, pagination, `MODEL_UNAVAILABLE`, `MODEL_NOT_READY`), CSRF, and CSV export path match `docs/analysis-api.md`, `docs/api/README.md`, and `AnalysisController` | **PASS** |
| WIT-44 | Study/select AI model and dataset | **Limited** | **Partial** — Backend/engine architecture documents `CIC-UNSW-NB15` + `CatBoost` (`WIT-44`), frontend renders `modelVersion` and warns when unavailable, and makes no fabricated claims; team validation remains pending (`docs/ml/model-and-dataset-study.md`) | **PASS** (UI alignment) |
| WIT-45 | Validate dataset and experimental protocol | **Limited** | **Partial** — `docs/ml/WIT-45-dataset-validation.md` confirms split integrity (`285,708 / 65,474 / 87,824`) while flagging an unresolved feature mismatch vs. `cicflowmeter==0.5.0`; frontend strictly handles capture validation states rather than claiming model readiness | **PASS** (UI alignment) |
| WIT-46 | Train, evaluate, and version AI model | **Limited** | **No live artifact** — No `.cbm` artifact or `model_versions` database record exists (`model_ready: false`); frontend catches `503 MODEL_UNAVAILABLE` / `503 MODEL_NOT_READY` cleanly instead of breaking or mocking | **BLOCKED** (missing artifact) |
| WIT-47 | Integration testing of detection pipeline | **High** | **Engine-only tests pass; full stack E2E blocked** — `engine/tests/test_pipeline_integration.py` passes with a disposable test artifact (`82` engine tests), while full React -> Spring Boot -> PostgreSQL -> Engine PCAP execution remains open until `WIT-46` | **BLOCKED** (full stack E2E) |
| WIT-54 | Prepare reference CSV test files | **Limited** | **Engine-only** — `engine/tests/fixtures/synthetic_flows_*.csv` validate engine schema/preprocessing compatibility in unit tests; not directly uploaded via the PCAP UI (not a browser deliverable) | **NOT APPLICABLE** (to PCAP UI) |
| WIT-55 | Secure model artifact loading & traceability | **Limited** | **Yes (boundary verified)** — Frontend consumes `modelVersion` solely from backend responses and surfaces zero internal file paths, tokens, or artifact manifest details; backend-engine uses `WITNESS_ENGINE_INTERNAL_TOKEN` | **PASS** (frontend scope) |
| WIT-56 | Measure detection pipeline performance | **Limited** | **Not exposed to UI** — `docs/performance/wit-56-baseline.md` documents synthetic 3-row baseline timing (`16.945 ms` median total); no performance endpoint is exposed to the frontend and UI avoids inventing timing claims | **NOT APPLICABLE** |

---

## D. Visual Inspection & Responsive QA

### Pages Inspected in Chromium
1. `/login` — Sign-in form, validation errors, invalid credentials alert, brand shell
2. `/admin` — Admin dashboard, signed-in header/sidebar, create-user account workflow, session summary
3. `/espace` — User dashboard + `CaptureWorkspace` (upload dropzone, capture cards, status badges, metadata panel, 5-tuple packet preview table, `Analyze capture` flow, `503` feedback banner)
4. `/espace/analyses` — Personal Analysis History page (header navigation, refresh action, empty state)
5. `/espace/analyses/:id/results` & `/espace/captures/:id/latest-results` — Analysis Results unavailable / 404 recovery view, styling parity
6. `/espace/account` — Account summary & logout flow

### Screenshots Captured (`docs/sprint-2-audit/screenshots/`)

| File | Verified Page / State |
|---|---|
| `01-login.png` | Login page (`http://localhost:3000/login`), clean WITNESS styling |
| `02-dashboard.png` | Authenticated `USER` dashboard initial empty state (`/espace`) |
| `03-capture-workspace.png` | Capture workspace after valid PCAP upload & metadata inspection |
| `04-capture-upload.png` | Upload workflow & status progression |
| `05-capture-preview.png` | Validated capture (`Available`) with metadata (`SHA-256`, `scapy-2.6.1`, `5` packets) and packet preview (`TCP: 3`, `UDP: 2`) |
| `06-analysis-submission-503.png` | Post-fix `1366x768` workspace after clicking `Analyze capture`: all 3 action buttons aligned on one row + inline `503 MODEL_UNAVAILABLE` error alert + compact 6-column preview table |
| `07-analysis-history.png` | Post-fix `/espace/analyses` history page with themed `#23695d` back link and clean empty state |
| `08-analysis-results-unavailable.png` | Post-fix `/espace/analyses/.../results` unavailable (`404`) state with themed back link and `"Check analysis status in history"` recovery action |
| `09-admin-dashboard.png` | Authenticated `ADMIN` dashboard (`/admin`) |
| `10-responsive-tablet.png` | Tablet layout (`768x1024`) |
| `11-responsive-mobile.png` | Post-fix mobile layout (`390x844`) with wrapped navigation bar showing `Dashboard`, `Analysis history`, and `Account` cleanly without clipping |

### Visual Defects Discovered & Fixed
1. **Mobile Top Navigation Clipping (`<= 680px`):** In `DashboardLayout.css`, `.dashboard-navigation` scrolled horizontally without wrapping at `390x844`, clipping `Analysis history` / `Account` past the viewport edge. **Fixed** by adding `flex-wrap: wrap; overflow: visible;` in `@media (max-width: 680px)` (`0` horizontal overflow verified in `11-responsive-mobile.png`).
2. **Default Unstyled Browser Blue Links on Subpages:** Back links in `AnalysisHistoryPage.css` and `AnalysisResultsPage.css` rendered as default browser blue underlined text outside the WITNESS design system. **Fixed** by styling `.analysis-history > a:first-child`, `.analysis-results > a:first-child`, and `.analysis-results__error a` in `--color-brand`.
3. **Action-Button Wrapping & Compact Table Density at `1366x768`:** In `CaptureWorkspace.css`, `.capture-card__actions` buttons wrapped onto multiple lines and the 6-column packet preview table felt cramped inside the right pane on `1366x768` laptops. **Fixed** by rebalancing the workspace grid (`minmax(16.5rem, 0.72fr) minmax(0, 1.55fr)`), tightening `.capture-card__actions > .capture-button`, and tuning preview table cell padding/font size (`06-analysis-submission-503.png`).
4. **Dead-End Unavailable Results Error:** On `/espace/analyses/:id/results` (`404` / unavailable), users had an error alert with no next step back to history. **Fixed** in `AnalysisResultsPage.jsx` + `AnalysisResultsPage.css` + `AnalysisResultsPage.test.jsx` by rendering a `.analysis-results__error` alert containing a `<Link to="/espace/analyses">Check analysis status in history</Link>` recovery action (`08-analysis-results-unavailable.png`).

### Remaining UX Limitations
- Because no live completed analysis rows exist (`WIT-46` blocked), the live visual spacing of populated `AnalysisResultsPage` summary cards, filter bar, and paginated table could only be checked in code/unit tests rather than live Chromium pixels.
- Preview table uses horizontal scroll inside `.capture-preview__table-wrap` on narrow mobile screens (`390px`), which keeps the page itself at `scrollWidth = 390` (`0` page horizontal overflow) cleanly.

### Responsive Testing Results (Post-Fix)

| Viewport | Resolution | Routes Checked | Horizontal Overflow | Broken Images | Console / Page Errors |
|---|---|---|---|---|---|
| Desktop | `1920x1080` | `/espace` | `false` (`scrollWidth: 1920`) | `0` | `0` JS errors |
| Laptop | `1366x768` | `/espace`, `/espace/analyses`, `/espace/analyses/:id/results` | `false` (`scrollWidth: 1366`) | `0` | `0` JS errors |
| Tablet | `768x1024` | `/espace` | `false` (`scrollWidth: 768`) | `0` | `0` JS errors |
| Mobile | `390x844` | `/espace` | `false` (`scrollWidth: 390`) | `0` | `0` JS errors |

---

## E. Functional Test Results (Browser Walkthrough)

1. **Unauthenticated route protection:** Navigating anonymously to `/espace` -> `GET /api/auth/me` returned `401`, redirected cleanly to `/login`.
2. **Invalid credentials handling:** Submitting unknown credentials displayed `"Incorrect email address or password."` without exposing internal stack traces.
3. **Admin authentication & provisioning:** Logged in as `ADMIN`, reloaded `/admin` (session preserved), verified `/espace` -> `/admin` RBAC redirect, created local `USER` account via `POST /api/admin/users` (`201`), logged out -> `/login`, verified post-logout `/admin` denied (`401`).
4. **Analyst authentication & RBAC:** Logged in as `USER`, verified `/espace` loaded, reload preserved session, navigating to `/admin` redirected back to `/espace`.
5. **Invalid file extension / signature (`400`):** Uploading non-PCAP file triggered `POST /api/captures` `400` and inline error `"Choose a .pcap or .pcapng file with a matching capture signature."`.
6. **Malformed/truncated PCAP async rejection:** Uploading truncated `.pcap` returned `201`, polled automatically until status transitioned to `Rejected` (`"This PCAP/PCAPNG file is malformed or truncated."`).
7. **Valid PCAP upload, metadata & packet preview:** Uploading valid 5-packet `.pcap` returned `201`, polled automatically to `Available`, **Show metadata** displayed `SHA-256`, `Validated packets: 5`, and `Parser: scapy-2.6.1`; **Preview dataset** (`GET /api/captures/{id}/preview`) rendered all 5 packets (`TCP: 3`, `UDP: 2`).
8. **Analysis launch (`503` handling):** Clicking **Analyze capture** on the `Available` capture fetched CSRF token and sent `POST /api/analyses` -> received `503` (`MODEL_UNAVAILABLE`) -> displayed `"No validated ML model is active right now. An approved model must be registered before analyses can run."` without crashing or forging an analysis record.
9. **Analysis history & unavailable results:** Navigating to `/espace/analyses` called `GET /api/analyses?page=0` (`200`) and rendered empty state; visiting missing/non-existent result `/espace/analyses/11111111-1111-4111-8111-111111111111/results` called `GET /api/analyses/.../results?page=0` (`404`) and rendered `"No completed analysis results were found."` with history link.

---

## F. API Verification

| Endpoint | Method | Observed HTTP Status | Outcome / Verification |
|---|---|---|---|
| `/api/auth/me` (anonymous) | `GET` | `401` | Confirmed session guard triggers redirect to `/login` |
| `/api/auth/csrf` | `GET` | `200` | CSRF token retrieved before state-mutating requests |
| `/api/auth/login` | `POST` | `204` | Session cookie established cleanly for `ADMIN` and `USER` |
| `/api/auth/me` (authenticated) | `GET` | `200` | User role & email loaded reliably across reloads |
| `/api/admin/users` | `POST` | `201` | Provisioned `USER` analyst account under `ADMIN` session |
| `/api/auth/logout` | `POST` | `204` | Cleared session; subsequent protected checks returned `401` |
| `/api/captures` (invalid file) | `POST` | `400` | Rejected non-PCAP payload with safe validation message |
| `/api/captures` (truncated/valid PCAP) | `POST` | `201` | Persisted upload and triggered async Scapy worker validation |
| `/api/captures` | `GET` | `200` | Listed user captures with lifecycle statuses (`Available`, `Rejected`) |
| `/api/captures/{id}/preview` | `GET` | `200` | Returned parsed 5-tuple packet preview & protocol breakdown |
| `/api/analyses` | `POST` | `503` | Returned `MODEL_UNAVAILABLE` honestly (no rows in `model_versions`) |
| `/api/analyses?page=0` | `GET` | `200` | Returned paginated personal history response (`items: []`) |
| `/api/analyses/{id}/results?page=0` | `GET` | `404` | Returned safe not-found state for uncompleted/missing analysis |

---

## G. AI Pipeline Status

- **Real PCAP -> ML Inference Status:** **Not operational in runtime (`503 MODEL_UNAVAILABLE` / `503 MODEL_NOT_READY`).**
- **Verified Operational Steps:**
  1. React -> Nginx -> Spring Boot authentication, RBAC, CSRF, and PostgreSQL persistence (`V1`–`V12`).
  2. PCAP/PCAPNG upload, SHA-256 hashing, and `witness-engine` (`scapy==2.6.1`) packet validation & preview.
  3. Unit-tested `cicflowmeter` -> preprocessing -> CatBoost -> TreeSHAP code inside `engine` using synthetic CSV fixtures and a disposable test model (`82` tests passing).
- **Documented Blockers Preventing Live End-to-End Inference:**
  1. **Missing `WIT-46` Approved Model Artifact:** Zero `.cbm` model files exist in `engine/training/artifacts/`, `WITNESS_MODEL_*` variables in `.env` are empty, and PostgreSQL `model_versions` has `0` rows.
  2. **Extractor / Schema Mismatch (`WIT-44` / `WIT-45`):** `docs/ml/WIT-45-dataset-validation.md` documents semantic/unit mismatches between the `CIC-UNSW-NB15` dataset and pinned Python `cicflowmeter==0.5.0`, keeping `engine/training/config.yaml` blocked until aligned.
  3. **No SHAP Backend API Endpoint:** Although PostgreSQL (`shap_explanations`, `analysis_feature_importance`) and `engine/app/services/explainer.py` contain foundational pieces, no Spring Boot controller route exposes SHAP explanations yet. The frontend correctly displays SHAP as unavailable rather than fabricating contributions.

---

## H. Changes Made

Only targeted frontend UI/UX fixes, one frontend test assertion, and this Sprint 2 audit package were created/modified. **Zero backend Java files, database schemas, Flyway migrations, ML training files, or Docker Compose service architectures were modified.**

- `frontend/src/components/layout/DashboardLayout.css` — Wrapped `.app-sidebar-nav` cleanly at `<= 680px` so mobile navigation items remain visible without clipping.
- `frontend/src/components/captures/CaptureWorkspace.css` — Balanced workspace column widths, prevented capture-card action buttons from wrapping onto multiple rows, and compacted packet preview table cells for `1366x768` viewports.
- `frontend/src/pages/AnalysisHistoryPage.css` — Styled page-header back navigation link using WITNESS brand tokens.
- `frontend/src/pages/AnalysisResultsPage.css` — Styled page-header back link and error-state recovery container consistently.
- `frontend/src/pages/AnalysisResultsPage.jsx` — Added a `"Check analysis status in history"` link inside `.analysis-results__error` so users hitting an unavailable/404 analysis can recover immediately.
- `frontend/src/pages/AnalysisResultsPage.test.jsx` — Added assertion verifying the `"Check analysis status in history"` link appears on error states (`12` Vitest files, `106` tests passing; `npm run lint` clean; `npm run build` clean; `witness-frontend-1` rebuilt and running healthy).
- `docs/sprint-2-audit/SPRINT-2-FRONTEND-AUDIT.md` — This audit report.
- `docs/sprint-2-audit/test-evidence/relevant-test-results.md` — Consolidated automated and Chromium verification evidence.
- `docs/sprint-2-audit/screenshots/*.png` — 11 real browser screenshots captured from `http://localhost:3000`.

---

## I. Final Demonstration Readiness

**Assessment: Ready with known limitations.**

- **What can be demonstrated reliably to the professor right now:**
  - Complete authentication lifecycle (`/login`, CSRF, `ADMIN` account management at `/admin`, `USER` isolation at `/espace`, reload persistence, logout).
  - Full capture management lifecycle: invalid file rejection (`400`), malformed/truncated PCAP async rejection (`Rejected`), valid PCAP async validation (`Available`), SHA-256 & Scapy metadata inspection, and 5-tuple packet/protocol preview.
  - Honest Sprint 2 integration boundary: initiating AI analysis (`POST /api/analyses`), clean `503 MODEL_UNAVAILABLE` explanation, responsive navigation to Personal Analysis History (`/espace/analyses`), and graceful unavailability recovery on `/results` with zero JS/React crashes across desktop, laptop, tablet, and mobile viewports.
- **What cannot be demonstrated live and why:**
  - Live AI prediction counters, populated classification rows, and live CSV export downloads require registering an approved `WIT-46` CatBoost artifact once the team resolves the `WIT-44`/`WIT-45` `cicflowmeter==0.5.0` feature-compatibility blocker.
  - Live SHAP feature contributions cannot be displayed because no backend API endpoint exposes SHAP yet.
