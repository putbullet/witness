# WIT-6 — PCAP/PCAPNG Import (Phase 1 Plan)

> **Implementation status:** This document records the original WIT-6 design
> before the later WIT-7/WIT-8 work. Capture import is implemented, and the
> WIT-7 validation worker now reads pending captures through the internal
> authenticated FastAPI validation endpoint. See the backend and engine
> READMEs for the current lifecycle and operational contract.

## 1. Current architecture findings

- Inspected `feature/WIT-6-capture-import`; the working tree was clean. The existing `stash@{0}` was listed and left untouched. No repository or parent `AGENTS.md` was found; the supplied project instructions apply.
- The capture module currently contains `Capture`, `CaptureFormat`, `CaptureStatus`, and `CaptureRepository`. There are **no production capture list, detail, upload, or download endpoints**. WIT-3's `/api/test/captures/{id}` is a test-only probe.
- `Capture` already stores owner UUID, display filename, format, relative storage key, size, SHA-256, status, and timestamps. `V1` constrains ownership, unique keys, relative paths, size, format, digest, and logical deletion. `CaptureRepository` already lists non-deleted captures for one owner.
- `CaptureStatus` is currently only `AVAILABLE` or `DELETED`; the entity constructor sets `AVAILABLE`. Project documentation says `AVAILABLE` captures may be selected for analysis.
- Identity exposes `AuthenticatedUser` and `OwnershipPolicy` from the identity module API. WIT-3 returns 404 for missing or another user's capture and grants ADMIN no implicit data access. WIT-5 uses transactional identity services; `AccountStatusFilter` rechecks active status on requests and invalidates deactivated users' sessions.
- Spring Security uses session cookies, default CSRF protection, `/api/auth/csrf`, 401 for unauthenticated API requests, and 403 for denied requests. Current API routes allow either role unless restricted by a route matcher. No JWT is used.
- Compose already mounts `witness-captures` at `/data/captures` read/write for the backend and read-only for the engine. Both services run as UID/GID `10001`; the backend image prepares the directory with matching ownership. `witness.storage.captures-path` already points to `/data/captures`.
- Nginx proxies `/api/` to Spring, but has no explicit upload body limit; its default client body limit is 1 MiB. Spring multipart limits are not configured.
- The frontend is React/Vite JavaScript with a USER `/espace` workspace, credentialed API calls and a CSRF helper. It has no capture screen or capture API service. CI runs frontend tests/build/lint and backend Maven tests; integration tests use Testcontainers, and Modulith verification is covered by a backend test.
- The stated 42-test baseline is accepted as task context; tests were not run during this planning phase.

## 2. Existing functionality to reuse

- Use `Capture`, `CaptureFormat`, `CaptureStatus`, and `CaptureRepository`; extend them only where the lifecycle requirement below demands it.
- Resolve ownership from `@AuthenticationPrincipal AuthenticatedUser`; never accept an owner ID from the request. Apply `OwnershipPolicy` and preserve the WIT-3 404 behavior for foreign or absent IDs.
- Keep the session, `AccountStatusFilter`, role checks, and CSRF flow. The frontend should fetch `/api/auth/csrf` before the multipart POST and send the returned header with credentials.
- Use the existing captures volume and `witness.storage.captures-path`; no volume reset or separate storage service is needed.
- Follow the existing controller/service/DTO and frontend service/component patterns. Keep capture APIs inside the capture Modulith module and use only identity's root-package API types.

## 3. Proposed architecture

- `CaptureController` handles HTTP parsing and status codes. `CaptureService` resolves the authenticated USER, applies ownership rules, coordinates storage and metadata, and returns DTOs. A small `CaptureStorage` component owns safe file operations.
- Accept one multipart field named `file`. Require a non-empty file and identify PCAP/PCAPNG from their fixed file signature; ignore client MIME type. Sanitize the supplied filename to a bounded display-only basename. Never use it to construct a path.
- Stream the upload into a temporary `.part` file under the configured capture root while counting bytes and computing SHA-256. Enforce the configured byte limit while copying as well as at the HTTP multipart boundary. Use a random server-generated UUID storage key and detected format suffix. Normalize and verify resolved paths stay under the configured root; do not follow a client-controlled path. Finalize in the same directory without replacement.
- Store only the relative key in PostgreSQL. Persist the owner ID from the authenticated principal and actual size/digest from the stream. Return metadata DTOs without `ownerId` or `storageKey`.
- **Lifecycle requirement:** add `PENDING_VALIDATION` to `CaptureStatus` and through a new additive Flyway migration (for example `V7`); do not edit V1–V6. Newly imported captures remain pending. Only WIT-7 validation success may transition a capture to `AVAILABLE`, which remains the analysis-ready state. The current enum and database check cannot represent this safely, so this additive change is required before implementation.
- For database/filesystem coordination, stage and complete the file first, then save metadata inside a transaction whose commit outcome is observed by the service (for example, a `TransactionTemplate`). If persistence or commit fails, delete the final file; always remove the `.part` file on failure. Log cleanup failure without logging packet bytes or sensitive filenames. Filesystem and PostgreSQL cannot share an atomic transaction, so an orphan is still possible if cleanup itself fails.
- WIT-6 does not expose raw file download. A future WIT-7 module should read pending content through a narrow internal capture-module API; do not expose the path over HTTP or depend on the storage implementation package.
- Configure Spring multipart file/request limits and a matching Nginx `client_max_body_size`. Keep the value configurable and aligned across both layers. Ensure proxy-generated 413 responses are JSON as well as application-generated errors.

## 4. API contract

All routes require an active authenticated USER session. Upload POST requires the session's CSRF header; GET requests do not. ADMIN has no implicit access to USER captures. Enforce USER role on `/api/captures/**` and ownership in the service.

| Route | Request / response | Result |
|---|---|---|
| `POST /api/captures` | `multipart/form-data`, one `file` part. No owner, format, MIME, or path fields. Returns capture metadata (`id`, `originalFilename`, `format`, `sizeBytes`, `sha256`, `status`, `createdAt`) and a `Location` header. | `201` on import; status is `PENDING_VALIDATION`. |
| `GET /api/captures` | No body. Returns the caller's non-deleted capture metadata, newest first; includes pending captures. | `200`. |
| `GET /api/captures/{id}` | No body. Returns metadata only for the caller's non-deleted capture. | `200`; `404` if absent, deleted, or not owned. |

Raw file download is outside WIT-6 Phase 2.

Use a safe JSON error shape such as `{"code":"UNSUPPORTED_FORMAT","message":"Only PCAP and PCAPNG files are supported."}`. Keep existing status semantics: `400` empty/unsupported input, `401` unauthenticated, `403` wrong role or CSRF failure, `404` absent/foreign resource, `413` over limit, and generic `500` storage/database failure. Do not include filesystem paths or exception details. The existing security handlers currently return status only; adding an error body must preserve their status and authentication behavior.

## 5. Planned implementation touchpoints

**Backend:** `capture/controller/CaptureController.java`; `capture/service/CaptureService.java`; `capture/storage/CaptureStorage.java`; capture response/error DTOs and scoped exception handler; `Capture` / `CaptureStatus`; `SecurityConfiguration` for USER-only capture routes and capture-specific JSON security errors; `application.yml` and Compose environment for multipart/storage limits; one new Flyway migration extending the capture status constraint and analysis eligibility guard.

**Frontend:** `App.jsx` and `AccountPage.jsx` for a USER-only `/espace/captures` workspace/navigation; `pages/CapturesPage.jsx`; `components/CaptureImportForm.jsx`; `services/captureService.js`; focused service/component tests and capture-specific styles.

**Infrastructure:** `infrastructure/nginx/default.conf` for the matching body limit and JSON 413 response. Update `compose.yml` / `frontend/Dockerfile` only if the selected limit needs runtime/environment templating; preserve the existing volume mounts and permissions.

## 6. Security considerations

- **Path traversal / overwrite:** generated UUID keys only, relative-key database constraint retained, normalized root containment check, atomic completion, and no client path usage.
- **IDOR:** authenticated principal supplies ownership; list is owner-scoped; detail applies `OwnershipPolicy`; foreign and missing IDs both return 404.
- **CSRF / account state:** retain Spring CSRF and session authentication; enforce USER role; preserve `AccountStatusFilter` so deactivation invalidates access.
- **Filename / MIME spoofing:** filename is sanitized for display only; MIME is ignored; format comes from file signature. Never echo raw filename into headers or logs.
- **Oversize / memory exhaustion:** aligned Nginx and Spring caps plus stream-time counting; use input streams and bounded copy, never `MultipartFile.getBytes()`.
- **Partial writes / consistency:** temporary files are never listed or served; clean them on every error path. Compensate for DB failure by deleting the finalized file; report cleanup failure for operator follow-up.
- **Sensitive captures:** metadata is owner-checked and no raw file endpoint is exposed; do not log bytes, paths, or packet contents. Keep the engine's volume mount read-only and do not make pending files available for analysis.

## 7. WIT-7 / WIT-8 integration boundaries

- **WIT-6 owns:** upload bytes, generated storage key, owner, digest/size metadata, and the `PENDING_VALIDATION` state.
- **WIT-7 owns:** full PCAP/PCAPNG structure, integrity validation, and validation outcome. The implemented backend worker addresses captures by UUID, claims them in PostgreSQL, and calls the internal authenticated FastAPI validation route; only a successful worker result makes a capture `AVAILABLE`. WIT-6 adds no validation transition or failure status.
- **WIT-8 owns:** preview and statistics, consuming only `AVAILABLE` captures or WIT-7's validated output. WIT-6 computes no preview or statistics.
- The existing FK enforces ownership but not capture readiness. The WIT-8 preview endpoint and future analysis entry points must explicitly require `AVAILABLE`.

## 8. Testing strategy

- Backend service tests: synthetic PCAP and PCAPNG signature fixtures; exact size/SHA-256; stored bytes and metadata; empty, unsupported, spoofed MIME, malformed signature, and over-limit input.
- Backend integration tests: session login and CSRF; anonymous upload/retrieval rejection; USER-only authorization; active/deactivated session behavior; owner-only listing and metadata; foreign and random IDs both 404.
- Storage/transaction tests: stream large fixtures without byte-array loading; verify file survives service restart using a persistent test directory; simulate write, move, save, and commit failures and assert temp/final file cleanup and metadata state.
- Frontend tests: loading, successful import confirmation showing “awaiting validation,” owned-capture listing, unsupported/413/401/403/500 messages, and CSRF preparation failures.
- Use synthetic fixtures only, with no sensitive traffic. Run existing backend tests (all 42 expected passing), Modulith verification, frontend tests/build/lint, and the CI workflow after implementation; include a proxy-level 413 check because CI currently does not run Nginx integration tests.

## 9. Implementation sequence

1. Agree the upload limit and WIT-7 status/result integration contract.
2. Add `PENDING_VALIDATION` using an additive migration and update the entity lifecycle.
3. Implement bounded streaming storage, hashing, safe keys, and compensating cleanup; add service/storage tests.
4. Add controller, owner-scoped list/detail, role restrictions, and structured errors; add authenticated integration tests.
5. Add the USER capture workspace and multipart API service; add frontend states/tests.
6. Align Nginx/Spring limits, then run regression and CI checks without changing account or login behavior.

## 10. Risks, decisions, and blockers

- WIT-6 uses `PENDING_VALIDATION`; WIT-7 alone may make captures `AVAILABLE` after successful validation.
- Upload limits are set to 50 MiB per file and 55 MiB per request in Spring, with a 55m Nginx cap. Keep them aligned when changing deployment settings.
- **Resolved for WIT-7:** validation uses the read-only capture volume, a backend-owned 30-minute lease, three total attempts with bounded backoff, permanent rejection for malformed/integrity failures, and `VALIDATION_FAILED` after retry exhaustion.
- **Operational risk:** PostgreSQL and the volume are not one transaction. Compensation handles ordinary failures, but failed cleanup can leave an orphan; automated orphan reconciliation is outside WIT-6 unless the team requests it.
- **Scope boundary:** WIT-6 performs only non-empty/size/signature checks needed to accept PCAP/PCAPNG safely. Full validation is implemented by WIT-7; preview/statistics remain WIT-8.

## Phase 2 implementation contract

- The WIT-6 API is upload, owner-scoped list, and owner-scoped metadata detail only. WIT-8 adds preview, and WIT-7 adds backend-to-engine validation; neither exposes raw download or a browser-facing engine endpoint.
- V7 adds `PENDING_VALIDATION` without changing existing capture rows. New and retargeted analysis rows are database-rejected unless the capture is `AVAILABLE`.
- V8 serializes that eligibility check with concurrent capture status updates by locking the capture row.
- WIT-7 provides the read-only internal validation integration and the only transition from `PENDING_VALIDATION` to `AVAILABLE` after success. Failure statuses and automatic retries are recorded in the additive V9 migration and backend README.
- Development defaults are `WITNESS_UPLOAD_MAX_FILE_SIZE=50MB` and `WITNESS_UPLOAD_MAX_REQUEST_SIZE=55MB`; update `client_max_body_size` in Nginx if the request limit changes.
