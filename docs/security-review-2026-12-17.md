# WITNESS security review — 17 December 2026

WIT-67 source changes have a separate [gateway security/validation report](testing/wit-67-secure-explanation-gateway.md).
That implementation has not replaced the running application described below.
It adds no explanation persistence or real algorithm implementation.

## Verified integrated deployment — 19 December 2026

**This update supersedes historical deployment, credential, model and test blockers below.**
With explicit user approval, engine/backend/frontend were recreated and all four
services are healthy. PostgreSQL identity, existing records and persistent volumes
were preserved. Frontend binds loopback; engine/backend/database have no host ports.
The approved v1.2.0 model passed exact manifest/artifact/preprocessing verification;
live readiness is true. Additive registration inserted one model and one evaluation.

Real ADMIN/USER browser workflows passed: 120 persisted predictions from explicitly
synthetic PCAP input, filtering, pagination, complete CSV exports, account editing,
status persistence, deactivation/fresh-login rejection, reactivation/fresh login,
stale-session rejection and both-role keyboard menus/logout. Private credentials
were entered directly in the browser and excluded from logs/source. The dedicated
synthetic account is retained inactive. Missing/invalid CSRF, wrong role, foreign
ownership and internal Bearer checks denied access. CSP is active; the deployed
frontend image passed spoof-resistant rate-limit checks in an isolated clone.

Backend full Testcontainers: 136/136; engine: 104/104; frontend: 121/121 and lint.
All extraction profiles enforce packet caps for PCAP/PCAPNG before protocol filtering.
The default one-running-job constraint passed real PostgreSQL integration.
Exact test-source ignore exceptions now preserve five storage tests formerly hidden
by generic ignore patterns; earlier references to retained compiled tests were incorrect.

[Final validation and sanitized evidence](testing/final-integrated-validation-2026-12-19.md)
record scope and limitations. No blocking local functional/security regression
remains. WIT-58 still needs human review. Production TLS/Secure cookies, deployment
of narrowed database roles, restore-tested durable backups, aggregate resource
quotas and comprehensive advisory scanning remain open; local acceptance does not
establish production readiness. Historical observations below remain dated evidence.


## Continuation verification — 19 December 2026

The [current continuation report](wit-58-progress.md) supersedes earlier statements
that localhost runs old containers: all four services were already recreated
before this continuation, are healthy, and frontend binds only `127.0.0.1:3000`.
Running application image IDs match their built tags. Deployed assets contain
activation/menu controls; deployed classes contain activation and revision checks.
No container was recreated and no persistent database record/volume was changed
in this continuation.

Fresh frontend validation passed 121 tests and lint. Backend validation outside
the sandbox passed 43 current-source non-container tests plus 5 retained compiled
storage tests. Actual-localhost Chromium verified the login page, anonymous 401,
and missing-CSRF 403 responses. Authenticated administrator/status/login/logout
acceptance requires private administrator and designated test-user access, which
has been requested. Full Testcontainers execution/automatic cleanup approval is
also pending. Earlier isolated-browser evidence remains separate from live
acceptance.

An approved-delivery candidate is present on freshly inspected remote main
`6a1a2e8` (merged WIT-57), including matching CBM/preprocessor hashes. Local main
`bc9b113` is 12 commits behind. Live `/models` and `model_versions` remain empty;
model approval settings are unset and health reports `model_ready: false`.
The remote bundle also requires its compatible extraction/preprocessing source
and owner-reviewed units/provenance. No model was loaded, trained, registered or
activated here. The separately labelled WIT-58 documentation/fixtures are ready
for human review; no explanation endpoint was implemented.


## Administrator account management continuation

The source now has `PATCH /api/admin/users/{id}/activate`, using the same USER-only service restriction and Spring Security ADMIN/CSRF checks as deactivation. Activation is idempotent, updates only the account status/revision, and preserves captures, analyses, role and password. The login principal records the account revision; the request filter invalidates sessions from an earlier revision, so reactivation cannot revive an old session. Existing sessions from the prior principal format must sign in again after the backend is recreated.

The admin page now uses shared button styles with local SVG icons for Refresh, Create user, Edit, Deactivate and Activate. The prior `.row-actions button` rule caused the visible underlined-link appearance, while the button base styles were loaded only by capture pages. Both causes were removed. Active accounts offer Edit/Deactivate; inactive accounts offer Edit/Activate. Both status changes require confirmation and refresh the server-backed table after success. No dependency or database schema change was made.

Source validation: frontend lint, build and **121 tests** passed; **43 backend non-container tests** passed, including new account model and stale-session tests. Backend Testcontainers authentication/persistence/authorization tests were added but require approval to run because that suite automatically removes temporary containers. Frontend and backend images were rebuilt without interrupting the live application. Their running container image IDs differ from the newly built image IDs, confirming that localhost:3000 still serves the older build.

An **isolated** browser stack at `127.0.0.1:39084` ran the new frontend and backend images against a separate synthetic PostgreSQL database. Chromium verified visible icons and styles, desktop and mobile layouts, the confirmation dialogs, real deactivation and reactivation through the API, persisted status after refresh, disabled-user login rejection, invalidation of the old session after reactivation, and successful fresh login. It observed no JavaScript or CSP errors on those pages. Additional isolated HTTP browser checks verified anonymous and USER activation denial, CSRF enforcement, ADMIN-target and unknown-ID rejection, idempotent repeated activation, and unchanged account state after denied requests. Screenshots: active and inactive account actions (local evidence `output/playwright/admin-users-activated.png`, excluded from publication), deactivation state (local evidence `output/playwright/admin-users-deactivated.png`, excluded from publication), desktop controls (local evidence `output/playwright/admin-users-actions.png`, excluded from publication), and mobile layout (local evidence `output/playwright/admin-users-actions-mobile.png`, excluded from publication). The isolated database's test user was returned to Active; the pre-existing application database was not changed.

The main `localhost:3000` account workflow remains unverified on the new code until approved container recreation and an authorized administrator login are available. The full backend Testcontainers suite remains pending approval. The current working tree has 99 modified or untracked entries, inventoried below.

## Stabilization continuation — latest status

This section supersedes the prior follow-up where results differ. The working tree began with the frontend redesign already uncommitted. This continuation adds analysis admission/timeout limits, verifies a private database backup and restored copy, and prepares updated images. No running WITNESS container was recreated and no privilege on the existing database was changed.

| Finding | Implemented configuration | Deployed configuration and verified behavior | Remaining requirement |
| --- | --- | --- | --- |
| WIT-SEC-01 — **PARTIALLY RESOLVED** | Frontend port defaults to `127.0.0.1:3000`; production override requests Secure cookies. Updated frontend image built. | The old running frontend still publishes `0.0.0.0:3000`. Compose syntax passed; localhost reachability after recreation is unverified. | Obtain approval to recreate the frontend, confirm its actual binding and HTTPS separately for production. |
| WIT-SEC-02 — **PARTIALLY RESOLVED** | Distinct migration/runtime roles and exact candidate ownership/grants are documented. | Existing DB remains owned/used by bootstrap superuser. Private DB and globals snapshots were made; the DB snapshot restored to an isolated database with matching counts. Candidate SQL ran there; runtime reads passed and Flyway access was denied. | Full app and real prediction testing under narrower grants, durable verified backup, reviewed secrets and explicit approval before changing existing DB privileges. |
| WIT-SEC-03 — **PARTIALLY RESOLVED** | Existing packet/export caps plus global DB admission defaults of 32 pending and 1 running, a 20-minute claim deadline, 5-minute preparation and 10-minute classification timeouts. | Updated backend/engine images built but old containers remain running. Ten submission/lifecycle unit tests and direct isolated SQL checks passed; 22 focused backend tests passed after timeout changes. | Verify admission through real Spring Data/PostgreSQL integration; size limits with approved model workload; aggregate storage, process CPU/memory and concurrent upload quotas remain open. |
| WIT-SEC-04 — **PARTIALLY RESOLVED** | Nginx direct-peer login limiter is in the newly built frontend image. | Prior isolated limiter test returned 429 for repeated spoofed-forwarded-IP requests; old frontend remains running. | Recreate frontend with approval and verify localhost behavior; multi-instance/shared-NAT design remains open. |
| WIT-SEC-05 — **PARTIALLY RESOLVED** | CSP is in the newly built frontend image. | Prior isolated Chromium checks found no violations on tested pages; old frontend remains running. | Recreate frontend with approval, recheck browser console, and validate production TLS/documentation UI separately. |
| WIT-SEC-06 — **PARTIALLY RESOLVED** | Immutable action/image references remain in source; no new dependency was added. | Updated images built; the latest npm audit reported zero advisories. No Maven/Python/image scanner was found installed. | Obtain trusted vulnerability-database coverage and Python hashes/reproducibility evidence. |

The source and restored database each contained 3 users, 0 captures, 0 analyses, 0 predictions and 12 Flyway history rows. The two private backup files are mode `0600` in `/tmp/witness-db-backup.RncmQE/`; the globals file has not been replayed. `/tmp` is not durable storage. The [role transition plan](database-role-transition.md) contains the reviewed candidate SQL and rollback procedure. No existing data or volume was deleted.

The current Compose source leaves backend and PostgreSQL without host ports. The running backend and PostgreSQL also have no published host ports; the old engine still has a localhost-only `8000` mapping that current Compose no longer specifies. Frontend, backend and engine images are built. Activating them requires approval to recreate `engine`, then `backend`, then `frontend` with `docker compose up -d --no-deps --force-recreate <service>`, waiting for health between steps. This briefly interrupts the local app, preserves all named volumes and leaves PostgreSQL running. The old frontend responded `200` through `127.0.0.1:3000/nginx-health` before recreation. Verify `docker ps`, localhost reachability, authentication, CSP and ownership afterward. Production HTTPS remains a separate deployment decision.

The old container image IDs were no longer available as standalone images after building new `latest` tags. To make rollback possible, old frontend assets and Nginx configuration, backend jar and engine application code were copied from the still-running containers into private `/tmp/witness-rollback.hnnBDG/`, excluding mounted volumes and environment variables. Three `pre-stabilization` images were built from those artifacts on the new dependency/base layers. They are rollback candidates, not byte-identical originals, and have not been runtime-tested. If activation fails, inspect the cause, preserve current data, then under an approved recovery decision retag the relevant `pre-stabilization` image as `latest` and recreate only the affected service. No running container has yet been replaced.

The local `/models` source has no approved model bundle, the configured manifest/version/digest fields are empty by default, and the running engine reports `model_ready: false` and `analysis_pipeline_ready: false`. WIT-46 documentation says training/artifact approval is pending. No real CatBoost inference or nonempty prediction/export workflow was verified. An approved manifest, version, independent digest and referenced artifacts are needed before that validation can proceed.

The existing analysis worker uses a scheduled database claim and `FOR UPDATE SKIP LOCKED`. The new transaction advisory lock serializes queue admission and running claims across backend instances; its SQL ran in the isolated database, but its Spring Data mapping has not been exercised against PostgreSQL. Existing `failNextExpired` marks expired RUNNING claims as interrupted after a restart. Capture storage deletes failed temporary uploads and flow extraction uses `TemporaryDirectory`; aggregate disk, CPU and memory limits require workload sizing and remain open. The 32/1 and 300/600/1200-second defaults are provisional safeguards, not measured production capacity.

Latest regression results: frontend lint, build and **118 tests** passed; the expanded non-container backend suite passed **41 tests** after the final capacity query change; development and production Compose configurations validated; frontend, backend and engine images built; the reviewed role SQL passed on the restored test database; `git diff --check` passed. The latest npm audit reported zero advisories, and `pip check` found no broken requirements in the running engine image. The earlier 84 engine tests and browser screenshots remain evidence for the earlier engine/UI code state. Approval was requested for the full Testcontainers suite because its automatic container cleanup conflicts with the instruction not to delete containers without explicit approval. The latest frontend image and analysis admission path have not received a new authenticated browser run. Available scanner commands (`gitleaks`, `trivy`, `semgrep`, `pip-audit`, `osv-scanner`, `syft`, `grype`) were absent; a high-confidence literal secret-pattern search of tracked additions and accessible Git history found no match, which is not a complete secret audit. Python lock entries still lack hashes.

All working-tree entries are inventoried below. The 18 untracked PNGs are browser evidence from isolated synthetic users; `output/playwright/admin-users.png` is superseded by `final-admin-users.png` but was retained. No `.env`, private key, model credential or capture payload appears in the working-tree file list. Review the screenshots before staging; do not treat a filename/pattern check as proof that every secret or private datum is absent. Logical commit groups for later manual review: (1) frontend redesign and icon/menu tests; (2) local/production transport, CSP and throttling; (3) packet, export and analysis capacity/timeout limits with tests; (4) immutable CI/image references; (5) database transition and security documentation; (6) administrator account reactivation and session revision tests. No commit was created.

## Prior follow-up: implementation and verification

The status in this section supersedes the initial findings below. The existing running application and its persistent database were not changed or redeployed. The code and configuration remain available for review.

| Finding | Current status | Evidence and remaining work |
| --- | --- | --- |
| WIT-SEC-01 | **PARTIALLY RESOLVED** | Default Compose binding is now loopback-only. A production override requires a Secure cookie and separate database credentials. It does not provide TLS termination or enforce HTTPS itself; the running old stack remains unchanged. Verify an operator-managed HTTPS proxy, HSTS, cookie and proxy trust end to end before production. |
| WIT-SEC-02 | **PARTIALLY RESOLVED** | Flyway V1–V12 and selected real application operations worked with distinct non-superuser migration/runtime roles in a separate tmpfs-backed PostgreSQL database. The existing database still uses its original role. Ownership transfer, full privilege minimization, backup/restore verification and approval remain outstanding; see [database role transition plan](database-role-transition.md). |
| WIT-SEC-03 | **PARTIALLY RESOLVED** | Validation, preview and flow extraction now share a configurable default cap of 250,000 packets; filtered CSV export defaults to 10,000 rows and returns a controlled 413 above the limit. Small synthetic regression tests pass. These provisional limits are not production sizing evidence. Queue depth, aggregate disk use, multi-instance concurrency and hard CPU/memory ceilings remain open. |
| WIT-SEC-04 | **PARTIALLY RESOLVED** | An isolated Nginx instance limited direct-peer login attempts to 5/minute with a burst of 5; repeated requests with spoofed forwarded IPs received 429. This covers successes as well as failures, is per instance and may group clients behind a proxy/NAT. Direct backend access and multi-instance coordination need separate controls. |
| WIT-SEC-05 | **PARTIALLY RESOLVED** | Nginx sends a policy restricting scripts and connections to self, blocking objects and framing; inline script and unsafe-eval are not allowed. Inline styles remain allowed for the existing results chart. Isolated Chromium checks of both roles, dialogs, captures and synthetic results recorded no CSP violations. Optional documentation UI and a real production HTTPS deployment remain unverified. |
| WIT-SEC-06 | **PARTIALLY RESOLVED** | GitHub action tags were resolved through GitHub's API to commit SHAs and pinned; existing base-image tags were resolved to registry manifest digests and pinned without upgrading versions. Python dependency hashes, Maven/Python advisory scanning and image vulnerability scanning remain unverified. |

The account control is now in the sidebar for both roles; it supports outside click, Escape and focus restoration, remains available when collapsed/on mobile, and uses the existing CSRF-protected logout. ADMIN can navigate to existing user management; there is no regular-user account-management endpoint, so none was invented. Dashboard capture import and history links now have button styling and local SVG icons.

An isolated browser run used synthetic users A and B, an ADMIN and additional synthetic test data. It verified user/admin navigation, account menu, desktop/collapsed/tablet/mobile rendering, keyboard Tab and Escape/focus restoration, capture import and preview, missing-CSRF rejection, foreign capture/result/CSV denial, administrator restrictions, disabled-session rejection and logout. Known and nonexistent accounts produced the same rejected login response. A clearly labelled synthetic completed analysis with zero predictions was inserted **only in the isolated test database** to verify history, filtering and CSV download; no actual model prediction was fabricated. With no approved model, analysis submission reported unavailable. A focused console check found no unexpected errors on login, account menu and synthetic results; anonymous 401 and missing favicon requests were known expected responses. Final-image screenshots are in `output/playwright/`. There is no account-settings feature to validate, and a real model-driven analysis, nonempty result pagination/export and full accessibility audit remain unverified.

Validation after the follow-up: frontend lint, build and 117 tests passed; 84 engine tests passed in a separate network-disabled container; 39 backend non-container tests passed, including bounded-export and packet-limit regressions; the isolated Nginx policy/throttling regression passed; both Compose configurations validated. The latest npm audit reported zero advisories. A prior parallel frontend run had one timeout in an existing session test; its targeted rerun and subsequent full suite passed. Full Docker-backed Maven integration tests were not run because their automatic container cleanup conflicts with the instruction not to delete containers without explicit approval. The temporary test stack, its test volumes and test containers were retained rather than deleted. No dependency was added, removed or upgraded; Python hashes and complete dependency vulnerability scans are still outstanding.

This is a scoped, evidence-based review, not a certification or a complete ASVS assessment. It covers the source and configuration visible in this checkout, selected automated tests, and limited read-only checks against the local stack. It does not establish that a control is safe in every deployment. References: [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction/), [OWASP ASVS 5.0](https://asvs.owasp.org/), [OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/), and, where applicable, [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/).

## Snapshot and threat model

- Baseline: `main`, commit `bc9b113`, with pre-existing uncommitted frontend work. The current frontend uses React, React Router, Vite and JavaScript, not TypeScript. Spring Boot/Java 21 uses PostgreSQL-backed asynchronous workers. FastAPI uses Scapy, CICFlowMeter and CatBoost. Compose runs Nginx, Spring, FastAPI and PostgreSQL. RabbitMQ, Redis and SSE application endpoints were not found.
- Implemented: session login/logout, ADMIN user creation/list/update/deactivation, USER capture import/validation/preview, asynchronous submission and history, results/filtering/export. Model operation depends on approved artifacts; SHAP API, reactivation and permanent deletion are not implemented. Documentation includes obsolete statements about the engine, so source is authoritative.
- Assets: credentials and sessions, capture content and derived flows, predictions, model artifacts, database contents, internal bearer token and service availability. Actors: anonymous client, authenticated USER, ADMIN, backend, engine, database, operator and CI. Boundaries: browser to Nginx/Spring; Spring to engine over bearer-authenticated internal HTTP; each service to shared volumes and database; external dependency registries and model-artifact provisioning.
- Attacker-controlled inputs include credentials, filenames and PCAP data, API parameters and submitted file content. The model output is another trust boundary. This review did not perform denial-of-service or destructive exploitation.
- No application LLM, RAG, agent, prompt or tool-calling integration was found in the inspected runtime code. Runtime LLM prompt injection is **NOT APPLICABLE** to that implementation. Repository instruction searches did not identify a confirmed malicious agent instruction; this is not an exhaustive review of binary datasets, remote issues or dependency documentation.

## Initial findings and remediation priorities

**WIT-SEC-01 — HIGH — Plain HTTP and non-Secure session cookie on a publicly bound development port; CWE-319, CWE-614; FAIL for an untrusted network.** `compose.yml:8-9` publishes Nginx on all host interfaces; `infrastructure/nginx/default.conf:6-9` listens on HTTP; `backend/src/main/resources/application.yml:20-27` does not require `Secure`. The running instance confirmed `0.0.0.0:3000` and a cookie with `HttpOnly; SameSite=Lax`, without `Secure`. Network observers able to reach the port could observe credentials or hijack sessions. Restrict development binding to loopback and design TLS termination, trusted forwarding, `Secure` cookies and HSTS for deployment; verify with an HTTPS integration test. **Open:** changing bind/TLS behavior requires a deployment decision and may affect existing access.

**WIT-SEC-02 — HIGH — Application connects using the PostgreSQL bootstrap account; CWE-250; FAIL for least privilege.** `compose.yml:24-26,75-78` passes the same `POSTGRES_USER` to PostgreSQL and Spring. The [official image](https://hub.docker.com/_/postgres) creates that account as a superuser on fresh initialization; a read-only query against the running database confirmed the configured account has `rolsuper=true`. A compromised backend would have broad database privileges. Introduce distinct migration/bootstrap and restricted runtime roles, verify grants and migrate existing deployments with an approved operational plan. **Open:** role changes affect persistent data and deployment configuration and were not attempted.

**WIT-SEC-03 — HIGH — Processing and export have no demonstrated end-to-end resource ceiling; CWE-400; FAIL for bounded processing.** The upload size is limited, but `engine/app/main.py:398-402,520-524` reads all packets during preview/validation; `engine/app/services/flow_extractor_worker.py:28-38` processes all packets; `backend/src/main/java/com/witness/backend/analysis/service/AnalysisResultsReader.java:57-71` builds an entire CSV in memory. `flow_extractor.py` has a subprocess timeout, but that does not bound every request or memory use. A permitted user could cause high resource consumption; practical exploit thresholds were not tested. This change streams the worker's CSV row count instead of materializing a second full list (`flow_extractor_worker.py:45-49`), reducing one allocation only. **Partially mitigated; open:** agree on quotas, concurrency, CPU/memory/time limits and streaming/export limits, then test bounded workloads in isolation.

**WIT-SEC-04 — MEDIUM — No application login throttling found; CWE-307; FAIL for a repository-provided anti-automation control.** The login configuration in `SecurityConfiguration.java:49-60` has no rate/lockout policy, and no corresponding Nginx limit was found. This permits repeated attempts unless a separate upstream control exists; external controls and realistic attack rates were not tested. Add an agreed rate-limiting and monitoring policy that avoids account-lockout denial of service, and test it without targeting production. **Open:** requires an operational security decision.

**WIT-SEC-05 — MEDIUM — No Content Security Policy observed; CWE-693; FAIL for CSP defense in depth.** No CSP is configured in `infrastructure/nginx/default.conf` or Spring security configuration; a live anonymous API response lacked the header. This does not establish an XSS vulnerability, but reduces containment if one occurs. Develop and test a restrictive CSP against the application and optional API documentation before deployment. Existing Spring responses returned `X-Frame-Options: DENY` and no-store caching. **Open:** policy compatibility and production proxy configuration were not verified.

**WIT-SEC-06 — MEDIUM — Mutable supply-chain references; CWE-829; FAIL for immutable build inputs.** `.github/workflows/ci.yml:29,32,58,61,83,86` uses action tags rather than immutable SHAs; Dockerfiles and `compose.yml:74` use version tags rather than digests. Python lock entries are pinned by version but have no hashes. An altered upstream tag or artifact could change future builds. Review and pin action commits and image digests, add Python hashes where feasible, and establish an update process. GitHub describes [full-SHA pinning](https://docs.github.com/en/enterprise-cloud%40latest/actions/reference/security/secure-use) as immutable action referencing. **Open:** dependency updates were not made without review.

## Coverage matrix

Statuses refer only to the stated control, not the whole domain.

| Domain | Evidence and status | Remaining verification |
| --- | --- | --- |
| Authentication/session | **PASS:** isolated login, generic known/unknown-account failures, CSRF rejection, server-side logout/session invalidation, and disabled-account rejection were browser-tested. **PARTIAL:** WIT-SEC-01/04; production Secure cookie/TLS and shared throttling are not deployed. | Session fixation analysis, production proxy/cookie verification, and multi-instance rate limiting. |
| Authorization | **PASS for exercised paths:** USER A was denied admin endpoints; ADMIN was denied user capture data; USER B could not access A's capture, results or CSV; anonymous and logged-out requests were rejected. | This is not exhaustive authorization coverage for every endpoint, ownership edge case or SSE route. |
| Injection/browser | **PASS for reviewed paths:** normal React text rendering; no matching `dangerouslySetInnerHTML`, browser credential storage or `eval`; restrictive CSP was exercised in Chromium without violations on tested pages; CSV escaping reviewed. | Spreadsheet-specific formula behavior, complete XSS/SQL/SSRF testing, redirects, response headers and history-secret review. |
| Upload | **PASS for exercised checks:** extension/signature checks, generated storage keys, bounded packet processing and malformed synthetic capture regressions; isolated browser upload and preview succeeded. **PARTIAL:** WIT-SEC-03. | Aggregate upload/disk quotas, concurrent processing, race/symlink exploitation and exhaustion remain unverified. |
| ML engine | **PASS for source/tests:** internal bearer comparison, path/key validation, manifest/artifact hashes, schema and finite-number checks; 84 isolated engine tests passed. | Artifact provenance, adversarial robustness, parser/resource exhaustion; pickle/joblib remains safe only for trusted verified artifacts. No approved model was available for live inference. |
| LLM/agent | **NOT APPLICABLE:** no runtime LLM/agent integration found. | Full external issue, binary dataset and dependency-documentation review not performed. |
| REST and data | **PASS:** DTO checks, owner-filtered results and bounded page sizes in source. **FAIL:** WIT-SEC-02/03. | Independent tests of every authorization path, transaction races, backups, retention and role grants. |
| RabbitMQ / Redis / SSE | **NOT APPLICABLE** to the observed runtime implementation. Nginx includes a future SSE proxy rule but no SSE controller was found. | Reassess if those services or routes are added. |
| Containers/infrastructure | **PASS:** backend and engine run as non-root; database and engine ports are not published by default; read-only cross-service mounts and health checks exist. **FAIL:** WIT-SEC-01/02/06. | Running opt-in docs override publishes engine on loopback; capabilities, runtime isolation and image CVEs need further review. |
| Secrets/supply chain | **PASS:** `.env` and key patterns are ignored/excluded from build context; tracked secret filename and targeted history searches found no matching files; CI token permission is read-only. `npm audit` reported zero advisories. **FAIL:** WIT-SEC-06. | No exhaustive secret scan, full Git-history content review, image scanner or Maven/Python CVE scan was available. Do not interpret zero npm advisories as proof of safety. |

## Dependency review

No dependencies were added, removed or upgraded. The npm lockfile has 248 package entries, integrity metadata for all entries with resolved URLs and one install-script marker (`fsevents`, an optional platform-specific dependency). `npm ls --all` reported no dependency problems, and `npm audit` reported zero advisories at review time. Maven's offline dependency tree resolved with warnings for unrelated unavailable plugin metadata. The existing engine image passed `pip check`; Python's lockfile and Maven dependencies did not receive a vulnerability-database scan. No package was removed based solely on an import search. Base image vulnerability status, package maintenance status and complete transitive provenance remain unverified.

## Initial validation and limits

- `npm run lint`, `npm test -- --reporter=dot`: 113 tests passed with no React `act` warnings after waiting for dashboard loads; `npm run build` passed. JavaScript project has no TypeScript configuration/type-check script.
- `mvn -o -B -ntp dependency:tree` and compilation passed. A sandboxed full `mvn ... test` failed because local sockets, JVM agent attachment and Docker were unavailable. A non-container subset rerun outside the sandbox passed 37 tests. PostgreSQL Testcontainers authorization/integration tests were not rerun: their automatic container cleanup conflicts with the instruction not to delete containers without explicit approval.
- Host Python lacked engine dependencies. An isolated `witness-engine:latest` container with read-only source, no network and temporary writable working directory ran 82 tests successfully. Its image was pre-existing, so this validates the mounted source against that installed dependency set. The isolated test containers were left stopped rather than deleted.
- `docker compose config --quiet`, `git diff --check`, `npm ls --all`, `npm audit --json`, and engine `pip check` passed. No dedicated SAST, image or Maven/Python vulnerability scanner was installed. Targeted source searches and manual review are not exhaustive static analysis.
- Anonymous read-only HTTP requests to `/api/auth/me`, `/api/admin/users`, `/api/captures`, `/api/analyses` and a CSV export returned 401. Chromium checked login layout at 390×844 and 1440×900, password visibility and empty-form validation using the running backend. No authenticated user/admin or capture/result workflow was exercised; no test credentials or application data were created or changed.
- The original working-tree changes were preserved. No deployment, schema changes, secret rotation or remote Git changes were performed.

## Working-tree files

The following files are modified or untracked in the final working tree. This includes the pre-existing frontend redesign that was present at the start; it is not a claim that every listed file originated in this follow-up.

```text
.env.example
.github/workflows/ci.yml
backend/Dockerfile
backend/src/main/java/com/witness/backend/analysis/controller/AnalysisExceptionHandler.java
backend/src/main/java/com/witness/backend/analysis/repository/AnalysisRepository.java
backend/src/main/java/com/witness/backend/analysis/service/AnalysisEngineClient.java
backend/src/main/java/com/witness/backend/analysis/service/AnalysisLifecycleService.java
backend/src/main/java/com/witness/backend/analysis/service/AnalysisResultsReader.java
backend/src/main/java/com/witness/backend/analysis/service/AnalysisSubmissionException.java
backend/src/main/java/com/witness/backend/analysis/service/AnalysisSubmissionService.java
backend/src/main/java/com/witness/backend/analysis/service/EngineAnalysisObservationPreparer.java
backend/src/main/java/com/witness/backend/identity/AuthenticatedUser.java
backend/src/main/java/com/witness/backend/identity/controller/UserManagementController.java
backend/src/main/java/com/witness/backend/identity/model/User.java
backend/src/main/java/com/witness/backend/identity/service/AuthenticatedUserResolverService.java
backend/src/main/java/com/witness/backend/identity/service/DatabaseUserDetailsService.java
backend/src/main/java/com/witness/backend/identity/service/UserManagementService.java
backend/src/main/java/com/witness/backend/shared/security/AccountStatusFilter.java
backend/src/main/java/com/witness/backend/capture/service/CaptureValidationErrorCode.java
backend/src/main/resources/application.yml
backend/src/test/java/com/witness/backend/analysis/service/AnalysisResultsReaderLimitTests.java
backend/src/test/java/com/witness/backend/analysis/service/AnalysisEngineClientTests.java
backend/src/test/java/com/witness/backend/analysis/service/AnalysisLifecycleTests.java
backend/src/test/java/com/witness/backend/analysis/service/AnalysisSubmissionServiceTests.java
backend/src/test/java/com/witness/backend/analysis/service/EngineAnalysisObservationPreparerTests.java
backend/src/test/java/com/witness/backend/ApiDocumentationIntegrationTests.java
backend/src/test/java/com/witness/backend/AuthenticationIntegrationTests.java
backend/src/test/java/com/witness/backend/identity/model/UserStatusTests.java
backend/src/test/java/com/witness/backend/shared/security/AccountStatusFilterTests.java
backend/src/test/java/com/witness/backend/capture/service/CaptureValidationServiceTests.java
compose.yml
compose.production.yml
docs/database-role-transition.md
docs/security-review-2026-12-17.md
engine/Dockerfile
engine/app/main.py
engine/app/services/flow_extractor_worker.py
engine/app/services/limits.py
engine/tests/test_capture_preview.py
engine/tests/test_flow_extractor.py
frontend/Dockerfile
frontend/README.md
frontend/src/App.jsx
frontend/src/components/CreateUserForm.jsx
frontend/src/components/LoginForm.jsx
frontend/src/components/LoginForm.test.jsx
frontend/src/components/ModalDialog.jsx
frontend/src/components/captures/CaptureImportForm.jsx
frontend/src/components/captures/CaptureList.jsx
frontend/src/components/captures/CaptureWorkspace.css
frontend/src/components/captures/CaptureWorkspace.jsx
frontend/src/components/captures/CaptureWorkspace.test.jsx
frontend/src/components/layout/AccountMenu.jsx
frontend/src/components/layout/DashboardLayout.css
frontend/src/components/layout/DashboardLayout.jsx
frontend/src/components/layout/UserPageShell.jsx
frontend/src/components/layout/WorkspaceIcon.jsx
frontend/src/index.css
frontend/src/pages/AccountPage.test.jsx
frontend/src/pages/AdminDashboard.jsx
frontend/src/pages/AdminUsersPage.jsx
frontend/src/pages/AdminUsersPage.test.jsx
frontend/src/pages/AnalysisHistoryPage.jsx
frontend/src/pages/AnalysisHistoryPage.test.jsx
frontend/src/pages/AnalysisResultsPage.css
frontend/src/pages/AnalysisResultsPage.jsx
frontend/src/pages/CapturesPage.jsx
frontend/src/pages/UserDashboard.jsx
frontend/src/pages/WorkspacePages.css
frontend/src/services/analysisResultsService.js
frontend/src/services/analysisResultsService.test.js
frontend/src/services/analysisService.js
frontend/src/services/analysisService.test.js
frontend/src/services/captureService.js
frontend/src/services/sessionService.js
frontend/src/services/sessionService.test.js
frontend/src/services/userManagementService.js
frontend/src/services/userManagementService.test.js
frontend/src/test/setup.js
infrastructure/nginx/default.conf
output/playwright/admin-users-actions-mobile.png
output/playwright/admin-users-actions.png
output/playwright/admin-users-activated.png
output/playwright/admin-users-deactivated.png
output/playwright/admin-users.png
output/playwright/analysis-history.png
output/playwright/analysis-results.png
output/playwright/capture-preview.png
output/playwright/final-admin-menu.png
output/playwright/final-admin-users.png
output/playwright/final-results.png
output/playwright/final-user-actions.png
output/playwright/final-user-mobile-menu.png
output/playwright/user-account-menu.png
output/playwright/user-collapsed-menu.png
output/playwright/user-dashboard.png
output/playwright/user-mobile-menu.png
output/playwright/user-tablet.png
scripts/check_nginx_security.py
```
