# WITNESS Backend

The backend targets Java 21 with Spring Boot 4.2.0 and Spring Modulith 2.2.0.
The Maven Wrapper is pinned to 3.9.16.

Run the existing backend tests from this directory:

```bash
./mvnw -B -ntp clean verify
```

Compose sets `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, and
`SPRING_DATASOURCE_PASSWORD` from the root PostgreSQL variables. The internal
engine URL is `http://engine:8000`.

Flyway reads SQL files from the repository's single migration source,
`database/migrations/`, packaged at `classpath:db/migration`. The migrations
create the persistence schema, indexes and lifecycle constraints. Hibernate uses
`ddl-auto=validate`, and Open EntityManager in View is disabled.

## Package layout

Business functionality is organized by module first, then by implementation
layer. Spring Modulith treats the direct packages under
`com.witness.backend` as modules; their nested packages are internal details.

```text
com.witness.backend
├── identity/{controller,dto,model,repository,service}
├── capture/{controller,dto,model,repository,service,storage}
├── analysis/{model,repository}
├── explanation/{model,repository}
├── modelregistry/{model,repository}
├── audit/{model,repository}
├── integration/
├── reporting/
└── shared/security/{config,controller}
```

`analysis.PredictionLabel` remains at the analysis module root because the
explanation module uses it as a narrow public module type. Other entities,
repositories, DTOs, controllers, and configuration classes remain inside their
own module packages. The `integration` and `reporting` modules currently contain
their module descriptors only; no empty implementation layers are created.
The application class remains at `com.witness.backend`, so component, JPA and
repository scanning continue to include all nested packages.

Run `./mvnw -B -ntp clean verify` from this directory to build the backend and
run its PostgreSQL Testcontainers persistence tests. Docker must be available
for those tests. See [../docs/database.md](../docs/database.md) for the schema,
module mapping, migration workflow, and JavaDoc instructions.

The backend health endpoint is `/actuator/health` and is internal to the
Compose network. See [../docs/infrastructure.md](../docs/infrastructure.md)
for startup and troubleshooting instructions.

## Authentication and logout — US01 / US02

Authentication uses Spring Security with server-side HTTP sessions.

The session cookie is HttpOnly and SameSite=Lax. Sessions expire after 30 minutes of inactivity.

### API

| Method | Endpoint | Result |
| --- | --- | --- |
| GET | `/api/auth/csrf` | Returns the CSRF token and its header name. |
| POST | `/api/auth/login` | Returns 204 on success, 401 for invalid credentials or disabled accounts, and 403 for missing or invalid CSRF protection. |
| GET | `/api/auth/me` | Returns the current account, or 401 when authentication is required. |
| PUT | `/api/auth/me` | Updates the current ADMIN or USER account's email and name; requires a session and CSRF token. Returns the safe profile and invalidates the session. |
| GET | `/api/admin/services/health` | ADMIN-only availability of the application and analysis engine. Returns allowlisted states, reasons and check times; probes are cached for 10 seconds. |
| GET | `/api/admin/models/evaluations` | ADMIN-only persisted evaluation metrics, per-class support, and `["ATTACK", "BENIGN"]` confusion matrix for the active or requested `modelVersionId`. |
| GET | `/api/admin/models/current` | ADMIN-only snapshot of active PostgreSQL model metadata, registered model versions, optional expected deployment version, and live ML engine runtime model status. |
| POST | `/api/auth/logout` | Returns 204, invalidates the session, clears the `JSESSIONID` cookie, and clears the security context. |

The service availability API uses the local Actuator health aggregate and the engine's `/health` status code. Each probe has a two-second limit. A failed or timed-out check is `UNKNOWN`; a reported unhealthy check is `DOWN`. The response never includes internal URLs, dependency details or model information. Engine availability does not indicate model readiness.

Login requests use `application/x-www-form-urlencoded` with the fields `email` and `password`.

Before login, obtain a token from `/api/auth/csrf`. Send it using the returned `headerName` and retain the session cookie between requests.

Logout also requires a CSRF token from `/api/auth/csrf`, sent in the returned header, and the current session cookie. It accepts authenticated and unauthenticated requests with a valid token, so a repeated logout returns 204. A missing or invalid token returns 403. After logout, the previous session identifier no longer authenticates requests.

Authentication failures return an HTTP status without a response body. The frontend displays the same generic message for an unknown account, an incorrect password, or a disabled account.

The account response contains only `id`, `email`, `firstName`, `lastName`, and `role`. Passwords and password hashes are never returned.

### Accounts and permissions

Accounts are loaded from PostgreSQL through `UserRepository`. Email lookup is case-insensitive, and disabled accounts cannot log in.

Password hashes must be generated with the configured `PasswordEncoder`. Its default encoding uses the `{bcrypt}` prefix followed by the BCrypt hash.

Routes under `/api/admin/**` require the ADMIN role. Other protected requests require ADMIN or USER. The health endpoint remains public.

The `init` profile is reserved for initialization checks. Database-backed authentication requires the normal application profile.

## User account creation — US04

An authenticated ADMIN can create an active USER account with:

```text
POST /api/admin/users
Content-Type: application/json
X-CSRF-TOKEN: <session CSRF token>
```

The JSON request contains `email`, `firstName`, `lastName`, and `password`.
The email is trimmed, lowercased, validated, and checked case-insensitively for
duplicates. The password must contain 8 to 72 characters and is encoded with
the configured `PasswordEncoder` before persistence. The backend always sets
the role to `USER` and the account to active.

The endpoint returns `201 Created` with the safe account profile. Invalid
fields return `400 Bad Request` with field-level messages; duplicate email
returns `409 Conflict`. The response and validation errors never contain the
submitted password or its hash. Anonymous requests receive `401`, and USER
accounts receive `403`.

`AuthenticationIntegrationTests` verifies the ADMIN authorization, successful
creation and subsequent login, field validation, duplicate emails, role and
active defaults, and the absence of credentials from responses.

### Authentication tests

With Docker running, execute from `backend/`:

```bash
./mvnw -B -ntp -Dtest=AuthenticationIntegrationTests test
```

The logout tests verify ADMIN and USER sessions, session invalidation, stale session rejection, CSRF enforcement, repeated and unauthenticated logout, and login after logout.

The tests cover successful USER and ADMIN login, account responses, role restrictions, invalid credentials, disabled accounts, empty or invalid credentials, and CSRF protection.

Testcontainers creates an isolated PostgreSQL database for these tests. Its test accounts are separate from accounts used for manual browser tests in the local Compose database.

## Data isolation (US03 / WIT-3)

- Every route except `/actuator/health` and `GET /api/auth/csrf` requires a logged-in USER or ADMIN (401 otherwise).
- `/api/admin/**` is reserved for ADMIN (403 for USER).
- The login session carries an `AuthenticatedUser` (account id + role). Controllers read it with `@AuthenticationPrincipal AuthenticatedUser user`; they must never trust a user id sent by the client.
- To expose user-owned data, load the resource and call `OwnershipPolicy.requireOwner(user, resource.getOwnerId())`.
- A resource owned by someone else returns **404** (not 403), so its existence is not revealed.
- ADMIN has **no implicit access** to user-owned data. Any ADMIN access must be an explicit, separate operation under `/api/admin/**`.

## Capture preview and statistics — US08

`GET /api/captures/{id}/preview` returns a packet-oriented view for an owned
capture whose status is `AVAILABLE`. The controller obtains the owner from the
authenticated session; a missing, deleted, or foreign capture returns `404`.
Pending captures return `409` and are never sent to the engine. WIT-7 remains
the only workflow that can validate a capture and make it available.

The backend sends only the stored server-generated key and persisted byte size
to the internal engine. The engine is not published to the host, validates the
key and file size against its read-only capture volume, and streams the capture
to calculate complete-dataset totals. The response includes at most the first
50 packets, with original capture metadata remaining in the existing capture
API. It does not expose storage paths or raw packet bytes.

Preview columns are packet number, UTC timestamp, source IP, destination IP,
protocol, and captured packet length. `missingValues` counts unavailable
timestamp, source/destination address, and protocol cells across all packets.
The summary includes total packets, columns, missing values, captured bytes,
protocol distribution, and minimum, maximum, mean, and population standard
deviation of packet lengths. Empty captures return zero observations and null
numeric measures. These are packet statistics, not network-flow statistics.

WIT-6 imports remain `PENDING_VALIDATION`; no preview is available until the
validation workflow described below has succeeded. Integration tests exercise
owner, foreign-user, anonymous, pending, and available-capture behavior. Run
the backend tests with Docker available:

```bash
./mvnw -B -ntp -Dtest=CaptureApiIntegrationTests,CapturePreviewServiceTests,CaptureServiceCleanupTests test
```

## Capture validation lifecycle — US07

The database-backed `CaptureValidationWorker` claims one pending capture at a
time using PostgreSQL `FOR UPDATE SKIP LOCKED`. It calls the internal FastAPI
endpoint with only the server-generated storage key, recorded size, and
SHA-256. The engine verifies file readability, size and digest, then parses the
complete PCAP/PCAPNG stream with Scapy and counts packets without retaining the
packet list. Non-IP traffic and snaplen-truncated packet payloads are accepted;
validation does not perform flow extraction or model compatibility checks.

```text
PENDING_VALIDATION -> VALIDATING -> AVAILABLE
                              \-> REJECTED
                              \-> PENDING_VALIDATION (retry delay)
                              \-> VALIDATION_FAILED (retry exhaustion)
```

Content and integrity failures are permanently `REJECTED`. Transient engine or
storage failures are retried up to three total attempts with 1- and 2-second
backoffs; exhaustion becomes `VALIDATION_FAILED`. Attempts, completion time,
Scapy version, successful packet count, allowlisted error code, and retryable
flag are stored on the capture. Raw exceptions, paths, and packet payloads are
never persisted or returned. There is no user retry endpoint.

Each claim has a 30-minute lease (the engine HTTP read timeout is 20 minutes).
The worker recovers expired claims during its next database poll: attempts
below three return to the queue after a 2-second recovery delay; an expired
third attempt becomes `VALIDATION_FAILED`. Completion updates match the active status, attempt
number, and unexpired lease, so stale workers cannot overwrite newer states or
mark a deleted capture available. `DELETED` is terminal. The capture volume is
mounted read-only in the engine, and the engine port is not published to the
host.

Spring-to-engine requests use a bearer token configured through
`WITNESS_ENGINE_INTERNAL_TOKEN` in the ignored root `.env`. Generate a random
value in Windows PowerShell with:

```powershell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
[BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
```

The engine fails closed if the token is absent; the credential is not sent to
browser clients.

## Admin account statistics export — WIT-71

`GET /api/admin/statistics/accounts` returns all-time counts for current managed
USER accounts, split into total, active and inactive. The admin dashboard displays
the same counts and passes the returned `snapshot` to
`GET /api/admin/statistics/accounts/export.csv?snapshot=<snapshot>`.
A changed count returns 409 so the dashboard can ask the administrator to refresh.
An admin can omit the snapshot to export the latest counts directly.

The UTF-8 CSV contains one aggregate row with the period, UTC generation time and
three counts. An empty platform returns a row with three zeroes. Both endpoints
require an active ADMIN session and return 401 without a session or 403 for
a USER session.
