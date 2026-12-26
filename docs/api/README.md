# WIT-43 — Detection API contracts

The [WIT-58 XAI v1 contract](xai/v1/README.md) defines the public and internal explanation APIs, scientific conventions and shared synthetic fixtures. The Spring gateway requests and saves individual SHAP and LIME explanations. The [local integration report](../testing/wit-49-xai-integration-performance.md) describes the required profile, retained features, and a verified replay.

The **generated** Spring Boot `/v3/api-docs` and FastAPI `/openapi.json`
documents are the source of truth for implemented endpoints. The
[browser–backend snapshot](frontend-backend.openapi.yaml) and
[backend–engine snapshot](backend-engine.openapi.yaml) preserve the focused
WIT-43 detection contracts; they are historical references, not a second
maintained list of every route. The [original preparation proposal](proposed.md)
is retained for history; the generated FastAPI specification includes the route.
The existing [backend authentication guide](../../backend/README.md)
and [AI architecture notes](../ai-architecture.md) cover adjacent workflows.
Examples in the engine specification assume a model manifest with the two
illustrative features shown; a real request must contain **every** feature in
the loaded manifest, with finite numbers.

## Implemented surface and planned integration

| Boundary | Operation | State | Responsibility |
| --- | --- | --- | --- |
| React → Spring Boot | `POST /api/analyses/{analysisId}/explanations` | Implemented | Validate ownership, completion and input provenance, compute the requested explanation and persist the successful snapshot. |
| React → Spring Boot | `POST /api/analyses` | Implemented (WIT-10) | Admit an owned `AVAILABLE` capture, select the active evaluated model, persist `PENDING`, return `202`. |
| Spring Boot → FastAPI | `POST /internal/predictions/classify` | Implemented (WIT-11) | Classify already prepared observations using the loaded manifest. |
| Spring Boot → FastAPI | `GET /internal/analysis-readiness` | Implemented (WIT-14) | Authenticate the worker and confirm the loaded pipeline matches the active evaluated model. |
| Spring Boot → FastAPI | `POST /internal/captures/{storageKey}/observations` | Implemented (WIT-14) | Verify stored capture size and SHA-256, extract flows and prepare version-compatible features. |
| React → Spring Boot | `GET /api/analyses/{analysisId}/results`, `GET /api/analyses/captures/{captureId}/latest-results` | Implemented (WIT-12) | Return a page of completed predictions to the owner. |
| React → Spring Boot | `GET /api/analyses?page=0` | Implemented (WIT-20) | List the signed-in user's analyses from newest to oldest. |
| React → Spring Boot | `GET /api/admin/analyses?page=0` | Implemented (WIT-24) | List analysis job metadata across the platform for administrators. |
| React → Spring Boot | `GET /api/analyses/{analysisId}/results/export.csv` | Implemented (WIT-21) | Export the owner's completed predictions matching the selected filter. |

Capture import, validation, preview and authentication already have separate
contracts in [backend/README.md](../../backend/README.md). React currently uses
`apiRequest` with cookies to read capture and analysis results and
`getCsrfHeaders` for capture actions that write data. Its API base URL defaults to `/api`;
the Compose Nginx proxy forwards that path to Spring Boot, while
`ENGINE_BASE_URL` points Spring Boot to `http://engine:8000`. The browser
must never call FastAPI.

### Browser conventions

An authenticated **USER** sends `JSESSIONID` and `Accept: application/json`.
Analysis submissions also send `Content-Type: application/json` and the CSRF
header returned by `GET /api/auth/csrf`. An ADMIN session can read the platform
job history through the admin endpoint. Capture access, personal history,
predictions, CSV exports and explanations require the owning USER session.
Spring Security returns `401` without a session and `403` for denied role
or CSRF; CSRF errors may have no analysis JSON body. Spring's analysis handler
uses `{"code":"...","message":"..."}` for its business errors. An owned capture
must be `AVAILABLE`; missing, deleted and foreign captures all yield `404`.
The database uniqueness constraint also prevents concurrent open analyses for
one capture. `MODEL_UNAVAILABLE` means no active model with a recorded
evaluation in PostgreSQL; it does **not** prove that FastAPI has loaded it.

`202 Accepted` confirms the committed `PENDING` row and initial event. It
does not include a result, a polling URL, or a completion estimate. The
WIT-12 results routes check ownership and return only completed predictions.
See the [results example and persistence notes](../analysis-api.md#reading-completed-predictions-wit-12).

The persistence component commits predictions in the same transaction as
`COMPLETED` and its event. The worker checks authenticated engine readiness
and the active evaluated PostgreSQL model version before claiming a job.
Capture preparation verifies the stored file and applies the loaded model's
feature contract. Without an approved model, the worker leaves jobs pending.

WIT-14 extends those pages with capture and model identifiers, version, committed
counts, observation IDs, malicious probability, and optional network metadata.
Each page contains at most 50 predictions. Missing and foreign analyses share
`404`; non-completed or incomplete results return `409`.

Personal history uses a zero-based `page` parameter and returns
`{ page, hasNext, analyses }`, with up to 25 entries per page and no filters.
Each entry contains `id`, `captureId`, `captureName`, `createdAt` (the request
time in UTC), and `status` (`PENDING`, `RUNNING`, `COMPLETED`, or `FAILED`).
The backend derives the owner from the session. An empty history returns
`200` with an empty `analyses` array. The dashboard links completed entries
to their saved results by analysis ID.

The administration workspace links to **Analysis history**. Its
`GET /api/admin/analyses?page=0` endpoint returns `{ page, hasNext, analyses }`
with at most 25 jobs per page, ordered by request time and then ID, newest first.
Each job contains the analysis `id`, `createdAt` in UTC and lifecycle `status`.
Status reports job execution. The history omits capture identifiers and
filenames, account details and prediction outputs. An empty page returns
`200` with an empty array. Invalid pages return `400`. Access requires an active
ADMIN session, with `401` for a missing or expired session and `403` for a USER.

For WIT-13, `totalFlows`, `benignFlows` and `maliciousFlows` come from the
completed analysis record and cover every page. The results reader checks them
against all persisted prediction rows: counts must be nonnegative,
`totalFlows = benignFlows + maliciousFlows`, and the per-label
counts must match persisted `BENIGN` and `MALICIOUS` rows. The UI shows
`BENIGN` as Normal and `MALICIOUS` as Suspicious. It renders a final summary
only for a coherent completed response; `409` leaves it unavailable. The
capture route identifies the selected completed analysis with `analysisId`,
which anchors later pages. Suspicious is a model prediction, not a confirmed
attack; model scores are uncalibrated and errors remain possible.

WIT-21 adds `filter=all|normal|suspicious` to both results routes. The default
is `all`. The response includes the selected `filter`; `totalElements` and
`totalPages` describe only matching predictions, while `totalFlows`,
`benignFlows` and `maliciousFlows` still describe the complete analysis.
Predictions remain ordered by `flowIndex` and paged in groups of 50. A filter
with no matches returns an empty page and zero matching elements.

`GET /api/analyses/{analysisId}/results/export.csv?filter=suspicious` returns
every matching observation in that same order, including those on later pages.
The UTF-8 CSV has the header
`observation_id,classification,predicted_class,score`; the score is blank when
unavailable. Text fields are quoted, embedded quotes are doubled, and values
that start with spreadsheet formula characters receive a leading apostrophe.
The file contains only its header when the filter has no matches. A USER session
is required. Missing or foreign analysis IDs return `404`; an unfinished,
failed or incomplete analysis returns `409`; an invalid filter returns `400`.
ADMIN has no implicit access to this export.

### Internal conventions

Spring Boot alone sends `Authorization: Bearer <internal token>` and JSON to
FastAPI over the Compose network. The token is supplied by
`WITNESS_ENGINE_INTERNAL_TOKEN`; the engine returns `503` when no token is
configured and `401` for an invalid or absent token. FastAPI business errors
use `{"detail":{"code":"...","message":"..."}}`; authentication errors use
`{"detail":"..."}` and Pydantic request errors use a `detail` array. They
are **not** the browser error shape. Spring's client uses a 5-second connection
timeout and a 20-minute read timeout, maps authentication failures to
`ENGINE_AUTHENTICATION`, `422` to `ENGINE_INVALID_RESPONSE`, and other
HTTP/transport failures to `ENGINE_UNAVAILABLE`. No partial batch is accepted.

`expectedModelVersion` is the version string resolved from the selected
PostgreSQL modelVersionId. Spring now sends it on classification; FastAPI
compares it to the loaded manifest **before** inference and returns
`MODEL_VERSION_MISMATCH` (`422`) if different. Spring also checks the returned
`modelVersion`. Neither side fixes a particular version or algorithm in the
wire contract. At startup the engine requires a deployment-approved manifest
SHA-256 and model version, then verifies artifact hashes, feature order and
output labels before reporting `model_ready: true`. Model selection in
PostgreSQL remains a separate approval step (WIT-55).

Each `observationId` and nonnegative `flowIndex` must be unique. Predictions
must be in request order with the same identities. `totalObservations` must
equal both array lengths and `normalCount + suspiciousCount`; `complete` must
be true. `normal` always pairs with `BENIGN` and `Normal`;
`suspicious` pairs with `MALICIOUS` and `Suspicious`. `maliciousProbability`
and `confidence` are finite numbers in `[0,1]`; `predictedClass` is a
separate detailed model label. The probability is a model output, not a
guarantee of real-world certainty. The engine emits all of these fields. The
Spring client checks identities, version, counts, completion, the
classification/canonicalLabel pairing, a nonblank predictedClass and the
score ranges. It accepts a missing confidence. The WIT-14 persistence adapter
stores the validated predictedClass and confidence in `FlowPrediction` and
validates the optional network metadata it stores.

## Execution and persistence

```mermaid
sequenceDiagram
    actor U as React user
    participant S as AnalysisSubmissionService
    participant DB as PostgreSQL
    participant W as AnalysisWorker
    participant L as AnalysisLifecycleService
    participant X as AnalysisExecutionService
    participant R as AnalysisResultService
    participant C as AnalysisEngineClient
    participant E as FastAPI
    U->>S: POST /api/analyses {captureId}, session + CSRF
    S->>DB: Check owner/AVAILABLE + evaluated model; insert PENDING/event
    DB-->>S: Commit
    S-->>U: 202 {id, captureId, status, createdAt}
    W->>L: Poll and claim next (only when observation preparation is ready)
    L->>DB: FOR UPDATE SKIP LOCKED; RUNNING/event + deadline
    DB-->>L: Commit AnalysisClaim(id, modelVersionId, statusVersion, deadlineAt)
    W->>X: Process committed claim
    X->>R: prepare(claim) -> PreparedBatch
    R->>E: POST /internal/captures/{storageKey}/observations (Bearer, size, SHA-256, version)
    E-->>R: Verified, prepared observations or error
    X->>C: classify(batch)
    C->>E: POST /internal/predictions/classify (Bearer, expectedModelVersion)
    E-->>C: Complete predictions or error
    C-->>X: Deserialized and checked ClassificationResponse
    alt Valid complete result
        X->>L: complete(claim, counts, results, response)
        L->>DB: Lock RUNNING; persist predictions + COMPLETED/event atomically
    else Preparation, engine, validation or persistence failure
        X->>L: fail(claim, allowlisted error code)
        L->>DB: Lock RUNNING; FAILED/event
    end
    W->>L: Recover expired RUNNING claims
    L->>DB: Lock expired row; FAILED/EXECUTION_INTERRUPTED event
```

PostgreSQL is the durable job store. Submission and each lifecycle transition
use separate short transactions. Claiming uses `FOR UPDATE SKIP LOCKED`, so
workers do not contend on one pending row. `AnalysisClaim.statusVersion` and
the 20-minute `deadlineAt` reject stale completion/failure attempts under a
row lock. There is no transaction across preparation or HTTP. Expired
`RUNNING` work is marked `FAILED` on a later poll; there is no automatic
retry. `AnalysisResultService.prepare(claim)` must produce a trusted
`PreparedBatch(modelVersion, observations)` with model version matching the
claim's registry version. Each `Observation` contains `observationId`,
`flowIndex`, numeric `features`, and optional network metadata.
`DatabaseAnalysisResultService.persist(claim, response)` joins
the completion transaction and throws if any prediction cannot be saved;
otherwise `COMPLETED` and its event must not commit. The Spring client
serializes records to camelCase JSON and deserializes the engine's response.

## Model availability

Compose mounts the model directory read-only. The [local setup](../../README.md#developer-setup) configures the bundled model and its evaluated database record. Without model approval settings the engine reports `model_ready: false`.

The classification endpoint accepts prepared observations only. It cannot
receive a raw PCAP/PCAPNG and it has no fallback predictions.

## Generated documentation and Swagger UI

Documentation is disabled by default. For an **isolated local development
stack**, start Compose with `compose.docs.yml` in addition to `compose.yml`.
That override enables Springdoc and binds the engine port to loopback only;
it adds no service and does not publish engine routes through Nginx. Do not
apply it to a shared or public deployment. The normal frontend proxy still
serves `/api/**` and the React application.

From the repository root, with `.env` configured, build and start the local
documentation stack:

```sh
docker compose -f compose.yml -f compose.docs.yml up -d --build
```

| Interface | Local URL with the docs override |
| --- | --- |
| Spring Boot Swagger UI | `http://localhost:3000/swagger-ui/index.html` |
| Spring Boot OpenAPI JSON / YAML | `http://localhost:3000/v3/api-docs` / `http://localhost:3000/v3/api-docs.yaml` |
| Spring Boot user / administration groups | `http://localhost:3000/v3/api-docs/user` / `http://localhost:3000/v3/api-docs/administration` |
| FastAPI Swagger UI | `http://127.0.0.1:8000/docs` |
| FastAPI OpenAPI JSON | `http://127.0.0.1:8000/openapi.json` |

`FRONTEND_PORT` and `ENGINE_DOCS_PORT` can change the two host ports. All
Spring documentation routes require an authenticated USER or ADMIN session
and remain disabled without `WITNESS_API_DOCS_ENABLED=true`. Sign in through
the frontend first, then open Swagger UI on the same origin. The browser
sends `JSESSIONID`; Swagger's cookie scheme describes that existing session
and does not accept a separate API token. For POST, PUT or PATCH, execute
`GET /api/auth/csrf` and copy its `token` into the documented
`X-CSRF-TOKEN` header field. A new session needs a new token. USER requests
remain owner-scoped; ADMIN routes still require the ADMIN role. FastAPI's
`/docs` displays the internal Bearer scheme; use the configured token only
in a trusted local environment, never in browser-facing JavaScript.

To disable documentation and remove the engine's local host binding, recreate
the application containers without the override (the database is left running):

```sh
docker compose -f compose.yml up -d --no-deps --force-recreate engine backend frontend
```

If a documentation URL shows the React app, the frontend is running an older
Nginx image; rerun the build command above. HTTP `401` means a browser session
is needed. HTTP `404` after sign-in means Springdoc is disabled; check that
the backend was recreated with the docs override. A CSRF `403` on a write
request requires a fresh token from `/api/auth/csrf`.

Springdoc 3.3.0 generates Spring Boot JSON and YAML from controllers, DTOs
and security metadata; FastAPI generates its document from routes and
Pydantic models. To export a **current** backend YAML without changing the
historical snapshot, run the focused `ApiDocumentationIntegrationTests`
with `-Dwitness.openapi.export=/tmp/witness-backend-openapi.yaml`; it uses
an isolated PostgreSQL Testcontainer. The same YAML can be downloaded from
`/v3/api-docs.yaml` after login. Export engine JSON from
`/openapi.json` while the local docs override is active. Review exported
files before committing any new snapshot; never copy a proposed endpoint
into generated documentation.
