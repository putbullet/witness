# WIT-43 — Detection API contracts

The **generated** Spring Boot `/v3/api-docs` and FastAPI `/openapi.json`
documents are the source of truth for implemented endpoints. The
[browser–backend snapshot](frontend-backend.openapi.yaml) and
[backend–engine snapshot](backend-engine.openapi.yaml) preserve the focused
WIT-43 detection contracts; they are historical references, not a second
maintained list of every route. The [proposed preparation contract](proposed.md)
is separate and is absent from generated specifications.
The existing [backend authentication guide](../../backend/README.md)
and [AI architecture notes](../ai-architecture.md) cover adjacent workflows.
Examples in the engine specification assume a model manifest with the two
illustrative features shown; a real request must contain **every** feature in
the loaded manifest, with finite numbers.

## Implemented surface and planned integration

| Boundary | Operation | State | Responsibility |
| --- | --- | --- | --- |
| React → Spring Boot | `POST /api/analyses` | Implemented (WIT-10) | Admit an owned `AVAILABLE` capture, select the active evaluated model, persist `PENDING`, return `202`. |
| Spring Boot → FastAPI | `POST /internal/predictions/classify` | Implemented (WIT-11) | Classify already prepared observations using the loaded manifest. |
| Spring Boot → FastAPI | `POST /internal/captures/{storageKey}/observations` | **Proposed only** (WIT-14; [details](proposed.md)) | Verify stored capture, extract and prepare version-compatible flows. Route and error mapping are not implemented. |
| React → Spring Boot | Analysis status, result detail and history reads | **Not implemented; no route frozen** (WIT-14, WIT-20) | Future owner-only consultation. No `GET /api/analyses/**` controller exists today. |

Capture import, validation, preview and authentication already have separate
contracts in [backend/README.md](../../backend/README.md). React currently uses
`apiRequest` with cookies and `getCsrfHeaders` for capture actions; it has no
analysis API service or result screen. Its API base URL defaults to `/api`;
the Compose Nginx proxy forwards that path to Spring Boot, while
`ENGINE_BASE_URL` points Spring Boot to `http://engine:8000`. The browser
must never call FastAPI.

### Browser conventions

An authenticated **USER** sends `JSESSIONID`, `Content-Type:
application/json`, `Accept: application/json`, and the CSRF header returned
by `GET /api/auth/csrf`. ADMIN has no implicit access to USER analyses.
Spring Security returns `401` without a session and `403` for denied role
or CSRF; CSRF errors may have no analysis JSON body. Spring's analysis handler
uses `{"code":"...","message":"..."}` for its business errors. An owned capture
must be `AVAILABLE`; missing, deleted and foreign captures all yield `404`.
The database uniqueness constraint also prevents concurrent open analyses for
one capture. `MODEL_UNAVAILABLE` means no active model with a recorded
evaluation in PostgreSQL; it does **not** prove that FastAPI has loaded it.

`202 Accepted` confirms the committed `PENDING` row and initial event. It
does not include a result, a polling URL, or a completion estimate. Status and
result response fields must be fixed with WIT-14/WIT-20 before React relies on
them. The existing `Analysis` entity stores status, timestamps, counts,
errorCode and modelVersionId; `FlowPrediction` stores flowIndex, binary label,
maliciousProbability and nullable network metadata. A future response must
expose only owned data, show counts only when complete, and never present
partial predictions as final.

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
wire contract. The engine's manifest verifies artifact SHA-256 and feature
names at load time. Model selection in PostgreSQL and engine artifact loading
remain separate operational concerns (WIT-55).

Each `observationId` and nonnegative `flowIndex` must be unique. Predictions
must be in request order with the same identities. `totalObservations` must
equal both array lengths and `normalCount + suspiciousCount`; `complete` must
be true. `normal` always pairs with `BENIGN` and `Normal`;
`suspicious` pairs with `MALICIOUS` and `Suspicious`. `maliciousProbability`
and `confidence` are finite numbers in `[0,1]`; `predictedClass` is a
separate detailed model label. The probability is a model output, not a
guarantee of real-world certainty. The engine emits all of these fields. The
current Spring client checks identities, version, counts, completion,
classification/canonicalLabel pairing and maliciousProbability. It does
not yet check displayLabel, confidence, predictedClass or metadata; the
WIT-14 persistence adapter must validate what it stores. Detailed
`predictedClass` is not represented in the current `FlowPrediction` entity
(WIT-12/WIT-14).

## Execution and persistence

```mermaid
sequenceDiagram
    actor U as React user
    participant S as AnalysisSubmissionService
    participant DB as PostgreSQL
    participant W as AnalysisWorker
    participant L as AnalysisLifecycleService
    participant X as AnalysisExecutionService
    participant R as AnalysisResultService (missing)
    participant C as AnalysisEngineClient
    participant E as FastAPI
    U->>S: POST /api/analyses {captureId}, session + CSRF
    S->>DB: Check owner/AVAILABLE + evaluated model; insert PENDING/event
    DB-->>S: Commit
    S-->>U: 202 {id, captureId, status, createdAt}
    W->>L: Poll and claim next (only if R bean exists)
    L->>DB: FOR UPDATE SKIP LOCKED; RUNNING/event + deadline
    DB-->>L: Commit AnalysisClaim(id, modelVersionId, statusVersion, deadlineAt)
    W->>X: Process committed claim
    X->>R: prepare(claim) -> PreparedBatch
    Note over R,E: Proposed capture-to-observations bridge; not implemented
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
claim's registry version. Each `Observation` currently contains
`observationId`, `flowIndex`, and numeric `features`. The proposed engine
bridge additionally returns optional network metadata, which requires
coordination with that Java interface. `persist(claim, response)` must join
the completion transaction and throw if any prediction cannot be saved;
otherwise `COMPLETED` and its event must not commit. The Spring client
serializes records to camelCase JSON and deserializes the engine's response.

## Remaining integration work

* **WIT-14:** No `AnalysisResultService` bean exists; the worker deliberately
  does not claim new work. `prepare_capture_flows` exists in the engine
  (WIT-9), but no authenticated HTTP bridge prepares PCAP/PCAPNG for the
  classification endpoint. Implement the proposed contract or agree a
  similarly small trusted bridge, then persist validated predictions atomically.
* **WIT-55 / WIT-46:** Compose does not set `WITNESS_MODEL_MANIFEST_PATH` or
  provide an approved model artifact. The engine reports `model_ready: false`
  and classification returns `503 MODEL_NOT_READY`. A registry evaluation
  alone is insufficient for execution. Training and artifact readiness must
  be verified in the deployment used by the team.
* **WIT-14 / WIT-20 / WIT-12:** No backend status/result/history read routes or
  React analysis integration exist. WIT-12 also needs the detailed class and
  score semantics carried into persistent, owner-only results. Their exact
  read URLs and DTOs are intentionally not invented here.

The classification endpoint accepts prepared observations only. It cannot
receive a raw PCAP/PCAPNG and it has no fallback predictions.

## Generated documentation and Swagger UI

Documentation is disabled by default. For an **isolated local development
stack**, start Compose with `compose.docs.yml` in addition to `compose.yml`.
That override enables Springdoc and binds the engine port to loopback only;
it adds no service and does not publish engine routes through Nginx. Do not
apply it to a shared or public deployment. The normal frontend proxy still
serves `/api/**` and the React application.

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
