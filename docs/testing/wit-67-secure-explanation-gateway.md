# WIT-67 — Secure prediction explanation gateway

Implementation on `feature/WIT-67-secure-explanation`, baseline `a1dbbdc`.
No commit, push, deployment, migration or explanation write is part of this work.
The [WIT-58 v1 contract](../api/xai/v1/README.md) remains pending human approval.

## Implemented behavior

`POST /api/analyses/{analysisId}/explanations` accepts only
`{"observationId":"flow-000000","method":"SHAP"}` or method `LIME`.
It uses the existing USER session, account-revision filter and CSRF header.
ADMIN has no implicit access. Requests containing arbitrary vectors, model IDs,
extra properties/query options, duplicate JSON keys, invalid identities or more
than 2 KiB fail before engine invocation. Observation IDs are case-sensitive,
opaque PostgreSQL strings of 1–255 Unicode code points, not paths or UUIDs.

The analysis module exposes a read-only owner-scoped snapshot. Foreign/unknown
analyses share a 404; only an owned analysis can return PREDICTION_NOT_FOUND.
The analysis must be COMPLETED with coherent total/label counts. A detailed class,
persisted BIGINT prediction identity and finite contract-compatible scores are
required. Historical metadata is resolved by the analysis's model UUID, including
deactivated historical models; the current active model is never substituted.

The explanation module reads exactly one nondeleted FEATURES artifact from the
existing analysis-artifact metadata and existing read-only results mount. It
checks root containment, final-component symlink rejection, exact size and SHA-256,
then validates the selected model-ready observation against a pinned operator
profile and persisted identity/scores. No capture extraction, silent imputation,
feature dropping or explanation persistence is introduced. Missing or unverifiable
inputs return FEATURES_UNAVAILABLE; unreviewed units/provenance fail closed.

A dedicated client sends the WIT-58 InternalRequest to `/internal/explanations`
with the existing internal Bearer credential. It has no retries or redirects,
2-second connect timeout, 12-second HTTP wall-clock deadline including response
body, and a streaming 256-KiB response cap. Compressed/unexpected content types,
unknown errors/status combinations, malformed/duplicate-key JSON and nonfinite
numbers fail safely. Internal messages, paths, tokens and vectors are never
relayed in public error messages. Internal 401/403/config failures map to 503;
valid model/schema mismatches map to 409; malformed output to 502; timeout to 504.

Before releasing data, the gateway validates the complete shared schema, exact
identity, feature order/values/units, provenance, target and method, bounded
calculation metadata and approved reference provenance. SHAP requires ordered
signed contributions, RAW space and a checked residual/tolerance. LIME requires
local conditions/weights, reference, seed and parameters, with no SHAP additivity
claim. For a verified binary profile, its target probability is checked against
the corresponding persisted binary probability. Multiclass threshold overrides
can store aggregate confidence: that score must not be mistaken for a detailed
LIME target probability. The engine must reproduce the original prediction
snapshot independently in all cases; the gateway cannot run the Python model.

Account revision/role and the complete owner-scoped prediction/artifact snapshot
are checked again after the call. Profiles/features are reverified too. The
controller verifies that the original session security context still exists and
matches the caller before returning `Cache-Control: no-store`.

## Capacity and deadlines

One worker per backend process, with no queue, bounds preparation/validation and
HTTP work. Nonwaiting PostgreSQL session advisory locks enforce one active call
per user and one gateway call per configured engine URL across backend processes
sharing that database. Locks are released in `finally`; a failed unlock aborts
the pooled connection rather than returning a lock-holding session. Hash collisions
only reject capacity; they never confer authorization. All instances must use the
same canonical engine base URL and shared database for this coordination.

A Servlet nonblocking read listener and a single body slot bound request receipt
without tying up servlet workers for a slow client. A monotonic 15-second timer
starts at endpoint entry, before reading its body, and also covers scheduling,
validation and the engine call. Responses use readiness-driven, bounded nonblocking
writes; the deadline can complete a response even when its peer stops reading.
Completion, timer cancellation and slot release are idempotent. Runner assignment,
interruption and cleanup share a monitor, preventing an interrupt from reaching a
servlet thread after it has been returned to its pool.

The focused Nginx route forwards headers/body without request buffering, limits
bodies to 2 KiB, applies a 16-second upstream guard and retains CSP/no-store on
its route-specific size error. Syntax was validated in a network-isolated,
read-only container; the existing deployed proxy was not changed.

The real embedded-Tomcat socket regression sends valid session/CSRF headers and
only one JSON byte: another request gets 429, the incomplete request gets 504
at approximately 15 seconds, and the next valid request succeeds. A deterministic
servlet test simulates a response stream that is never ready, verifies prompt
deadline completion and capacity release, and rejects late readiness callbacks.
The test allows scheduler/network tolerance; this is not a hard-real-time guarantee
under arbitrary host pauses or a measurement of external network/authentication
latency. Live ingress behavior still needs deployment validation.

Cancellation interrupts gateway waiting and cancels the HTTP subscription;
the worker slot is retained until the worker actually exits. Remaining time can
only reduce the engine's maximum 10-second `timeoutMs`; two seconds are reserved
for transport/revalidation. React aborts after 16 seconds, discards stale results
on navigation/method/observation changes and never retries automatically.
HTTP cancellation does not prove termination of an engine calculation. The future
engine route must enforce its own one-worker/10-second calculation limit with
actual worker termination.

## Trusted input provisioning

Two new optional environment settings are passed to backend by Compose:

- `WITNESS_EXPLANATION_PROFILES_PATH`: operator-delivered JSON file in a backend
  read-only mount, for example a provisioned file beneath `/data/results`.
- `WITNESS_EXPLANATION_PROFILES_SHA256`: independently reviewed exact file digest.

They default empty. No approved real-model profile or invented pipeline revision
is installed by this change. Never copy synthetic fixture digests into live config.
The profile file is capped at 256 KiB and has top-level `models`, an array. Each
selected entry must carry:

| Field | Required content |
| --- | --- |
| `modelVersionId`, `modelVersion` | Exact historical PostgreSQL registry identity |
| `featureSchemaVersion` | Explicit manifest version, or original model version for null/absent legacy metadata |
| `extractorConfig` | Exact registry extractor configuration, including selected profile and units |
| `decisionThreshold` | Exact finite registry threshold in [0,1] |
| `classes` | Unique raw model classes in verified native index order |
| `features` | All model names in registry order, each with the approved normalized wire `unit` |
| `provenance` | Complete shared Provenance object, including reviewed catalog hash and immutable deployed pipeline commit |
| `references` | Array of at most 16 approved shared Reference objects; empty is allowed only for methods needing no separate reference |

Artifact/preprocessor/extractor metadata must match the registry. Raw class
indices are resolved through the registry label mapping without assuming that
index 1 is malicious; ambiguous mappings fail. The integrated real model maps
raw ATTACK (index 0) to persisted MALICIOUS.

A retained FEATURES file is capped at 16 MiB and has this envelope:

```json
{"contractVersion":"1.0.0","observations":[]}
```

The empty array above illustrates the envelope only; an actual file must contain
one shared InternalRequest-shaped snapshot per persisted flow, including the exact
post-preprocessing feature values and prediction snapshot. The file's observation
count must equal the analysis count. The selected identity must occur exactly once.
The browser's chosen method and server timeout replace those two fields; identities,
features and provenance are never taken from browser input. Existing CSV or legacy
files without this verified envelope are unavailable rather than guessed/adapted.

This task only reads those artifacts; it neither generates them nor changes their
metadata. Producing/approving reproducible historical input artifacts is a separate
integration prerequisite, not an explanation-storage migration. Shared toy fixtures
are used solely inside tests and are never registered against the real model.

## React interaction

The results page provides observation/method selectors, one explicit Explain
button, loading/cancel states, safe status-specific errors and explicit retry.
Changing selections aborts the prior request and removes its result. Only validated
matching responses render. Conditions are text, never HTML. A simple text/list view
shows SHAP baseline/RAW output/contributions or LIME surrogate/model probability,
weights and fidelity, plus inputs/provenance. No advanced chart or global aggregation
is added. Validation interprets the shared schema without eval, preserving the CSP.

## Validation and acceptance

| Final validation | Result |
| --- | --- |
| `cd backend && ./mvnw -B -ntp verify` | PASS — 159 tests / 28 classes; 0 failures/errors/skips; executable JAR packaged |
| `cd frontend && npm test -- --reporter=dot` | PASS — 142 tests / 16 files |
| `cd frontend && npm run lint` / `npm run build` | PASS |
| `node scripts/validate_xai_contract.cjs` | PASS — 18 schemas, 2 operations, 18 fixtures, 18 example links, 14 negative controls; approved model metadata/order |
| Shared schema in packaged JAR | Exact bytes match the reviewed source schema |
| Real HTTP slow-body test | 504 after 15011 ms; concurrent request 429; next valid request succeeds |
| Nonreading response peer | PASS — no write on an unready stream; prompt timeout/release; late callback ignored |
| Nginx / Compose syntax | PASS; no running application replacement |
| Working/cached whitespace and source-secret hygiene | PASS |

[Sanitized validation and complete modified-file inventory](evidence/wit-67-validation.json)
record these results. Test successes use explicitly synthetic WIT-58 toy fixtures
and a temporary HTTP engine; they are not real SHAP/LIME outputs. Tests used only
isolated PostgreSQL Testcontainers; no existing database records were changed.
The read-only Nginx syntax-test container is retained stopped as
`witness-wit67-nginx-config-validation`, without ports or persistent volumes.

Backend changes cover owner-scoped analysis and historical-model read APIs,
the explanation controller/client/validators/admission and focused tests.
Frontend changes cover the results-page interaction, contract consumer, CSRF
cancellation and regressions. Docker/POM changes package the shared schema;
Compose/environment examples expose optional reviewed-profile settings;
Nginx bounds only the new route. No engine, official model, migration or
package dependency/lockfile was changed.

- [x] Owner/completion/persisted-observation checks precede any engine call.
- [x] Existing USER/session/account revision/CSRF; no implicit ADMIN access.
- [x] Exact retained feature and pinned historical model identity; missing data fails closed.
- [x] Bounded authenticated transport; response-schema/semantic integrity and safe errors.
- [x] Cross-instance nonwaiting admission; cleanup on success/failure.
- [x] Account/owner/input/session rechecks prevent releasing stale or revoked access.
- [x] Minimal cancellable React interaction; no stale results or automatic retry.
- [x] Focused real Spring/PostgreSQL security integration with synthetic HTTP engine.
- [x] Independent automated Standards/Spec review; two compatibility findings corrected.
- [ ] Approved normalized real-model catalog and complete immutable profile delivery.
- [ ] Retained/reproducible exact features for existing analyses.
- [ ] Actual internal engine endpoint with prediction reproduction, independently
  measured SHAP RAW output and bounded algorithm workers (separate algorithm work).
- [x] Nonblocking request/response deadlines, slow-body real HTTP test and nonreading-peer lifecycle test.
- [ ] Deployed ingress deadline acceptance and actual engine worker-cancellation proof.
- [ ] Human contract/code review and deployed three-layer explanation acceptance.

No WIT-68 persistence, WIT-15/WIT-18 algorithms, WIT-16/WIT-19 advanced charts,
new dependencies, official-model changes or running-stack changes were made.
WIT-67 is not declared Done by this implementation report.

## Independent automated reviews

### Standards

No confirmed documented-standard breaches. One advisory possible Divergent Change:
ExplanationInputResolver combines profile loading, provenance/model checks, retained
artifact validation and class mapping. Extracting private stage helpers may help a
future change; this does not require redesign or block the reviewed behavior.

### Spec

The review found multiclass LIME confidence conflation, a null legacy schema
fallback, a stale-thread interruption race and a blocking response-write risk.
All were corrected and re-reviewed, with compatibility, slow-body and nonreading
stream regressions. No concrete remaining blocker was identified in the revised
gateway lifecycle. Test stub setup was also corrected to accept and assert the
server-reduced calculation budget, rather than require numeric-node identity.
Real engine reproduction/cancellation and deployed ingress acceptance remain
external dependencies; synthetic forwarding does not establish them.

Standards: 0 remaining breaches, 1 advisory. Spec: 4 corrected findings; live dependencies remain.
