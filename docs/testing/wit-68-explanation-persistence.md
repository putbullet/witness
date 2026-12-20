# WIT-68 — Retrieve saved SHAP/LIME explanations

Branch: `feature/WIT-68-explanation-persistence`, based on fetched integrated
`origin/main` at `989d7ff`. The initial working tree was clean; all five existing
stashes are preserved. No commit, push or Jira transition; the approved local deployment is recorded below.

## Changes and reused implementation

Verified the integrated implementations, beyond Jira status:

| Ticket | Existing implementation reused |
| --- | --- |
| WIT-15 / WIT-18 | Engine SHAP/LIME implementations and `/internal/explanations` |
| WIT-16 / WIT-19 | `ShapContributionChart`, `ExplanationComparison`, existing styles/icons |
| WIT-58 | Shared request/response schemas, validators and historical identity contract |
| WIT-67 | Owner-scoped prediction source, historical input resolver, Bearer client, bounded worker, advisory admission locks, CSRF/session checks |

`POST /api/analyses/{analysisId}/explanations` first returns a validated saved
snapshot. On a miss it uses the existing verified historical inputs and gateway,
then atomically saves and returns the database winner. A database failure never
falls back to calculation or returns an unpersisted success.

`GET` on the same route requires `observationId` and `method` query parameters.
It never invokes the engine. `200` returns the unchanged WIT-58 result; `204`
means no saved snapshot; `409 STORED_EXPLANATION_INVALID` rejects corrupt,
incomplete or incompatible storage. Database errors use safe
`503 EXPLANATION_STORAGE_UNAVAILABLE` messages. Existing successful wire shapes
are unchanged; the two storage error codes are additive public contract changes.

React retrieves only the selected observation/method on opening or selection
changes. It renders retrieval, absent, calculation, success and error states,
aborts stale requests, and uses the existing charts/comparison. No prediction
is automatically calculated. The comparison's existing explicit sequential
requests now benefit from cache-first POST behavior.

## Database, identity and concurrency

`V13__persist_complete_explanation_snapshots.sql` adds nullable `shap_payload`
and `lime_payload` JSONB columns to **the existing `shap_explanations` table**.
Legacy SHAP fields become nullable for LIME-first/snapshot-only rows. Their
existing values, `computed_at`, prediction primary key, restrictive foreign key
and output/label constraints are preserved. A presence constraint and method/
prediction checks protect new snapshots. The existing PK index is sufficient;
there is no new table, infrastructure, dependency or redundant index.

Each payload retains the original request, approved references, target probability
and complete serialized response. The response string preserves numeric negative
zero: PostgreSQL JSONB would otherwise normalize a real SHAP `-0.0` contribution.
Every original feature value, contribution/weight, baseline/output, method/version,
target/output space, model/schema identity, provenance and calculation timestamp
remains in the WIT-58 response. Each method retains its own calculation timestamp;
the legacy row timestamp is initialized from the first saved calculation.
Legacy `is_complete` describes only the legacy SHAP projection; snapshot-only
rows leave it false and are validated through their full payloads instead.

The WIT-58 public operation fixes the target to the prediction's detailed class.
Consequently one immutable slot per prediction/method is the explanation identity;
callers cannot select another class, model, schema or method version. The existing
prediction FK links the snapshot to the analysis and historical model. Upserts
fill only a null method slot, so concurrent writers return the same database
winner without replacing another method, legacy columns, or an existing snapshot.

Reads revalidate the complete schema and semantics against the retained context,
then match the current owner-scoped prediction identity and scores. They never
resolve the active model or historical files. Invalid saved results fail closed
and are not silently recalculated. Legacy SHAP rows lacking a full WIT-58
snapshot cannot be presented as complete results; they remain intact.

Authenticated active USER, account revision, analysis ownership/completion,
prediction relationship and final session checks precede releasing stored data.
ADMIN has no implicit access. GET is read-only; POST retains CSRF protection.
Calculation misses retain WIT-67 advisory admission, Bearer authentication,
deadlines, limits and post-call input checks. No transaction spans engine HTTP.
Short service transactions validate and atomically write/read the winner, with
rollback on validation failure or observed interruption. A fully committed valid
result can survive a later client disconnect; no partial result is returned.
Private inputs, credentials and engine/database exception messages are not logged
or copied into public errors by the new code.

## Acceptance evidence

| Criterion | Actual evidence and limits |
| --- | --- |
| AC1 | PostgreSQL round trips through a fresh persistence service preserve SHAP/LIME exactly. Real HTTP logout/new-login retrieves identical responses. Recorded real-model outputs also round-trip, including negative zero. Full application restart and live real-engine workflow remain unverified. |
| AC2 | Invalid engine output leaves no row; corrupt saved output is rejected and never replaced. Anonymous, ADMIN, foreign owner, inactive session, missing CSRF and invalid direct requests are rejected. UI tests reject invalid results and distinguish missing storage. |
| AC3 | Switching to another active model and making historical artifacts unavailable leaves saved values unchanged. Mismatched model identity/method is rejected. No active-model lookup is used for reads. |
| AC4 | Six simultaneous PostgreSQL writers return one unchanged winner; one row remains. Repeated GET/POST and logout/login leave engine call counts unchanged. Existing overlapping calculation/advisory-lock regressions remain enabled. |

`ExplanationPersistenceIntegrationTests` covers LIME-first storage, a fresh service,
concurrent writes, corrupt storage, engine validation, interruption, transaction
rollback, prediction/model/method identity, database constraints/FK, real recorded
responses and a V12-to-V13 upgrade with exact legacy-row preservation plus Flyway
validation. The gateway HTTP integration checks PostgreSQL has no idle transaction
during the engine call. Synthetic contract fixtures are used only in isolated test
databases; they are not registered against the live model.

The recorded 58-feature real-model SHAP/LIME fixtures come from the team's prior
v1.2.0 run on an explicitly synthetic PCAP. Tests adapt only isolated database
identities to round-trip those values/provenance. This is not fresh live integration
evidence, scientific approval of the LIME reference, or proof of restart acceptance.

## Validation and deployed acceptance status

Final results and the complete file inventory are recorded in
[the sanitized evidence inventory](evidence/wit-68-validation.json).

| Validation | Actual result |
| --- | --- |
| Backend `./mvnw -B -ntp verify` | PASS: 172 tests on the final reviewed code; zero failures/errors/skips; executable JAR packaged |
| Reviewed GET/POST deadline and real PostgreSQL/session gateway regressions | PASS: 4 tests, including both nonreading-peer tests |
| Frontend full suite / lint / build | PASS: 167 tests in 21 files, using two test workers; lint/build pass |
| Rebuilt engine full regression suite, image defaults | PASS: 118 tests; 111.855 seconds; no thread overrides, tests disabled or increased deadlines |
| Measurement harness | PASS: 4 tests |
| WIT-58 contract | PASS: 18 schemas, 3 operations, 18 fixtures, 24 example links, 14 negative controls |
| PostgreSQL/Flyway/Hibernate | PASS: V13 fresh install, V12 upgrade preservation, Flyway validate, constraints and mappings |
| Compose / image builds / whitespace | PASS: development and production-overlay syntax; all three application images built; `git diff --check` clean |

The first full engine invocation could not write test-only CatBoost training logs
into a read-only checkout. The final invocation gave `catboost_info` an isolated
writable tmpfs and kept the checkout read-only. Its temporary container was removed
automatically. A frontend run during concurrent builds exceeded an existing
ProtectedRoute test's default wait; a full run with two workers passed without
changing assertions or wait timeouts.

### Timeout investigation and resource settings

The original read-only/default-cache setup reproduced both SHAP/LIME HTTP 504s
(2 failures among 9 tests). Cold worker initialization, rather than expensive
CatBoost scoring, dominates the request budget. Stage profiling of the actual
registered artifact found:

| Measurement | Observed |
| --- | --- |
| Host-visible CPUs / numerical pools | 20 CPUs; NumPy and SciPy OpenBLAS plus OpenMP each defaulted to 20 threads |
| Peak native threads in the stage probe | 78 with defaults; 40 with BLAS/OpenMP bounded, including CatBoost's separate native pool |
| Worker import CPU time | Approximately 6.8 seconds with defaults versus 3.2 seconds with numerical pools bounded |
| Verified model load | Approximately 0.006 seconds |
| SHAP calculation after imports | Approximately 0.25–0.28 seconds |
| LIME calculation after imports | Approximately 0.24 seconds |
| Default-thread tests with a shared writable cache, quiet-host control | Both real-model integration tests passed; the complete nine-test cache-only control also passed |
| Original settings under the read-only fixture environment | Both integration tests reproduced deadline failures |

The transport deadline includes fresh-process imports, model verification,
calculation and process exit. The original environment combined host-sized native
pools with an unwritable default Matplotlib cache. The controls establish that
cache/startup conditions matter and that numerical parallelism wastes CPU for
these small batches. They do not reconstruct the precise scheduling history of
an earlier timeout; no individual historical timeout is attributed to an
unmeasured CatBoost algorithm bottleneck.

`engine/Dockerfile` now defaults `OPENBLAS_NUM_THREADS`, `OMP_NUM_THREADS`,
`MKL_NUM_THREADS` and `NUMEXPR_NUM_THREADS` to one, and uses
`MPLCONFIGDIR=/tmp/matplotlib`. The engine CI job uses the same settings.
These apply to the deployed server and its existing subprocess workers. CatBoost
retains its separate native implementation; no new algorithm, arbitrary CPU/memory
quota, larger worker timeout or new dependency was introduced. The engine's
10-second worker deadline and Spring's 15-second processing/response deadline
remain unchanged. The full engine suite passes using the rebuilt image defaults.

### Deployment, preservation and private authentication

The user explicitly approved application rebuilding/recreation, temporary local
interruptions, and automatic cleanup of task-specific test containers.
Before deployment, a private PostgreSQL custom-format dump was created and restored
into a separate network-isolated PostgreSQL instance. All 12 table counts and
content fingerprints matched. The temporary verification instance was removed;
the private backup remains under ignored `output/validation/wit68/`.

The engine/backend/frontend were rebuilt and recreated. PostgreSQL retained its
original container (`f3966949eea6`) and named volume. Comparison after deployment
confirmed **all pre-existing business rows and original migration-history rows
were unchanged**. V13 applied successfully. The CatBoost v1.2.0 model and analysis
pipeline report ready, all pinned dependencies match, and the internal SHAP/LIME
route is registered. A missing nested mountpoint caused the first start attempt
to fail; creating an empty mountpoint beneath the read-only model mount resolved
it without modifying model files.

An ignored local acceptance profile was derived from the existing registry,
verified manifest, actual model class order and feature-schema digest. It uses
the team's tracked unit normalization and eight-row WIT-57 synthetic reference.
It is pinned by its actual digest and the immutable integrated engine source
revision. No placeholder provenance or explanation results were manufactured.
The ignored local Compose override mounts these files read-only into both
services. This is local functional test provisioning, **not scientific approval
of a reference dataset or production configuration**.

The visible Chromium browser reached the deployed sign-in form. Private sign-in
has been requested and is not yet complete. Consequently capture import,
fresh real public-gateway explanation generation, database comparison of those
new results, browser refresh/logout/login/restart retrieval, and live proof of
zero recalculation remain **pending**. Isolated PostgreSQL and actual engine
regressions are explicitly distinguished from that missing live evidence.
Existing new analyses still require a verified retained FEATURES envelope; local
operator provisioning must reproduce and compare actual persisted predictions,
never invent values or treat an unverified feature file as successful input.

An independent standards/spec review inspected the full diff. It identified
misleading cancellation absence and a synchronous GET response-write gap. Both
were corrected: cancellation displays its own status, and GET/POST share the
existing bounded nonblocking exchange, session recheck and capacity release.
Regression tests cover both corrections, and independent re-review found no remaining concrete issue in either fix. The user's explicit main baseline/PR
target overrides the repository's default develop workflow.

No commit, push, PR publication, or Jira Done transition occurs before complete
live acceptance. CI and team review remain required afterward.

## Files changed

- Backend explanation controller, exception handler, gateway, failure codes and
  legacy SHAP projection; new `ExplanationPersistence` and
  `ExplanationSnapshotRepository`.
- Database migration `V13__persist_complete_explanation_snapshots.sql`.
- Backend gateway unit/HTTP tests, migration-count assertion and new PostgreSQL
  `ExplanationPersistenceIntegrationTests`.
- Frontend `ExplanationPanel`, explanation API service and their tests; results
  flow test fixture routing.
- WIT-58 public OpenAPI, shared error enum, README and contract validation script.
- Engine Dockerfile and CI numerical-library/cache defaults.
- GET nonreading-peer controller regression.
- This report and its sanitized evidence inventory.
