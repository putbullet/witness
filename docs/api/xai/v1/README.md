# WIT-58 (T24) — XAI exchange contract, version 1.0.0

**Contract remains a draft for team review.** WIT-67 implements the secure public
Spring gateway; WIT-15/WIT-18 implement SHAP/LIME and WIT-16/WIT-19 provide charts
and comparison. WIT-68 adds durable, validated retrieval without changing successful
explanation shapes. Live acceptance requires approved historical inputs. See the
[engine provisioning and test instructions](../../../../engine/README.md).
See [implementation, provisioning and validation](../../../testing/wit-67-secure-explanation-gateway.md).
The implementation does not constitute human approval of WIT-58.
This extends [WIT-43](../../README.md); generated runtime specifications remain
truth for implemented endpoints. These separately versioned OpenAPI 3.1 JSON
files describe the exchange contract; runtime availability is qualified above:

- [Public Spring Boot OpenAPI](public.openapi.json)
- [Internal FastAPI OpenAPI](internal.openapi.json)
- [Shared JSON Schema](schemas.json) (Draft 7, explicitly declared dialect)
- [Synthetic fixture index](fixtures/index.json)

No algorithm, gateway, persistence migration or chart belongs to this change.
Version changes require review by engine, backend and frontend owners; incompatible
changes require a new major contract directory. Wire `contractVersion` is mandatory
on engine requests and successful responses; public requests use this documented
version implicitly. No new runtime URL version prefix is introduced.

## Existing implementation and identity decisions

`AnalysisController`, `AnalysisResultsResponse`, `FlowPrediction`, and
`DatabaseAnalysisResultService` are the current analysis/result boundary.
An analysis and its model registry ID are UUIDs. `FlowPrediction.id` is PostgreSQL
BIGINT; transmit it as a positive decimal **string**, at most 9223372036854775807,
so React cannot round it. `flowIndex` is zero-based and must fit JavaScript's safe
integer range. `observationId` is an opaque case-sensitive, nonblank string,
1–255 characters, matching the existing PostgreSQL column and persistence adapter,
unique inside an analysis (often `flow-000000`); it is not a UUID or a filesystem path.
Public results already expose observation IDs but do not expose prediction IDs.
The public request therefore selects an observation inside an analysis. Spring
resolves its actual prediction ID; the browser never supplies a prediction ID,
feature vector, model version, target index, reference dataset or algorithm options.

WIT-68 reuses `shap_explanations` with one complete snapshot slot for each method.
The original prediction PK/FK and historical columns remain. Legacy SHAP fields
are nullable for LIME-first/snapshot-only rows; LIME never occupies legacy SHAP
fields. Full detailed class, schema/model identity, method version, feature values,
calculation metadata and provenance reside in the WIT-58 response snapshot.
The response is serialized inside a JSONB envelope so PostgreSQL cannot normalize
its negative-zero contributions. Original validation context is retained to validate
reads without needing an installed historical model, profile or feature file.
Legacy rows without a complete WIT-58 snapshot are not exposed as successful results.
See [WIT-68 implementation and evidence](../../../testing/wit-68-explanation-persistence.md).

The current source is local `main` at `6a1a2e8` plus the preserved uncommitted
frontend/security changes and resolved extraction limits. The initial review at
`bc9b113` is historical. The rebuilt engine has been checked with the approved
v1.2.0 artifact; actual website deployment/acceptance is recorded separately in
[the integrated validation report](../../../testing/final-integrated-validation-2026-12-19.md).
[Observed model metadata](integrated-model-profile.json) records the real
58-feature schema and digests, without inventing explanation outputs.

## Public operation and authorization

Proposed `POST /api/analyses/{analysisId}/explanations`, JSON body
`{ "observationId": "flow-000000", "method": "SHAP" }` (or `LIME`).
Return `200` only for a complete, validated synchronous explanation. This v1
operation has no polling/job state. WIT-68 returns a validated saved result first,
or atomically stores a newly validated result before returning it. Global importance
has a separate data schema only; no aggregation endpoint or algorithm is specified.

Use the existing `apiRequest` cookie/session handling and obtain the current CSRF
header/token from `GET /api/auth/csrf`. The documented default header is
`X-CSRF-TOKEN`. Require active USER, not ADMIN; ADMIN has no implicit access to
user analyses. Validate session and CSRF before work, resolve the analysis through
its owner, require `COMPLETED` and coherent persisted predictions, then resolve
its observation/prediction. Missing, foreign and deleted resources have the same
safe 404 behavior. A foreign analysis always yields `ANALYSIS_NOT_FOUND`; never
look up a global prediction first or leak its existence in an error. Only an owned
analysis may yield `PREDICTION_NOT_FOUND`. No engine call is made on denied input.
Check the owner again before returning a result if identity/state changed in flight.
Return `Cache-Control: no-store`; no shared explanation cache across users.

`GET /api/analyses/{analysisId}/explanations?observationId=...&method=SHAP`
retrieves only and never calculates. It uses the same active USER, ownership,
completed-analysis and prediction checks, and rechecks the session before returning.
`200` contains the unchanged WIT-58 explanation, `204` means no saved snapshot,
`409 STORED_EXPLANATION_INVALID` rejects incomplete/incompatible saved data,
and `503 EXPLANATION_STORAGE_UNAVAILABLE` reports database failures safely.
GET needs no CSRF token because it cannot write; POST retains existing CSRF checks.
Neither route accepts browser-selected model identities, feature vectors or targets.

Method selection is required, case-sensitive and limited to SHAP/LIME. The target
is the persisted detailed `predictedClass`; do not substitute the coarse
`canonicalLabel`. Resolve it unambiguously through verified model classes and
manifest label mapping. Legacy missing classes, ambiguous mappings or
non-reproducible inputs yield `FEATURES_UNAVAILABLE`, never a fabricated result.

## Internal operation and reproducibility

Proposed `POST /internal/explanations`, Bearer token from the existing
`WITNESS_ENGINE_INTERNAL_TOKEN`. Preserve the constant-time token check and
private Compose network boundary; do not publish this endpoint through Nginx.
Missing/invalid token uses existing 401 `{ "detail": "..." }`; absent configured
token uses 503. `ApiModel` camelCase aliases match the classification API.

Spring sends `InternalRequest`: persisted identity, exact ordered model-ready
features, expected provenance and bounded `timeoutMs`. Features come only from
verified saved inputs or reproducible capture extraction/preprocessing using the
original model version. A changed/missing capture, extractor, transformer or
feature contract must fail closed. No silent imputation/refitting, relabeling,
feature dropping or substitution of today's active model for a historical model.

FastAPI does not query PostgreSQL and cannot prove database ownership from an ID.
Bearer authenticates Spring's assertion. It must compare loaded manifest/model/
preprocessor/schema digests and versions to the expected values; check exact feature
names, order, count, units and finite numeric values; evaluate the same observation
and confirm the expected predicted class under the original decision threshold.
`expectedPrediction` carries the existing persisted canonical label, malicious
probability and nullable confidence. Independently reproduce those probabilities
with the original model, and compare finite values with absolute tolerance 1e-8
plus relative tolerance 1e-6 (provisional limits for owner review). Null legacy
confidence skips only that score check. A matching label alone does not establish
reproducibility; a score mismatch returns FEATURES_UNAVAILABLE. Do not compare
the stored probability directly to a SHAP RAW margin.
Return the exact identity, feature list/values and provenance; Spring verifies the
entire echo against its trusted request before releasing anything to React.
Prediction/observation/analysis mismatches, wrong target index, duplicate features,
non-finite results, impossible cardinality or failed additivity are invalid output,
never a partially successful response. Reference data is server-selected, approved,
versioned, digest-verified and aligned with the model feature space.

`featureSchemaVersion` uses a manifest's explicit `feature_schema_version` when
available (the integrated v1.2.0 bundle uses `witness-scan-no-win-58-v1`). The
integrated engine now uses that explicit version, with `manifest.model_version`
as the legacy fallback; preserve the actual runtime value for historical bundles
and require the full contract digest as well. `featureSchemaSha256` is the existing
`FeatureSchemaContract.contract_sha256()` algorithm (sorted-key Python JSON
serialization of `to_dict()`, UTF-8); do not hash an unordered feature list alone.
The v1.2.0 runtime contract includes 32 excluded columns and strict ordering;
include those exclusions in `to_dict()` before hashing. No schema version/digest
is invented by React. Adapters must use the exact runtime serialization rather
than a feature-list hash.

That existing schema digest contains names/order and preprocessing rules, **not
feature units or extractor source**. Proposed provenance therefore also requires
`featureCatalogSha256` (SHA-256 of exact approved catalog bytes) and
`pipelineRevision` (40-character lowercase Git commit of the approved deployed
extraction/preprocessing implementation). These are new exchange requirements,
not assertions that the existing manifest or database already stores them.
Backend and engine owners must supply an immutable trusted provenance registry
for historical predictions. The nominal `cicflowmeter:0.5.0` dependency alone
cannot distinguish the retained legacy extractor from the selected v1.2.0 profile.
The current worktree is dirty: its HEAD alone cannot identify an immutable
deployed pipeline. WIT-67 needs reviewed build/source provenance before it can
truthfully populate `pipelineRevision` for these local changes.

## Scientific conventions

All feature values are the **post-preprocessing model inputs**, not necessarily
raw measurements. Units must come from the approved schema/catalog; never infer
semantics just from a display name. For the WIT-57 58-feature profile: durations,
IAT/Active/Idle use microseconds, packet lengths use L4 payload bytes, count features
use packets, rates use bytes/second or packets/second, variance uses byte squared,
and ratios and binary indicators are dimensionless. The retained legacy
`cicflowmeter_0_5_0` profile uses seconds and L2 frame bytes: it is incompatible despite overlapping
names. A scaled/transformed feature must identify its transformed unit/version;
do not label it as raw bytes. The toy fixture's units apply only to its toy schema.

Proposed wire unit tokens are case-sensitive and fixed by the approved catalog:

| Quantity | Wire unit | Meaning |
| --- | --- | --- |
| Duration, IAT, active/idle | `microsecond` | One million units per second for the WIT-57 profile |
| Payload length, length standard deviation | `byte` | L4 TCP/UDP payload, not L2 frame length |
| Packet-length variance | `byte_squared` | Sample variance in the WIT-57 profile |
| Packet counts | `packet` | Counts encoded as finite doubles in model input |
| Byte rates | `byte_per_second` | Payload bytes per second |
| Packet rates | `packet_per_second` | Packets per second |
| Ratios and indicators | `dimensionless` | Indicators restricted to 0/1 by the feature schema |

This normalization is proposed for review, not an existing manifest convention.
The upstream v1.2.0 catalog currently says `bytes` for packet-length variance
and `units/sec` for rates. Those labels are insufficient for display or exact
compatibility. WIT-67 requires owner-approved catalog normalization (with its own
digest); never silently rewrite the approved model manifest. Fail with
FEATURE_SCHEMA_INCOMPATIBLE when units/semantics cannot be verified.

### SHAP

`methodVersion` identifies the installed SHAP library version; calculation
`implementationVersion` identifies the adapter/algorithm configuration release.
`targetClass` is the detailed class being explained and `targetClassIndex` is its
actual position in verified model classes. `outputSpace` is **RAW** only in v1.
Contributions are signed and include every model feature exactly once in manifest
order (zero contributions included). Positive values increase the target's raw
margin; negative values decrease it. Baseline and actual model output have the
same RAW units as contributions, never percent or probability.

For a binary CatBoost model the native RAW output is for `classes_[1]`; negate
RAW output, baseline and contributions together for `classes_[0]`. Do not assume
index 1 is malicious: the WIT-57 manifest lists ATTACK at 0 and BENIGN at 1.
For multiclass, select the actual class-specific RAW component; do not sum
multiple malicious class margins. A grouped malicious probability is not a
single detailed class RAW margin.

Evaluate `modelOutput` independently through the model's RAW prediction API.
The existing helper computes it as baseline plus SHAP values; that alone cannot
validate additivity. Define residual as `modelOutput - (baseline + sum(values))`.
Require `abs(residual) <= absoluteTolerance + relativeTolerance * abs(modelOutput)`,
with caps 1e-6 absolute and 1e-5 relative. Compare the reported residual too.
`additivityValidated` must be true; otherwise the engine rejects the calculation.
Record reference data when a background is used; `referenceData: null` means the
versioned tree/path-dependent implementation uses no separate reference dataset.
A null reference is not permission to use untracked background data.

`shap.featurePerturbation` explicitly records `TREE_PATH_DEPENDENT` or
`INTERVENTIONAL`; v1 requires `approximate: false`. INTERVENTIONAL requires a
non-null approved reference. The adapter must pin this choice explicitly rather
than let an installed-library default change it. For binary Logloss models RAW
is the target's log-odds margin (dimensionless); multiclass RAW is that class's
logit and is meaningful relative to the other logits. Neither is a percentage.

### LIME

LIME describes a local surrogate, **not a SHAP decomposition**. V1 fits the target
class probability, hence `outputSpace: PROBABILITY`; `modelOutput` is the actual
target probability in [0,1]. Conditions describe local intervals/categories and
weights are signed coefficients in that surrogate's feature representation.
`surrogateOutput` is distinct from `modelOutput` and may lie outside [0,1].
`intercept` is a surrogate intercept, not a SHAP baseline. No SHAP additivity test
applies. The adapter version fixes the condition encoding, kernel and surrogate
implementation; return seed, sample/feature counts, kernel width, discretization,
feature selection, distance metric and non-null reference-data provenance.
`localFidelityR2` is weighted local R-squared, dimensionless, <=1, possibly negative;
null means undefined (e.g. zero variance), not zero fidelity. Calculation succeeds
only with valid remaining fields; the UI must label unavailable fidelity.
Conditions are plain text, never HTML; names must belong to the model schema.

Never compare RAW SHAP values numerically to LIME weights/probabilities. Neither
method establishes causality or confirms an attack. Avoid comparisons across
models, targets, feature units, references or method versions without a separate
validated analysis.

### Global importance

`GlobalImportance` is mean absolute SHAP per feature over a declared analysis
population, target/`targetClassIndex` and RAW space. Values are nonnegative RAW units; direction
is lost. Include scope (`ALL_FLOWS`/`MALICIOUS_FLOWS`), population and sample sizes,
sampling strategy/seed and observation-set digest. For authenticated application
requests, `populationSize` is the full analysis flow count; a bounded deterministic
sample may be selected before the engine call, and the digest identifies the exact
flows used. Samples must be unique,
`sampleSize <= populationSize`, with target/model/reference settings identical
throughout; feature names must match the schema exactly. This is an aggregate
for one analysis, not a universal model importance, and not a LIME result.
Do not present it as an individual explanation. An empty population has no
importance result; return unavailable, not invented zeros.

## Errors, limits and wire rules

Public business errors retain `{code,message}`. Internal business errors retain
`{detail:{code,message}}`; Pydantic 422 validation uses a `detail` array, and
internal authentication uses a detail string. Spring must sanitize these to the
public shape; never relay paths, tokens, stack traces, vector values or foreign IDs.
Security/proxy errors may have an empty/non-JSON body; React handles status first.

The proposed internal validation handler retains only bounded `loc`, `msg` and
`type` fields. Default Pydantic errors can also contain `input`, `ctx` and URLs;
WIT-67 must sanitize those to this schema rather than relay submitted vectors.
An unconfigured internal token uses the existing 503 detail-string envelope,
which is also declared in the internal OpenAPI. It maps to public ENGINE_UNAVAILABLE.

| Condition / public code | Public HTTP | Internal HTTP when applicable |
| --- | --- | --- |
| Invalid JSON, missing/extra field / INVALID_EXPLANATION_REQUEST | 400 | 422 validation array |
| Missing, inactive or stale session / AUTHENTICATION_REQUIRED | 401 | 401 detail string for Bearer |
| Wrong role, CSRF / ACCESS_DENIED | 403 | Not an engine ownership decision |
| Account becomes inactive after session filter / ACCOUNT_INACTIVE | 403 | Existing analysis service-guard convention |
| Unknown/foreign analysis / ANALYSIS_NOT_FOUND; owned missing observation / PREDICTION_NOT_FOUND | 404 | Resolved before call |
| Analysis incomplete / RESULTS_NOT_READY | 409 | Resolved before call |
| Unsupported method / UNSUPPORTED_EXPLANATION_METHOD | 400 | 422 validation array |
| Model version mismatch / MODEL_VERSION_MISMATCH | 409 | 422 business error |
| Feature schema mismatch / FEATURE_SCHEMA_INCOMPATIBLE | 409 | 422 business error |
| Historical model missing / HISTORICAL_MODEL_UNAVAILABLE | 503 | 503 |
| Features missing or prediction irreproducible / FEATURES_UNAVAILABLE | 409 | 409 |
| Calculation timeout / EXPLANATION_TIMEOUT | 504 | 504 |
| Engine unavailable or internal authentication/config failure / ENGINE_UNAVAILABLE | 503 | transport, 401 or 503 |
| Malformed/inconsistent output / ENGINE_INVALID_RESPONSE | 502 | 500 or malformed success rejected by Spring |
| Explanation/reference unavailable / EXPLANATION_UNAVAILABLE | 503 | 503 |
| Capacity / EXPLANATION_BUSY | 429 | 429 |
| Byte or feature limit / EXPLANATION_LIMIT_EXCEEDED | 413 | 413 |

These extend existing 400/401/403/404/409/413/429/503 conventions; 502/504 are new
explanation-specific upstream-failure distinctions, not changes to classification.
The account filter normally invalidates inactive/stale sessions with 401; an
analysis service guard can still return 403 ACCOUNT_INACTIVE if status changes
after that filter. A write missing CSRF can receive 403 before authentication
is evaluated, even without a session. Neither case permits engine execution.
A malformed upstream payload is 502; a valid 422 business model mismatch is 409.
Unknown internal business codes and unexpected statuses fail safely as
ENGINE_INVALID_RESPONSE (502); transport failure maps to ENGINE_UNAVAILABLE (503).

Schema `required` lists are authoritative: no other property is accepted. Only
`preprocessingSha256`, `referenceData`, `localFidelityR2`, the internal prediction
snapshot's `confidence`, and global sampling seed
are nullable. No other field accepts null. No algorithm-specific block for the
other method is allowed. Nullable preprocessor digest means no fitted artifact;
the remaining preprocessing version and schema digest are still required.
All numbers are finite IEEE-754 doubles or bounded integers as specified; reject
NaN, +/-Infinity, booleans masquerading as numbers, duplicate JSON keys and
numeric overflow. Timestamps are RFC3339 UTC. Durations use integer milliseconds.
SHA-256 digests are lowercase 64-character hex (integrity metadata, not secrets).

Proposed v1 hard limits, to be enforced by WIT-67 (not yet runtime settings):
public request 2 KiB; internal request and each response 256 KiB uncompressed
UTF-8; maximum 256 unique ordered features and 256 LIME conditions; strings bounded
by schemas; error messages <=500 characters. The original 58-feature model fits.
No raw capture, reference rows or model binary is returned. Reject oversized engine
responses before deserialization; do not silently truncate. Public excess is 413;
engine excess is 502. Public parsing rejects excess fields and unknown query options.

Budget: 2s engine connect, <=10s calculation including scheduling/preprocessing
with real cancellation/worker termination, <=12s total engine HTTP deadline,
<=15s public request; UI may abort after 16s. `timeoutMs` may only reduce 10s.
The current 20-minute classification client timeout must not be reused here.
Allow at most one active explanation per user and one calculation per engine
instance, with no unbounded queue, and no automatic retry. These initial bounds
require engine/frontend owner review and approved-model workload validation.

## React consumption

Use the analysis ID pinned by the results page and the selected observation ID.
Disable duplicate submit while pending; render an explicit loading state, not
zero-valued fake bars. Use `apiRequest`, fresh session CSRF headers and
`AbortController`; cancellation discards stale results after navigation, observation
or method change. Abort does not imply server cancellation; backend deadlines
remain mandatory. Render only a validated method-discriminated success matching
the requested analysis/observation and method. Never merge the previous observation's
explanation into a new result. SHAP shows target, RAW units, baseline and actual
output; LIME shows conditions, weights, fidelity and surrogate-vs-model distinction.
Display provenance/version/limitations; render condition strings as text.

400 shows an invalid request/selection; 413 shows the size/feature limit; 429
shows busy with explicit user retry and no automatic loop.
401 uses existing session-expired handling; 403 offers no explanation data; 404
shows not found; 409 explains incomplete/incompatible/missing inputs; 503/504
shows temporarily unavailable with explicit user retry; 502 shows invalid service
response. Empty or non-JSON failures use safe local messages. A successful empty
array/null is invalid, not an unavailable explanation. This POST computes on demand;
a historical-storage retrieval API is WIT-68 and is deliberately not promised here.

## Shared fixtures and validation

Every file in `fixtures/` is **SYNTHETIC_FIXTURE_ONLY**. Model/version/feature list,
digests, IDs, scores and explanations are invented; no result is an evaluated
CatBoost output. Fixture `synthetic-contract-model-v1` is deliberately distinct
from the WIT-57 delivery candidate and uses only two features. Do not send these
fixtures to the production engine or register their model in PostgreSQL.

The index maps each fixture to its shared schema and HTTP status. The inconsistent
engine payload is valid structurally but intentionally fails independent SHAP
additivity; consumers must test rejection. Public and internal error examples
use their boundary's envelopes. Use the shared files directly in future Java,
Python and React integration tests (WIT-59), rather than maintaining three copies.

Run from the repository root after existing frontend dependencies are installed:

```sh
node scripts/validate_xai_contract.cjs
```

This uses the existing transitive Ajv dependency, adds no dependency and validates
all shared schemas/fixtures, local references, basic OpenAPI structure and semantic
negative controls. It is not a full external OpenAPI conformance validator or
runtime integration test. Generated endpoint parity and three-layer execution
remain future implementation checks.

## Method references

The SHAP baseline/output relation and background modes follow the
[TreeExplainer documentation](https://shap.readthedocs.io/en/stable/generated/shap.TreeExplainer.html).
LIME's local model, weights, seed, neighbourhood and weighted R-squared metadata
follow the [LIME documentation](https://lime-ml.readthedocs.io/en/latest/lime.html).
CatBoost distinguishes RAW and probability outputs in its
[model-values documentation](https://catboost.ai/docs/en/concepts/output-data_model-value-output).
Project-specific bounds, unit tokens and target mapping still require team review;
these references do not establish the delivered model's explanation quality.

## Acceptance and WIT-67 readiness

- [x] Versioned public/internal OpenAPI and shared request/success/error schemas.
- [x] Required/nullable fields, identities, units, finite values and HTTP mappings.
- [x] Separate SHAP RAW, LIME local surrogate and global importance conventions.
- [x] Synthetic success/error fixtures and executable structural/semantic checks.
- [x] Session/CSRF, ownership, internal Bearer and bounded-work requirements.
- [ ] Another team member reviews this contract; engine/frontend owners approve
  identities, units, target mapping, limits and time budget.
- [ ] All three layer owners validate these examples in their integration tests;
  CI and approved-model workload checks pass.

WIT-58 remains **In Progress / review pending**, never Done from this document.
WIT-67 can prepare against mocks, but needs the reviewed contract, historical
feature reconstruction strategy, approved compatible artifact delivery, immutable
schema/catalog and reference data, session/ownership negative tests, cancellation/
capacity enforcement, upstream validation and sanitized error mapping before live
acceptance. WIT-68 storage design and WIT-61 traceability remain separate tasks.
See [session progress and model findings](../../../wit-58-progress.md).
