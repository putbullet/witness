# WITNESS continuation — 19 December 2026

This is the historical pre-fast-forward report. See the [current integrated
validation](testing/final-integrated-validation-2026-12-19.md) for the merged
model pipeline, configuration, new regression results and live-deployment status.

**WIT-58: contract validation passed; team review and cross-layer acceptance pending.**
**Historical administrator status below is superseded: authenticated live acceptance now PASS in the current integrated report.**

This report distinguishes current observations from the earlier isolated tests
in [the security review](security-review-2026-12-17.md). No commit, push, Jira
update, service recreation, database write or volume deletion was performed in
this continuation. Existing uncommitted application changes were preserved.

## Running administrator workspace

The earlier statement that localhost still runs the old containers is outdated.
At inspection, all four Compose services were healthy and had been recreated
before this continuation, at approximately 19:52 UTC on 19 December. Frontend
binds `127.0.0.1:3000`; backend, engine and PostgreSQL have no published host
ports. Running frontend/backend/engine image IDs equal their current built tags:

| Image | Running image ID |
| --- | --- |
| frontend | `acb41f3d1e86d0073e59be5b253d1535ccf56a1a052e5d5cf0671960746dbcc5` |
| backend | `32015397f84934e02f0849a61476a6de2344ab277938d1c8619c93390f28de8c` |
| engine | `ad47754c0f79ad4aa184f023cba0eef89437d00aa9f44801fc1688f02155041b` |

The deployed frontend bundle contains activation, confirmation, account-menu and
session-invalidation text. Inspection of the deployed JAR confirmed activation
methods and the account-revision/session-invalidation mechanisms. These checks
are evidence that the improvements are present, not authenticated acceptance
or byte-for-byte source/build reproducibility. Local/deployed JAR and JS asset
hashes differ; binary equality was not claimed. No confirmed functional
regression was identified by the checks possible without credentials.

The database mounts `witness-postgres-data`; shared application mounts remain
`witness-captures` and `witness-results`. Read-only counts were 3 users, 0
captures, 0 analyses and 0 predictions. `model_versions` returned no rows.
This session did not change those records or any persistent volume.

| Requested actual-localhost acceptance | Result this continuation |
| --- | --- |
| Login page and local graphics | PASS — Chromium loaded the real site; screenshot (local evidence `output/playwright/wit58-live-login.png`, excluded from publication) inspected |
| Administrator login | PENDING — private administrator credentials requested |
| User accounts page; Refresh and Create user | PENDING authenticated browser acceptance |
| Edit, Activate, Deactivate and visible local SVG icons | PENDING authenticated browser acceptance; bundle/source checks alone do not verify rendering |
| Deactivate and reject fresh USER login | PENDING designated test-user access |
| Reactivate and allow fresh login; reject stale session | PENDING designated test-user access |
| Status persists after page refresh | PENDING authenticated browser and PostgreSQL acceptance |
| Account dropdown, keyboard behavior and logout | PENDING authenticated browser acceptance |
| Anonymous profile and users list | PASS — both returned 401 |
| Activation without CSRF | PASS — 403 using a nonexistent target |
| Anonymous activation with valid CSRF | PASS — 401; no account changed |
| Login without CSRF | PASS — 403 |
| USER denial, ADMIN-target denial, authenticated CSRF checks | PENDING authenticated browser acceptance |

The previous isolated-browser workflow remains prior evidence only. The live
login console showed expected 401/403 responses from deliberate negative checks;
no application exception was observed on that page. It does not establish CSP
or accessibility acceptance for authenticated pages.

### Update preparation and approvals

No further recreation is currently justified: the running application images
match the existing built tags and include the new account controls. Credentials
and isolated integration-test cleanup approval were requested asynchronously;
neither has been supplied at the time of this report. Do not reset account
passwords or insert a new ADMIN to bypass this blocker.

If live verification identifies a regression that requires a new application
image, first preserve rollback images, verify a private database backup where
applicable, build the reviewed frontend/backend changes, then obtain explicit
approval for these exact service-replacement commands:

```sh
docker compose up -d --no-deps --force-recreate --wait backend
docker compose up -d --no-deps --force-recreate --wait frontend
```

They briefly interrupt application traffic and invalidate backend sessions.
`--no-deps` leaves PostgreSQL and engine running; named data volumes stay mounted.
Run one service at a time and verify health before proceeding. Do not use
`down`, `-v`, `--remove-orphans`, pruning, or recreate PostgreSQL. Engine/model
activation is a separate reviewed integration/deployment decision.

The pending backend integration command is `./mvnw -B test` from `backend/`.
It uses separately configured PostgreSQL Testcontainers, creates synthetic
records, exercises deletion/constraint cases there, and removes its temporary
containers automatically. AGENTS.md requires explicit approval for this cleanup;
the live database and its volumes are outside those test configurations.

## WIT-58 deliverables and validation

- [Normative contract, science, units, security and React behavior](api/xai/v1/README.md).
- [Public OpenAPI](api/xai/v1/public.openapi.json) and [internal OpenAPI](api/xai/v1/internal.openapi.json), version 1.0.0.
- [Shared schemas](api/xai/v1/schemas.json) and [synthetic fixture index](api/xai/v1/fixtures/index.json).
- [Repository review](api/xai/v1/repository-review.md), including gaps that WIT-67/WIT-68 must resolve.
- [Validator](../scripts/validate_xai_contract.cjs), using the existing frontend Ajv dependency.

Reviewed the existing draft and corrected observation-ID bounds to the actual
255-character persistence limit; distinguished session-filter 401 from the
existing inactive-account service guard's 403; fixed internal validation and
unconfigured-token envelopes; linked OpenAPI examples; added original prediction
scores, explicit SHAP settings, catalog and pipeline provenance; bounded counts
and UTC timestamps; strengthened structural, semantic and error-status checks.
All explanation numbers and provenance in these fixtures are invented, including
the deliberately inconsistent upstream payload. No algorithm, gateway,
persistence change or chart was implemented.

| Validation | Result |
| --- | --- |
| Frontend `npm test -- --reporter=dot` | PASS — 121 tests, 14 files |
| Frontend `npm run lint` | PASS |
| Backend `./mvnw -B -ntp '-Dtest=!**/*IntegrationTests' test` | PASS outside sandbox — 43 tests plus 5 real `CaptureStorageTests` whose source was hidden by generic storage ignore patterns; the current full suite includes all 136 tests |
| Initial sandboxed backend attempt | JVM agent attachment blocked; rerun outside sandbox passed, no application fix needed |
| Backend Testcontainers integration suite | NOT RUN — approval pending |
| `node scripts/validate_xai_contract.cjs` | PASS — 18 schemas, 2 proposed operations, 18 fixtures, 18 example links, 14 negative controls |
| Python standard-library strict JSON parsing | PASS — 18 fixtures and index; duplicate keys/non-finite constants rejected |
| `git diff --check` | PASS at report preparation; rechecked after final edits |

The validator checks local references, JSON Schema validity, fixture/envelope
agreement with OpenAPI, bounds, request/response identities, additivity and
negative controls. It is not a complete OpenAPI conformance validator, a Java/
Python runtime schema implementation, a cross-layer integration run or CI.
No new dependency was added. The frontend build and isolated 43-test baseline
reported previously remain prior evidence; no new application image was built.

## Model availability investigation

Jira [WIT-57](https://belgasimothmane.atlassian.net/browse/WIT-57) is Done and
assigned to Soulaimane ETT. Its implementation report describes a reused v1.2.0
model and local HTTP verification, while explicitly retaining live database,
formal coordination and CI caveats. Jira completion alone is not deployment
approval evidence.

`git ls-remote` followed by a scoped fetch established:

- Working checkout: local `main` at `bc9b113`, with substantial existing
  uncommitted changes; **12 commits behind** current remote main.
- WIT-57 branch: `0dfbc3b6aca25c86ded4a061a52cc33f48219235`.
- Remote main: `6a1a2e88ff9d37051eb4df8cef2f26dc317dae43`, merge of PR #43 for WIT-57.
- Both remote refs contain the same model bundle at
  `engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/`.

Raw Git blob inspection, without deserializing a model or joblib artifact,
verified:

| Bundle component | Bytes / SHA-256 |
| --- | --- |
| CBM | 457104 bytes; `12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221` — matches manifest |
| Preprocessor | 2247 bytes; `29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a` — matches manifest |
| Exact Git/LF manifest | `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` |

The manifest declares model version `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`,
58 ordered features, schema `witness-scan-no-win-58-v1`, threshold 0.54,
`median-imputer-v1`, class indices ATTACK=0/BENIGN=1 and mapping
ATTACK→MALICIOUS/BENIGN→BENIGN. The Windows/CRLF manifest digest documented
upstream differs; approval must pin the exact delivered bytes, without runtime
line-ending normalization or bypassing integrity checks.

Live engine observations were `model_ready: false`, `model_version: null`,
`analysis_pipeline_ready: false`, zero files under `/models`, and unset
`WITNESS_MODEL_MANIFEST_PATH`, `WITNESS_EXPECTED_MODEL_VERSION` and
`WITNESS_EXPECTED_MANIFEST_SHA256`. PostgreSQL also has no registered model.
This is an unintegrated checkout/deployment, not evidence that the merged bundle
does not exist.

**Do not copy only the artifact into this runtime.** Remote main includes a
custom `cic_unsw_extractor.py`, 58-feature preparation, schema-version handling
and SHAP binary-polarity changes absent from this checkout. The old and new
pipelines share the nominal cicflowmeter dependency but differ in units and
feature semantics. Integrate/review the compatible source in a separate change,
obtain the team's explicit artifact/evaluation approval and exact manifest pin,
review model registry/evaluation registration, then seek deployment approval.
No training, artifact activation, integrity bypass or registry mutation occurred.

The upstream catalog's packet-length variance is labelled `bytes` although
the extractor computes squared-byte sample variance; its rates say `units/sec`.
Resolve these catalog/display-unit ambiguities with engine/frontend owners
before live explanation acceptance. No upstream catalog or manifest was edited.

## WIT-58 acceptance and project progress

| Jira acceptance criterion | Evidence / remaining requirement |
| --- | --- |
| Success/failure schemas, required/null/non-finite values and HTTP statuses | Documented and structurally/semantically validated locally |
| SHAP, LIME, global and error examples validated with all three layers | Shared fixtures validated; actual Spring/FastAPI/React integration validation and owner review remain pending |
| Identity and unit formats approved by engine/frontend owners | Proposed using inspected source; approval pending, including catalog corrections |
| Versioned OpenAPI and examples available to mocks | Files ready locally; no commit/push/publication performed |
| Another team member reviews session/CSRF/Bearer coherence | Pending human review; this session is not independent team approval |
| Relevant CI and common-branch integration | Not run/performed in this session |

Jira read-only snapshot on 19 December: WIT-57 Done; WIT-58 and WIT-67 In
Progress; WIT-15, WIT-18, WIT-16, WIT-68 and WIT-61 To Do. No statuses changed.
WIT-58 must remain **In Progress / review pending**, not Done.

### Remaining requirements for WIT-67

1. Human contract review plus engine/frontend approval of identifiers, class
   mapping, unit tokens, provenance, response sizes and time budgets.
2. Safely reconcile this dirty checkout with the compatible merged model
   pipeline; obtain approved exact artifacts, catalog and reference-data delivery,
   then separately authorize registration/deployment and verify real readiness.
3. Resolve historical model/provenance lookup beyond the current
   `ValidatedModelLookup` ID/version-only interface. Persisted predictions do not
   contain their model-ready feature vectors; define approved reproducible
   reconstruction or immutable feature snapshots and compare stored scores.
4. Keep reconstruction within the public deadline. The existing full-capture
   preparation path has a 300-second timeout; it cannot simply be reused in a
   synchronous 15-second explanation request.
5. Build gateway ownership/session/CSRF and internal Bearer enforcement,
   admission/cancellation limits, bounded parsing, exact identity/provenance
   validation and sanitized error mapping in WIT-67, with cross-user and malformed
   upstream negative tests. Algorithms remain WIT-15/WIT-18; persistence and
   traceability remain WIT-68/WIT-61.

## Files changed in this continuation

`docs/api/README.md`, the existing `docs/api/xai/v1/` draft and fixtures,
`scripts/validate_xai_contract.cjs`, this report, the security-review continuation
note, and `output/playwright/wit58-live-login.png`. See the fixture index for all
18 JSON payloads. The many pre-existing application changes remain uncommitted
and were not overwritten or attributed to this continuation.

Unresolved risks are authenticated live acceptance, approved integration tests,
team contract review/cross-layer/CI acceptance, source/deployment drift from
remote main, historical feature availability and approved provenance/catalog
integration. Existing production TLS/database-role/capacity findings in the
security review remain separate open work.
