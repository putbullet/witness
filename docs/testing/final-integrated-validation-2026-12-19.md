# Final integrated WITNESS validation — 19 December 2026

**PASS: the actual localhost:3000 application completed the authenticated PCAP-to-results workflow.**
All four containers are healthy. The deployed engine reports `model_ready: true`
and `analysis_pipeline_ready: true` with the approved CatBoost v1.2.0 artifact.
This is local functional acceptance, not production certification or a detection-accuracy benchmark.

## Deployment and preservation

After explicit authorization, engine, backend and frontend were recreated
sequentially using the newly built images, with health checks between services:

```sh
docker compose up -d --no-deps --force-recreate --wait engine
docker compose up -d --no-deps --force-recreate --wait backend
docker compose up -d --no-deps --force-recreate --wait frontend
```

PostgreSQL was not recreated: its container remains
`f3966949eea6caa316a53d46fc73ec45684df0d28e0c6e075a210f14532e1165`.
The existing three users and all named volumes were preserved. The validation
added one dedicated synthetic USER, retained inactive afterward, one capture,
one completed analysis and 120 genuine model predictions. No stash, existing
record, database or persistent volume was deleted. No blocking runtime regression
required rollback. The prepared `pre-final-integration-20261219` image tags remain
available. A private pre-registration database dump was decoded successfully;
this is not a restore test or durable backup guarantee.

Frontend publishes only `127.0.0.1:3000`; backend, engine and PostgreSQL have no
host ports. Running service image IDs matched their newly built image tags.
Private ADMIN and USER credentials were entered directly in the headed browser;
no private password was read, printed, committed or embedded in automation.

## Approved model and additive registration

The ignored local `.env` selects the documented artifact directory and exact
manifest/version/digest. Unrelated settings were preserved:

```dotenv
WITNESS_MODEL_HOST_DIR=./engine/training/artifacts
WITNESS_MODEL_MANIFEST_PATH=/models/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json
WITNESS_EXPECTED_MODEL_VERSION=WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0
WITNESS_EXPECTED_MANIFEST_SHA256=a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b
```

The [reviewed registration SQL](evidence/register-approved-model-v1.2.0.sql)
contains a transaction and two `INSERT ... ON CONFLICT DO NOTHING` statements.
It does not replace existing metadata or delete evaluations. Applied once against
an empty registry, it added exactly one active model and one evaluation copied
from the approved bundle. The upstream registration command that deletes
existing evaluations was not used. Future execution requires checking registry
identity/compatibility first; conflict preservation does not repair mismatched rows.

| Verified model property | Value |
| --- | --- |
| Version | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` |
| Manifest SHA-256 | `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` |
| Artifact SHA-256 | `12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221` |
| Fitted preprocessing SHA-256 | `29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a` |
| Preprocessing | `median-imputer-v1` |
| Feature schema | `witness-scan-no-win-58-v1`, 58 strictly ordered features, 32 explicit exclusions |
| Runtime feature-contract SHA-256 | `1b59cea19860c1102582b302194e353be3f64da36931be6177741caa2c40f304` |
| Raw classes / public mapping | ATTACK=0 → MALICIOUS; BENIGN=1 → BENIGN |
| Decision threshold | 0.54 |

The contract digest includes excluded/metadata columns, strict order and
preprocessing settings; it is not a hash of names alone. Integrity checks were
not bypassed. The official model was not retrained or modified. Engine tests
also compare reference-PCAP and reference-CSV inference through fitted preprocessing.
[Observed metadata](../api/xai/v1/integrated-model-profile.json) contains no explanation outputs.

## Actual website acceptance

| Acceptance check | Verified result |
| --- | --- |
| ADMIN and USER login | PASS — real session authentication through the updated website |
| Capture import | PASS — clearly labelled synthetic 720-packet PCAP, 58,944 bytes, HTTP 201; AVAILABLE |
| Analysis submission | PASS — HTTP 202; extraction and CatBoost classification reached COMPLETED |
| PostgreSQL persistence | PASS — 120 predictions, 60 Normal / 60 Suspicious, exact registered model version; independent read-only SQL matched results |
| Results and refresh | PASS — nonempty persisted results survived browser refresh |
| All-results pagination | PASS — pages 50/50/20, 120 unique observations, UI identities matched API |
| Normal / Suspicious filters | PASS — each 60 observations, pages 50/10, UI identities/classes matched API |
| CSV exports | PASS — All 120, Normal 60, Suspicious 60, unique IDs and finite scores in [0,1]; final-page export includes the entire filtered population |
| ADMIN account controls | PASS — Create, Refresh, Edit, Activate, Deactivate; styled controls and visible local SVGs |
| Status persistence | PASS — inactive and active states survived refresh |
| Deactivation | PASS — fresh login and existing session rejected with 401 |
| Reactivation | PASS — fresh login 204; a separate untouched old session still rejected with 401 |
| Account menu and logout, both roles | PASS — Escape restores focus; logout 204, redirects to login; old session 401 |
| Validation account afterward | Retained inactive; generated test credentials discarded from browser automation memory |

Input packets were synthesized by remapping the committed reference capture into
60 independent address pairs and recalculating checksums. Every prediction was
computed by the approved model; no predictions were inserted or fabricated.
This input tests application behavior, not scientific detection performance.
[Sanitized browser evidence](evidence/final-browser-validation-2026-12-19.json)
and [regression/CSV summary](evidence/final-regressions-2026-12-19.json)
exclude private account identifiers, credentials, cookies and raw captures.
[Deployment evidence](evidence/final-deployment-2026-12-19.json) records image
identity, preserved PostgreSQL identity, exact runtime hashes and persistence totals.

## Security and resource verification

- Missing/invalid CSRF tokens: 403; USER administrator operations: 403.
- Foreign capture, results and CSV: 404; ADMIN access to USER results: 403.
- ADMIN activation target: 404; missing-CSRF account action: 403.
- Repeated activation is idempotent and preserves a valid active session.
- Session cookie: HttpOnly, SameSite=Lax. Local HTTP uses Secure=false;
  production requires HTTPS and the Secure-cookie override.
- Missing/invalid internal Bearer authentication: 401. Engine is not host-published.
- CSP headers are active. The deployed frontend image passed direct-peer login
  rate-limit checks, including spoofed forwarded addresses, in an isolated clone
  so the real credential workflow was not throttled by deliberate negative tests.
- Packet caps cover `cicflowmeter_0_5_0`, `cic_unsw_nb15`, `witness_v1_2`,
  PCAP and PCAPNG, counting unsupported packets before filtering: accept the
  boundary and reject the next packet. Default deployed cap is 250,000 packets.
- Backend integration verifies PostgreSQL admission: one running analysis,
  expired claim failed once, slot reused. Defaults are 32 pending, 1 running,
  300-second preparation, 600-second classification and 1,200-second claim deadline.
  Export default cap is 10,000 rows. These are bounded safeguards, not capacity measurements.

## Regression results and corrections

| Check | Result |
| --- | --- |
| Frontend | PASS — 121 tests / 14 files; lint; Docker production build |
| Backend complete Testcontainers suite | PASS — 136 tests / 22 classes; zero failures, errors or skipped tests |
| Engine complete suite | PASS — 104 tests, network-disabled container with repository/model read-only |
| Packet-limit focused regression | PASS — 6 tests covering all extraction profiles and both capture formats |
| Contract validator | PASS — 18 schemas, 2 proposed operations, 18 fixtures, 18 example links, 14 negative controls; exact model metadata/order |
| Git whitespace checks | PASS — combined working changes and existing staged changes |

One legacy integration assertion expected two running jobs despite the new limit
of one. The test now proves serialized claims, expiration and slot reuse without
weakening the limit. Five integration classes now close their application contexts
before their temporary Testcontainers databases disappear. The final complete
suite passed normally. Five real `CaptureStorageTests` had been hidden by generic
`storage/` ignore patterns; exact source exceptions now include them in Git and
Docker builds. They are source tests, not orphaned compiled tests.

CI now covers PRs into `develop` as required by CONTRIBUTING.md and runs the
existing-dependency XAI validator. Hosted CI results must be checked separately.
Automated Standards/Spec review found no blockers; one advisory duplicated-loading
pattern in AdminUsersPage remains. See [review findings](integrated-review-2026-12-19.md).

## WIT-58 acceptance and WIT-67 prerequisites

WIT-58's [public/internal OpenAPI and shared schemas](../api/xai/v1/README.md)
remain proposed version 1.0.0 contracts. SHAP uses signed RAW contributions,
explicit target, independent actual output and additivity expectations; LIME uses
local conditions/weights, seed, reference provenance and fidelity. They establish
no causality and incompatible scales must not be compared. Global importance is
separate. All explanation fixtures are explicitly synthetic. No algorithm,
gateway, explanation persistence or frontend chart was implemented.

- [x] Inspect real Spring/FastAPI/React identity, persistence, authentication and model boundaries.
- [x] Document public session/CSRF/ownership/completed-analysis requirements and internal Bearer identity.
- [x] Define versioned requests/responses, scientific semantics, units, errors and resource bounds.
- [x] Validate OpenAPI references, shared schemas, synthetic examples and negative controls.
- [x] Revalidate exact approved artifact, preprocessing, 58-feature order and class mapping.
- [x] Verify the actual application independently of synthetic explanation examples.
- [ ] Another team member reviews and accepts the contract across engine/backend/frontend.

**WIT-58 is not Done; human review remains required. No Jira status was changed.**
Before WIT-67 implementation:

1. Approve a versioned display catalog: current packet-length variance says
   `bytes` instead of squared bytes and rates use generic `units/sec`.
   Preserve the approved manifest and hash the corrected display catalog separately.
2. Establish immutable complete pipeline/build provenance. Current deployed images
   were built from uncommitted source; a bare baseline HEAD is insufficient.
3. Resolve historical model/catalog/reference lookup and reproducible exact inputs.
   Predictions do not persist feature vectors; current registry lookup is ID/version only.
4. Preserve explicit raw target indices/mapping; do not assume index 1 is malicious.
5. Independently compute RAW output for SHAP additivity: the current helper derives
   its reported output from its own baseline/contribution sum.
6. Implement/review ownership, CSRF, bounded authenticated engine calls, cancellation,
   input/output validation and safe errors. Do not copy the 300-second full-capture
   preparation timeout into the proposed 15-second explanation path.
7. Obtain human cross-layer contract review and implementation CI acceptance.

Remaining production risks: existing database bootstrap/runtime privilege separation
has not been deployed; TLS/Secure cookies, durable restore-tested backups,
aggregate disk/CPU/memory quotas and comprehensive dependency/image advisory scans
need separate validation. These do not block the verified local workflow.
