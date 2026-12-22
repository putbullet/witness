# WITNESS AI Engine

The canonical FastAPI service is built from this directory by the root Compose
stack. It exposes `/health` and internal capture and classification routes,
used only by the authenticated Spring backend:

```text
GET /internal/captures/{server-generated-key}/preview?expected_size_bytes={stored-size}
POST /internal/captures/{server-generated-key}/validate?expected_size_bytes={stored-size}&expected_sha256={stored-digest}
GET /internal/analysis-readiness
POST /internal/captures/{server-generated-key}/observations
POST /internal/predictions/classify
POST /internal/explanations
POST /internal/explanations/global
```

The engine port is not published outside the Compose network, and internal routes
require the shared `WITNESS_ENGINE_INTERNAL_TOKEN` bearer credential.
Capture routes accept only server-generated UUID capture keys and read the captures volume
read-only. Validation verifies the stored size and SHA-256, parses the full
capture through EOF with Scapy, and returns a packet count or a structured,
safe error code. It rejects malformed, truncated, empty, unsupported, or
integrity-mismatched captures, but accepts non-IP packets and snaplen-truncated
payloads. For analysis, the observations route also checks capture integrity,
extracts flows with CICFlowMeter, applies the loaded manifest's feature contract,
and returns a complete batch for classification. No predictions are returned
unless an approved compatible model is loaded. Both SHAP (`WIT-15`) and LIME (`WIT-18`) explanations are served through the authenticated internal `POST /internal/explanations` endpoint.

Preview requires the backend to verify ownership and `AVAILABLE` status first.
It streams the complete capture for statistics and returns at most 50 packet
rows. Preview and validation reuse Scapy's capture parser.

Runtime dependencies are pinned in `requirements.txt` and resolved in
`requirements-lock.txt`. The engine has no database credentials. Its API docs
are available internally at `http://engine:8000/docs` while the Compose stack is
running.

## LIME (WIT-18)

`app.services.lime_explainer.LimeExplanationService` computes an individual
explanation from a verified `CatBoostPredictor`, its prepared observation,
and an explicitly supplied, authorized reference dataset in the same model's
prepared feature schema. The service requires a reference identifier and
model version, and records the reference fingerprint, row count, seed and
sampling parameters. The reference dataset must be selected and authorized
by the team for the approved model (WIT-57).

LIME uses quartile discretization, a local weighted linear regression and the
same class probabilities (including calibration) as classification. The
returned signed weights describe the local surrogate's feature conditions.
Its intercept, predicted value and weighted R² fidelity describe that
surrogate. These weights are approximations and may vary with the reference
dataset and sampling parameters.

The endpoint uses seed 42 and 2,000 samples. One isolated subprocess per engine
instance verifies the same approved model bundle and performs the calculation.
The parent enforces the requested budget (at most 10 seconds, including body
receipt and worker startup), kills and reaps a worker that exceeds it, and
rejects concurrent requests with 429. Request and response bodies are capped
at 256 KiB. The engine validates the original WIT-58 shared JSON Schema,
reproduces the persisted class and probability scores, verifies target index,
feature order and units, and returns the approved reference metadata and
actual LIME output.

## SHAP (WIT-15)

`app.services.explainer.ShapTreeExplainerService` computes deterministic local
TreeSHAP attributions in **RAW** log-odds/margin output space (`outputSpace: "RAW"`,
`featurePerturbation: "TREE_PATH_DEPENDENT"`, `approximate: false`, `referenceData: null`)
using the exact same verified CatBoost model, `FeatureSchemaContract`, and prepared
observation input that produced the persisted prediction.

- **Class selection & orientation:** For binary CatBoost models (`RawFormulaVal` explains
  `classes_[1]`), `classes_[0]` targets (such as `ATTACK` / `MALICIOUS` in
  `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`) negate the raw output, baseline, and signed
  SHAP vector together so positive values always increase the target class's raw margin.
  For multiclass models, `targetClassIndex` selects that exact class logit.
- **Independent additivity gate:** `modelOutput` is evaluated independently via
  `model.predict(..., prediction_type="RawFormulaVal")`, never reconstructed by summing
  SHAP contributions. Calculations failing
  `|modelOutput - (baseline + sum(contributions))| <= 1e-6 + 1e-5 * |modelOutput|`
  fail closed with `ENGINE_INVALID_RESPONSE` (`500`).
- **Non-causality & semantics:** Signed SHAP contributions explain local model behavior
  in RAW log-odds/logit units; they are **not** probabilities, percentages, or causal
  proof of an attack. See [WIT-15 implementation & WIT-16 handoff](../docs/testing/wit-15-individual-shap-explanation.md).

## Global Feature Importance (WIT-17)

`app.services.global_importance` computes bounded, reproducible global SHAP rankings
using **mean absolute SHAP** (`(1/N) * sum(|SHAP_{i,j}|)`) in `RAW` space from verified
WIT-15 `ShapTreeExplainerService` explanations, exposed internally via Bearer-authenticated
`POST /internal/explanations/global` and formatted strictly to the `WIT-58` `GlobalImportance`
schema (`docs/api/xai/v1/schemas.json`). Empty populations, missing/reordered features,
mixed model versions, mixed explained classes, non-`RAW` spaces, duplicate observation IDs,
non-finite values, or failed additivity records fail closed. See [WIT-17 global SHAP documentation](../docs/testing/wit-17-global-feature-importance.md).

### Operator provisioning

Use the same independently reviewed profile file and SHA-256 as Spring Boot
(`WITNESS_EXPLANATION_PROFILES_PATH` and `WITNESS_EXPLANATION_PROFILES_SHA256`).
Each profile identifies the model registry UUID, model version, feature schema
version, native class order, decision threshold, ordered feature names and
normalized units, provenance and approved references. The engine additionally
requires these settings:

| Setting | Required value |
| --- | --- |
| `WITNESS_EXPLANATION_CATALOG_PATH` | Absolute path under `/models` to the reviewed JSON array of feature names/units in model order. Its exact-byte SHA-256 must match the profile. |
| `WITNESS_EXPLANATION_PIPELINE_REVISION` | Approved immutable extraction/preprocessing source revision from the deployed build, matching the profile. |
| `WITNESS_LIME_REFERENCE_PATH` | Absolute path under `/models` to the approved CSV containing only model-ready numeric features in exact schema order. |
| `WITNESS_LIME_REFERENCE_ID` | The reference identity among the profile's approved references, with matching exact-byte SHA-256 and row count (2–10,000). |

All settings default empty. Use an authorized representative reference dataset
approved for the model. WIT-57's eight-row reference CSV is synthetic test data.
The engine never selects these test fixtures automatically or derives a reference
from another user's capture. Missing or mismatched approval inputs fail closed.

The tests in `tests/test_lime_api.py` exercise the authenticated FastAPI route,
registered v1.2.0 CatBoost artifact and WIT-57 synthetic test observations and
reference data in an isolated temporary profile. Live public gateway acceptance
requires the operator-approved production profile/reference and verified retained
FEATURES artifacts in Spring Boot. See the
[WIT-67 integration report](../docs/testing/wit-67-secure-explanation-gateway.md).
