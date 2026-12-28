# WIT-17 (US17) — Global SHAP Feature Importance

**Date:** 2026-12-22  
**Branch:** `feature/WIT-17-global-feature-importance` (branched from `main` at `7751c4c`)  
**Approved Model Referenced:** `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` (`witness-scan-no-win-58-v1`, `median-imputer-v1`)  
**Contract Alignment:** `WIT-58` `GlobalImportance` (`docs/api/xai/v1/schemas.json`), PostgreSQL `analysis_feature_importance` (`V4__create_predictions_and_explanations.sql`), `ShapTreeExplainerService` (`WIT-15`), `ShapContributionChart` (`WIT-16`).

---

## 1. Aggregation Formula & Rationale

For a compatible population of $N \ge 1$ flows and each feature $j$:

$$\text{GlobalImportance}(feature_j) = \frac{1}{N} \sum_{i=1}^{N} |\text{SHAP}_{i,j}|$$

1. **Why mean absolute SHAP (`mean(|SHAP|)`) is used instead of signed mean (`mean(SHAP)`):**
   - Individual SHAP values are **signed** in `RAW` log-odds units (pushing the target class margin higher or lower depending on flow context).
   - Averaging signed contributions directly causes positive and negative impacts to cancel out (`+3.0` on one attack flow and `-3.0` on another would yield `0.0`), falsely making an active discriminator look unimportant.
   - Taking `abs(SHAP_{i,j})` *before* averaging guarantees non-negative (`>= 0.0`) magnitudes measuring average overall strength across the population.
2. **Local SHAP vs. Global Feature Importance:**
   - **Local SHAP (`WIT-15`):** Signed contributions explaining *one* prediction (`baseline + sum(SHAP) == modelOutput` in `RAW` space), showing direction (`+` toward / `−` away from target class).
   - **Global Importance (`WIT-17`):** Unsigned descending ranking over a bounded sample ($N$) for one declared scope, target class, and model version. **Direction is intentionally lost** and additivity to a single output does not apply.
3. **Non-causal interpretation:** High global `mean(|SHAP|)` indicates high statistical sensitivity of this CatBoost model's output on this population; it does **not** prove causal attack behavior, network root cause, or rule correctness.

### Manually Verifiable Synthetic Reference Example (`SYNTHETIC_FIXTURE_ONLY`)

Given `3` synthetic observations over 4 features (`F_A`, `F_B`, `F_C`, `F_D`):

| Observation | `F_A` | `F_B` | `F_C` | `F_D` |
|---|---:|---:|---:|---:|
| `obs-1` | `-3.0` | `+1.0` | `0.0` | `-0.2` |
| `obs-2` | `+3.0` | `-1.0` | `0.0` | `+0.8` |
| `obs-3` | `0.0` | `-1.0` | `0.0` | `+0.5` |
| **Signed Mean (WRONG)** | `0.0` | `-0.333` | `0.0` | `+0.367` |
| **`mean(\|SHAP\|)` (WIT-17)** | **`2.0`** (`(3+3+0)/3`) | **`1.0`** (`(1+1+1)/3`) | **`0.0`** | **`0.5`** (`(0.2+0.8+0.5)/3`) |
| **WIT-17 Descending Rank** | **#1** | **#2** | **#4** | **#3** |

Verified deterministically by `test_manual_reference_takes_abs_before_mean_and_ranks_descending` in `engine/tests/test_wit17_global_importance.py`.

---

## 2. Population Selection, Boundedness & Reproducibility

Implemented in `engine/app/services/global_importance.py` (`select_global_population`):

- **Scopes (`FeatureImportanceScope`):**
  - `ALL_FLOWS`: all eligible flows in the population (for one declared `targetClass` / `targetClassIndex`, e.g., `MALICIOUS` at index `0`).
  - `MALICIOUS_FLOWS`: filters strictly to flows predicted `MALICIOUS`, explicitly recording excluded non-malicious flows (`EXCLUDED_BY_MALICIOUS_FLOWS_SCOPE`). Empty filtered populations fail explicitly (`FEATURES_UNAVAILABLE`), never returning invented zeros.
- **Bounded sample size:** Defaults to `200`, hard-capped at `MAX_GLOBAL_SAMPLE_SIZE = 500` (`requestedSampleSize` validated within `[1, 500]`).
- **Deterministic canonical ordering & strategies:**
  - Candidates are validated for unique `observation_id` and `flow_index`, then sorted deterministically by `(flow_index, observation_id)` so caller ordering does not affect selection or digests.
  - **`ALL`:** used automatically when `eligible_size <= requested_sample_size` (`seed: null`). Fewer observations than requested never triggers synthetic padding (`sampleSize == eligible_size`).
  - **`UNIFORM_DETERMINISTIC`:** used when `eligible_size > requested_sample_size` with a 32-bit unsigned integer `seed` (`np.random.Generator(np.random.PCG64(seed))` without replacement).
  - **`FIRST_N`:** deterministic canonical prefix when `seed` is `null` and `strategy` allows it.
  - **`EVENLY_SPACED_DETERMINISTIC`:** the authenticated Spring gateway's bounded preselection across canonical flow order. The engine calculates over every supplied selected flow; `populationSize` remains the full analysis flow count, and the observation-set digest identifies the selected subset.
- **Observation set provenance:** Every result records `populationSize`, `eligibleSize`, `requestedSampleSize`, `sampleSize`, `strategy`, `seed`, `observationSetSha256` (SHA-256 over canonical `[flowIndex, observationId]` list), `includedObservationIds`, and `excludedObservations`.

---

## 3. Compatibility & Fail-Closed Validation

`aggregate_global_shap_importance` and `compute_global_shap_from_observations` reject invalid populations explicitly before returning any ranking:

- **Empty population (`[]`) or all-excluded scope:** rejected (`INVALID_OBSERVATIONS` / `FEATURES_UNAVAILABLE`).
- **Duplicate observations (`observation_id` or `flow_index`):** rejected (`INVALID_OBSERVATIONS`), enforcing `WIT-58` uniqueness.
- **Model identity mismatches:** mixed or mismatched `modelVersion`, `modelVersionId`, or provenance/artifact metadata fail closed (`MODEL_VERSION_MISMATCH` / `MODEL_COMPATIBILITY_ERROR`). No mixing of production and fixture models.
- **Feature schema mismatches:** missing, extra, or reordered feature keys fail closed (`SCHEMA_MISMATCH`).
- **Class / output-space mismatches:** mixed `explained_label` / `targetClassIndex` (`EXPLAINED_CLASS_MISMATCH`) or non-`RAW` output space (`EXPLANATION_UNAVAILABLE`) fail closed.
- **Invalid numeric / unvalidated inputs:** `NaN`, `±Inf`, booleans, non-numeric strings (`INVALID_OBSERVATIONS`), or records with `additivityValidated = false` (`ADDITIVITY_FAILED`) fail closed.
- **Unavailable model:** unloaded CatBoost / missing profile returns `ModelNotReadyError` / `503 HISTORICAL_MODEL_UNAVAILABLE` — static fixtures are **never** substituted.

---

## 4. Internal API & Real Model Test Example

- **Internal Engine Endpoint:** `POST /internal/explanations/global` (`engine/app/main.py` -> `explanation_api.py:explain_global_request` -> `explanation_worker.py:calculate_global_shap`)
  - Protected by `Authorization: Bearer <WITNESS_ENGINE_INTERNAL_TOKEN>` (`401`/`503`).
  - Uses the shared `_admission` lock (`429`), `256 KiB` body cap (`413`), `<= 10s` subprocess worker timeout (`504`), profile/catalog/provenance verification (`422`), batch prediction verification (`409`), `WIT-15` `ShapTreeExplainerService`, and `WIT-58 GlobalImportance` schema validation (`500` on invalid result).

### Tested Response Example (`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` on `4` Synthetic `WIT-57` Observations)

> **Scope note:** The payload below was computed by the real approved `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` artifact in `test_wit17_global_importance.py` over the **4 synthetic `WIT-57` test observations** (`xai-normal-dns-01`, `xai-normal-https-02`, `xai-suspicious-syn-scan-01`, `xai-suspicious-rst-probe-02`). It demonstrates schema and aggregation behavior, **not** production traffic evaluation. Top 8 of 58 ordered features shown:

```json
{
  "contractVersion": "1.0.0",
  "analysisId": "11111111-1111-4111-8111-111111111111",
  "modelVersionId": "22222222-2222-4222-8222-222222222222",
  "modelVersion": "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
  "featureSchemaVersion": "witness-scan-no-win-58-v1",
  "method": "SHAP",
  "methodVersion": "0.54.1",
  "outputSpace": "RAW",
  "targetClass": "MALICIOUS",
  "targetClassIndex": 0,
  "aggregation": "MEAN_ABSOLUTE_SHAP",
  "scope": "ALL_FLOWS",
  "sampleSize": 4,
  "samplingDetails": {
    "populationSize": 4,
    "strategy": "ALL",
    "seed": null,
    "observationSetSha256": "2863d032c2f3fc6dc60d0444fe5c8ba65504cbcaae1cf6c78cc6a2d42f6cb2fa"
  },
  "importance": [
    { "featureName": "tcp_syn_ack_ratio", "value": 1.2066001350214022 },
    { "featureName": "bwd_fwd_pkt_ratio", "value": 0.7109119934278096 },
    { "featureName": "Average Packet Size", "value": 0.6896508710480266 },
    { "featureName": "Flow IAT Min", "value": 0.6856036164121813 },
    { "featureName": "Down/Up Ratio", "value": 0.4378152350173229 },
    { "featureName": "Fwd Packet Length Mean", "value": 0.4329178729512345 },
    { "featureName": "Fwd IAT Min", "value": 0.3572032608333981 },
    { "featureName": "Bwd IAT Min", "value": 0.34764406664469316 }
  ],
  "provenance": {
    "manifestSha256": "<64-hex>",
    "artifactSha256": "12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221",
    "preprocessingSha256": "29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a",
    "preprocessingVersion": "median-imputer-v1",
    "extractorName": "cicflowmeter",
    "extractorVersion": "0.5.0",
    "featureSchemaSha256": "9df8ac2af6ea1e4b03a67ffc6993b2d55bac2569dfe8fe1ffcad639d80ac55c1",
    "featureCatalogSha256": "<64-hex>",
    "pipelineRevision": "<40-hex>"
  },
  "calculation": {
    "computedAt": "2026-12-22T20:33:00Z",
    "durationMs": 480,
    "implementationVersion": "witness-shap-global-v1",
    "referenceData": null
  }
}
```

---

## 5. Shared Visualization (`WIT-16`) & Dependency Status

- **Shared chart component extended (`frontend/src/components/ShapContributionChart.jsx`):**
  - Accepts optional `globalImportance` (`GlobalImportance` payload validated via `validGlobalImportance(...)` in `frontend/src/services/explanationContract.js`), preserving 100% backward compatibility with `explanation` (`WIT-16`).
  - Displays non-negative descending bars (`0` to max `mean |SHAP|`), scope (`ALL_FLOWS` / `MALICIOUS_FLOWS`), sample vs population count, sampling strategy/seed, target class, model version, expandable full table, and an explicit non-causal disclaimer.
- **Remaining Dependencies Before End-to-End User Exposure:**
  - **Spring Boot Gateway & Persistence (`WIT-67` / `WIT-68`):** The secured global `POST`/`GET` routes are implemented in `GlobalExplanationController` and `GlobalExplanationService`; verified results are persisted through the existing `analysis_feature_importance` table. The internal FEATURES-retention and global-engine operations are documented in `docs/api/xai/v1/internal.openapi.json`.
  - **Authenticated acceptance:** A real USER-owned analysis through React, Spring Boot, FastAPI, and PostgreSQL has not yet been verified end-to-end. It requires the approved runtime profile, configured FEATURES retention, and an authorized disposable USER account; automated component tests do not satisfy this acceptance step.
  - **`WIT-49` / `WIT-60`:** `WIT-49`'s measurement harness must exercise the public `WIT-17` + `WIT-68` endpoint (`docs/testing/wit-49-xai-integration-performance.md`); the authenticated runtime prerequisites above remain.

---

## 6. Known Limitations

1. Only `outputSpace: "RAW"` TreeSHAP (`WIT-15`) is supported (`LIME` cannot be aggregated here).
2. Aggregation size per synchronous internal HTTP request is bounded (`MAX_GLOBAL_SAMPLE_SIZE = 500`, `256 KiB` JSON body cap, `<= 10s` deadline).
3. The secured Spring Boot global-importance endpoint and PostgreSQL persistence are implemented, but authenticated React -> Spring Boot -> FastAPI -> PostgreSQL execution has not been verified. Record that as an acceptance gap rather than treating implementation or component tests as proof of a successful user workflow.
