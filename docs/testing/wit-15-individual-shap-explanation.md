# WIT-15 (US15) — Individual SHAP Explanations & WIT-16 Frontend Handoff

**Date:** 2026-12-20  
**Branch:** `feature/WIT-15-individual-shap-explanation`  
**Contract Version:** `WIT-58 v1.0.0` (`docs/api/xai/v1/README.md`, `schemas.json`)  
**Scope:** Python AI Engine (`ShapTreeExplainerService`, `explanation_worker.py`, `POST /internal/explanations`). Does **not** modify `WIT-16` frontend components, `WIT-67`/`WIT-68` Spring Boot code, `WIT-18` LIME logic, or the CatBoost model artifact (`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`).

---

## 1. Engine SHAP Service & Internal Endpoint

- **Service:** `engine/app/services/explainer.py` (`ShapTreeExplainerService`, `FlowShapExplanation`)
- **Worker & Route:** `POST /internal/explanations` (`engine/app/main.py` -> `explanation_api.py` -> `explanation_worker.py:calculate_shap`)
- **Authentication & Boundaries:** Requires internal `Authorization: Bearer <WITNESS_ENGINE_INTERNAL_TOKEN>` (`401` on invalid/missing token, `503` when token unconfigured). Exposed only on the internal Compose network (`http://engine:8000`).
- **Concurrency & Timeout Bounds:** Enforces one calculation per engine instance (`429 EXPLANATION_BUSY`), `256 KiB` body limit (`413 EXPLANATION_LIMIT_EXCEEDED`), and a `<= 10000 ms` worker subprocess timeout (`504 EXPLANATION_TIMEOUT`) with active kill & reap.
- **No external reference dataset required for SHAP:** Uses deterministic `shap.TreeExplainer(model, data=None, feature_perturbation="tree_path_dependent")`, emitting `"featurePerturbation": "TREE_PATH_DEPENDENT"`, `"approximate": false`, and `"referenceData": null`.

---

## 2. Scientific Output Space, Class Orientation & Additivity Verification

1. **Declared Output Space:** `"RAW"` only (`modelOutput`, `baseline`, and all `58` signed `contributions` share CatBoost raw margin / logit units).
2. **Binary & Multiclass Class Resolution:**
   - Verified CatBoost classes for `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` are `["ATTACK", "BENIGN"]`, mapped to `["MALICIOUS", "BENIGN"]`.
   - Because CatBoost's native binary `RawFormulaVal` explains `classes_[1]`, whenever the explained target sits at `classes_[0]` (e.g. `MALICIOUS` at index `0`), `ShapTreeExplainerService` negates `model_output`, `base_value`, and the SHAP contribution vector together so **positive SHAP values always increase the explained `targetClass`'s raw margin**.
   - Multiclass models resolve the explicit `targetClass` / `targetClassIndex` into the corresponding `RawFormulaVal` logit `(1, n_classes)[0, targetClassIndex]` and 3D SHAP slice; ambiguous aliases or mismatched indices raise `EXPLAINED_CLASS_MISMATCH`.
3. **Independent Additivity Check:**
   - `modelOutput` is evaluated independently via `model.predict(model_frame, prediction_type="RawFormulaVal")` — never synthesized by summing `baseline + contributions`.
   - Computed residual: `additivityResidual = modelOutput - (baseline + sum(c["value"] for c in contributions))`.
   - Allowed tolerance (`WIT-58` bounds): `abs(additivityResidual) <= 1e-6 + 1e-5 * abs(modelOutput)`.
   - Tested residual on `v1.2.0` (`xai-suspicious-syn-scan-01`): `|-8.88e-15| <= 7.90e-05` (`additivityValidated: true`). If any calculation violates this check, `ShapTreeExplainerService` raises `ADDITIVITY_FAILED` and the worker fails closed (`500 ENGINE_INVALID_RESPONSE`) rather than returning unvalidated or fabricated attributions.

---

## 3. Input Validation & Machine-Readable Error Behavior

All validation failures fail closed with zero placeholder or zero-filled SHAP outputs:

| Failure Condition | Internal HTTP & Code | Spring Public Mapping (`WIT-58`) |
|---|---|---|
| Missing/invalid Bearer token | `401` detail string | `503 ENGINE_UNAVAILABLE` |
| Unconfigured internal token | `503` detail string | `503 ENGINE_UNAVAILABLE` |
| Malformed JSON, duplicate keys, NaN/Inf, booleans as numbers, invalid schema | `422` validation array | `400 INVALID_EXPLANATION_REQUEST` |
| Wrong `modelVersion` vs loaded manifest | `422 MODEL_VERSION_MISMATCH` | `409 MODEL_VERSION_MISMATCH` |
| Feature order/names/units/schema/catalog/provenance mismatch | `422 FEATURE_SCHEMA_INCOMPATIBLE` | `409 FEATURE_SCHEMA_INCOMPATIBLE` |
| Wrong `targetClassIndex`, unknown/ambiguous class, score irreproducibility | `409 FEATURES_UNAVAILABLE` | `409 FEATURES_UNAVAILABLE` |
| Loaded model missing or SHAP init error | `503 HISTORICAL_MODEL_UNAVAILABLE` / `EXPLANATION_UNAVAILABLE` | `503 HISTORICAL_MODEL_UNAVAILABLE` / `EXPLANATION_UNAVAILABLE` |
| Additivity failure or internal exception | `500 ENGINE_INVALID_RESPONSE` | `502 ENGINE_INVALID_RESPONSE` |
| Worker timeout / concurrency limit / payload size cap | `504` / `429` / `413` | `504` / `429` / `413` |

---

## 4. Handoff Example for Frontend Developer (`WIT-16`)

### Real Tested `ShapResponse` (`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` + `xai-suspicious-syn-scan-01`)

Captured directly from `calculate_shap(...)` / `POST /internal/explanations` on the `WIT-57` synthetic SYN scan observation (abbreviated middle features for readability; all `58` ordered features are returned in `features` and `shap.contributions`):

```json
{
  "contractVersion": "1.0.0",
  "identity": {
    "analysisId": "11111111-1111-4111-8111-111111111111",
    "predictionId": "1",
    "observationId": "xai-suspicious-syn-scan-01",
    "flowIndex": 0,
    "modelVersionId": "22222222-2222-4222-8222-222222222222",
    "modelVersion": "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
    "featureSchemaVersion": "witness-scan-no-win-58-v1",
    "predictedClass": "MALICIOUS",
    "targetClass": "MALICIOUS",
    "targetClassIndex": 0
  },
  "method": "SHAP",
  "methodVersion": "0.54.1",
  "outputSpace": "RAW",
  "features": [
    { "name": "Flow Duration", "unit": "microsecond", "value": 0.0 },
    { "name": "Total Fwd Packet", "unit": "packet", "value": 1.0 },
    { "name": "bwd_fwd_pkt_ratio", "unit": "dimensionless", "value": 0.0 },
    { "name": "tcp_syn_ack_ratio", "unit": "dimensionless", "value": 1.0 }
  ],
  "provenance": {
    "manifestSha256": "<64-hex>",
    "artifactSha256": "12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221",
    "preprocessingSha256": "29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a",
    "preprocessingVersion": "median-imputer-v1",
    "extractorName": "cicflowmeter",
    "extractorVersion": "0.5.0",
    "featureSchemaSha256": "<64-hex>",
    "featureCatalogSha256": "<64-hex>",
    "pipelineRevision": "<40-hex>"
  },
  "calculation": {
    "computedAt": "2026-12-20T15:33:00Z",
    "durationMs": 420,
    "implementationVersion": "witness-shap-tree-v1",
    "referenceData": null
  },
  "shap": {
    "baseline": 1.5895801614899263,
    "modelOutput": 7.804677885378193,
    "contributions": [
      { "featureName": "Flow Duration", "value": 0.1379200208028171 },
      { "featureName": "Total Fwd Packet", "value": 0.02390196614271872 },
      { "featureName": "bwd_fwd_pkt_ratio", "value": 0.9008906393405719 },
      { "featureName": "tcp_syn_ack_ratio", "value": 1.1709814569971326 }
    ],
    "absoluteTolerance": 1e-06,
    "relativeTolerance": 1e-05,
    "additivityResidual": -8.881784197001252e-15,
    "additivityValidated": true,
    "featurePerturbation": "TREE_PATH_DEPENDENT",
    "approximate": false
  }
}
```

### Frontend Interpretation Guide (`WIT-16`)
- **`features[i]` vs `shap.contributions[i]`:** Guaranteed 1-to-1 positional match (`features[i].name === shap.contributions[i].featureName`) across all `58` features. Pair by index or `featureName` to display input value + `unit` alongside signed SHAP influence.
- **`shap.baseline` (`1.5896`) & `shap.modelOutput` (`7.8047`):** Dimensionless **RAW log-odds margins** (`outputSpace: "RAW"`), **NOT probabilities or percentages** (the predicted malicious probability for `modelOutput = 7.8047` is `sigmoid(7.8047) = 0.99959`).
- **Selected class (`identity.targetClass` / `identity.targetClassIndex`):** `"MALICIOUS"` (`0`). Positive contributions push `modelOutput` toward `MALICIOUS`; negative contributions push away from `MALICIOUS`.
- **`identity.modelVersion`:** Always display alongside `method` (`"SHAP"`) and `methodVersion` (`"0.54.1"`).
- **Important caveats for UI copy:** SHAP attributes statistical feature influence on this model's output; it does **not** prove causal root cause or confirm a real network intrusion, and RAW SHAP units must never be compared numerically against LIME `PROBABILITY` surrogate weights.
