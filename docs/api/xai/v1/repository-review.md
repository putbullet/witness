# WIT-58 repository review

Revalidated 19 December 2026 against local `main` at `6a1a2e8` after the
fast-forward and conflict resolution, with preserved local security/frontend
changes. The initial `bc9b113` review is historical. The selected v1.2.0 profile,
strict feature order, fitted preprocessor, binary class polarity and packet caps
were checked in the rebuilt image/regression suite and the deployed application. Successful live acceptance is tracked
in [the integrated report](../../../testing/final-integrated-validation-2026-12-19.md).

| Existing source | Finding that constrains the contract |
| --- | --- |
| `backend/.../analysis/controller/AnalysisController.java` | Existing `/api/analyses` namespace, owned completed result routes; no explanation operation |
| `analysis/dto/AnalysisResultsResponse.java` | Analysis/model UUIDs, observation ID, flow index, detailed predicted class and nullable confidence; no public prediction primary key |
| `analysis/model/FlowPrediction.java`, `DatabaseAnalysisResultService.java` | Prediction BIGINT; per-analysis observation identity up to 255 characters; features are not stored in prediction rows |
| `analysis/service/AnalysisResultsReader.java`, `AnalysisExceptionHandler.java` | Owner-scoped 404, incomplete-results 409, inactive service guard 403; public `{code,message}` business errors |
| `analysis/service/EngineAnalysisObservationPreparer.java` | Capture size/hash and selected model version verified for extraction; no complete historical explanation/provenance API |
| `modelregistry/ValidatedModelLookup.java`, `database/migrations/V2__create_model_registry.sql` | ID/version lookup and evaluated active model selection; registry stores model/feature/extractor/preprocessing metadata with one approved active v1.2.0 model and evaluation now registered in the live DB |
| `explanation/model/{ShapExplanation,AnalysisFeatureImportance}.java`, `database/migrations/V4__create_predictions_and_explanations.sql` | Optional SHAP-only persistence; one SHAP row per prediction and one aggregate per analysis; explained label restricted to BENIGN/MALICIOUS. Method/target cardinality and LIME need a future storage design |
| `database/migrations/V12__preserve_prediction_observation_ids.sql` | Opaque observation IDs unique within an analysis; legacy `flow-<index>` IDs, not UUIDs |
| `shared/security/config/SecurityConfiguration.java`, `AccountStatusFilter.java` | Session + CSRF; USER owns analyses; ADMIN-only `/api/admin/**`; stale/inactive sessions invalidated with 401 |
| `engine/app/main.py` | Internal readiness, capture preparation and classification; camelCase aliases; Bearer authentication with constant-time comparison; distinct validation/authentication/business error envelopes |
| `engine/app/services/{predictor,preprocessing,schemas}.py` | Approved manifest/model/preprocessor hashes; ordered finite model features; exact schema-contract hash algorithm; raw model classes distinct from mapped predicted labels |
| `engine/app/services/explainer.py` | Optional RAW SHAP helper only; current checkout derives model output from its own SHAP sum, so an independent RAW check is still required; no LIME implementation found |
| `frontend/src/services/{sessionService,analysisResultsService}.js`, `pages/AnalysisResultsPage.jsx` | Cookie API requests, current CSRF retrieval, result validation, pinned analysis/observation identity and unavailable-score behavior; no explanation client/chart |
| `docs/api/{README.md,frontend-backend.openapi.yaml,backend-engine.openapi.yaml}` | Generated Spring/FastAPI specs describe implemented routes; WIT-58 must remain a separately labelled proposed contract |
| `compose.yml`, `infrastructure/nginx/default.conf` | Private engine boundary; browser goes through Spring; named persistent volumes retained |

Paths abbreviated with `backend/...` above are rooted at
`backend/src/main/java/com/witness/backend/`. No new database columns or existing
runtime routes are asserted by the proposed schemas. New provenance fields are
exchange requirements for future adapters, not existing JPA fields.

For the current model bundle, hashes, branch evidence, known catalog-unit issues,
acceptance checklist and WIT-67 prerequisites, see
[the session report](../../../wit-58-progress.md).
