# WIT-25 — US25: Model Evaluation Metrics and Confusion Matrix

## Summary

Implemented the admin-only model evaluation endpoint (`GET /api/admin/models/evaluations`) and the corresponding React administration view (`/admin/evaluations`) so administrators can inspect persisted model evaluation records from PostgreSQL without hardcoded metrics.

## Backend Changes (`com.witness.backend.modelregistry`)

- **Endpoint:** `GET /api/admin/models/evaluations` (optional query parameter `modelVersionId`), restricted to `ROLE_ADMIN` under `/api/admin/**`.
- **Service (`ModelEvaluationService`):**
  - Reads `model_versions` and `model_evaluations` from PostgreSQL via `ModelVersionRepository` and `ModelEvaluationRepository`.
  - Computes aggregate metrics (`accuracy`, `precision`, `recall`, `f1Score`, `macroF1`, `weightedF1`, `balancedAccuracy`, `falsePositiveRate`, `falseNegativeRate`) and per-class metrics (`ATTACK`, `BENIGN`) strictly from stored confusion-matrix counts (`true_positive`, `true_negative`, `false_positive`, `false_negative`), plus persisted `roc_auc` and `pr_auc`.
  - Returns `null` (displayed as `Unavailable`) whenever a denominator is zero or a metric is absent.
  - Exposes explicit confusion matrix orientation (`labels: ["ATTACK", "BENIGN"]`, `positiveClass: "ATTACK"`, `[[TP, FN], [FP, TN]]`) and dataset/protocol provenance.
- **Documentation & OpenAPI:**
  - Updated `backend/README.md` with the new endpoint.
  - Updated `backend/src/test/java/com/witness/backend/ApiDocumentationIntegrationTests.java` with `/api/admin/models/evaluations`.

## Frontend Changes

- Added `frontend/src/services/modelEvaluationService.js` (`getModelEvaluations`).
- Added `frontend/src/pages/AdminModelEvaluationPage.jsx` and `AdminModelEvaluationPage.css` with:
  - Model version selector and evaluation run selector (when multiple runs exist).
  - Metric cards for accuracy, attack precision/recall/F1, macro F1, balanced accuracy, ROC-AUC, PR-AUC, FPR, and FNR.
  - Confusion matrix table showing actual rows vs predicted columns (`ATTACK`, `BENIGN`), cell roles (`TP`, `FN`, `FP`, `TN`), and class support.
  - Per-class breakdown table, protocol/provenance metadata, and class-imbalance / metric-interpretation caveats.
- Registered `/admin/evaluations` in `frontend/src/App.jsx` and added navigation entries in `UserPageShell.jsx`, `AdminDashboard.jsx`, and `WorkspaceIcon.jsx`.

## Verification

- Backend unit & architecture tests (`ModuleStructureTests`, `ModelEvaluationServiceTests`): **3 passed, 0 failed**.
- `ModelEvaluationIntegrationTests` (`@Testcontainers`): compiled cleanly via `mvnw test`; execution requires a running Docker daemon (verified in CI / Phase 11 Docker run).
- Frontend suite (`npm test`): **34 test files, 242 tests passed**.
- Frontend lint (`npm run lint`) and production build (`npm run build`): verified clean.
