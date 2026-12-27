# WIT-63 — T29: Data, Aggregates, Filters, and Export Consistency Verification

## Scope and Objective

Independent verification of consistency across PostgreSQL persisted records (via authentic `CaptureValidationRepository`, `AnalysisSubmissionService`, `AnalysisLifecycleService`, and `DatabaseAnalysisResultService` lifecycle transitions), database views, backend aggregates, filtered/paginated result APIs, and CSV exports using a deterministic reference dataset (`ownerA` = 62 multi-page flows, `ownerB` = 5 flows, `failed` analysis, multiple capture/account states, and evaluation records).

## Controlled Reference Dataset & Verification Matrix

| Surface | Checked Contract | Observed Behavior |
|---|---|---|
| `GET /api/analyses/{id}/results` | Multi-page pagination (`PAGE_SIZE = 50`), constant global counts (`totalFlows = 62`, `benignFlows = 37`, `maliciousFlows = 25`), filtered `totalElements` and `totalPages` via `filter` + `X-Witness-Search` header | Verified (`normal` + `X-Witness-Search: 10.10.10.42` returns 4 matching rows with `X-Witness-Search-Applied: true` while global `totalFlows` stays `62`). |
| `FlowPredictionRepository.search` | Null `source_ip` / `destination_ip` rows searchable by `observation_id` | Verified (`flow-ref-5` matches without SQL null-predicate regressions). |
| `GET /api/analyses/{id}/results/export.csv` | Exact match with active `(filter, X-Witness-Search)` across all pages, CRLF delimiters, CSV quoting, formula-injection neutralization (`=+-@\t\r\n` -> leading `'`), omitted `score` when `confidence` is `null` | Verified across both 62-row multi-page unfiltered export and 4-row filtered export. |
| `AnalysisResultsReader` integrity guard | Rejects (`RESULTS_NOT_READY`) whenever persisted `analyses` totals diverge from `flow_predictions` row counts | Verified (`DataExportConsistencyUnitTests`). |
| Ownership isolation | Non-owner user receives `404` on both `/results` and `/export.csv` | Verified (`ownerB` blocked on `ownerA` analysis). |
| `GET /api/admin/statistics` | Aggregates **all** users (`ADMIN` + `USER`), captures across all statuses, analyses across all statuses, and sums flow totals strictly from `COMPLETED` analyses (`40` normal, `27` suspicious) | Verified (`FAILED` analysis excluded from prediction sums). |
| `GET /api/admin/statistics/accounts` & `/export.csv` | Scoped intentionally to `UserRole.USER` only (`total`, `active`, `inactive`), matching CSV `total_users,active_users,inactive_users`, with `409 Conflict` when `snapshot` is stale | Verified (documented distinction from `/api/admin/statistics`). |
| SQL view `model_evaluation_metrics` (`V6`) | Matches exact formulas for `accuracy`, `precision`, `recall`, `f1_score` and yields `NULL` when denominator is `0` | Verified directly against PostgreSQL 16. |

## Documented Findings (No Unwarranted Code Changes)

1. **Intentional Scope Difference Between Statistics Endpoints:** `GET /api/admin/statistics` reports active/inactive counts across **all** `users` (`ADMIN` + `USER`), whereas `GET /api/admin/statistics/accounts` and `/api/admin/statistics/accounts/export.csv` intentionally scope strictly to `UserRole.USER` (reflected in the UI labels `"Administrators and users"` vs managed USER accounts). Both are internally consistent and accurately labeled.
2. **All Exported Predictions Respect Active Filter:** `/api/analyses/{analysisId}/results/export.csv` reuses the exact same `AnalysisResultsReader.readPage` predicate and export row bound (`witness.export.max-rows`), preventing divergence between filtered table views and downloaded CSV files.

## Automated Tests

- `DataExportConsistencyUnitTests` (2 unit tests — runnable without Docker).
- `DataAndExportConsistencyIntegrationTests` (2 `@Testcontainers` end-to-end tests against PostgreSQL 16 — verified in CI / Docker Phase 11).
