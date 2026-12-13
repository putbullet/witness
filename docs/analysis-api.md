# Analysis submission API (historical WIT-10 note)

The current WIT-43 contracts and pipeline status are in
[docs/api/README.md](api/README.md), with separate public and internal OpenAPI
specifications. This note records the earlier WIT-10 submission design.

The WIT-10 submission contract, now implemented, was:

- `POST /api/analyses`, authenticated `USER` session with CSRF token.
- JSON request: `{ "captureId": "550e8400-e29b-41d4-a716-446655440000" }`.
- `202 Accepted` JSON response: `{ "id": "<uuid>", "captureId": "<uuid>", "status": "PENDING", "createdAt": "<UTC instant>" }`.
- Errors use `{ "code": "<stable code>", "message": "<safe text>" }`. `INVALID_ANALYSIS_REQUEST` is 400; `CAPTURE_NOT_FOUND` is 404 for missing, deleted, or another user's capture; `CAPTURE_NOT_AVAILABLE` and `DUPLICATE_ANALYSIS` are 409; `MODEL_UNAVAILABLE` is 503. Authentication and role checks run before the controller and return 401 or 403. Unexpected persistence errors return a generic 500 body.

`202` confirms that the analysis and its initial `PENDING` event committed. It does not confirm execution or a prediction. The scheduled worker claims one committed pending row with PostgreSQL `FOR UPDATE SKIP LOCKED`, then commits `RUNNING` and its event before preparation or HTTP. It calls FastAPI without a database transaction. Successful result persistence, `COMPLETED`, and its event share a short transaction; a failed run records `FAILED` and its event in another short transaction. Expired `RUNNING` claims are marked `FAILED` with `EXECUTION_INTERRUPTED` even when result integration is absent. There is no automatic retry.

The worker does not claim new work until an `AnalysisResultService` bean exists. That contract currently combines trusted observation preparation and atomic prediction persistence. WIT-9 is marked Done, but the current engine exposes no capture-to-observations endpoint and the backend has no implementation of this contract. WIT-14 and WIT-55 remain To Do, and Compose does not configure a model manifest; end-to-end AI execution is therefore blocked. The engine's existing `/internal/predictions/classify` endpoint is authenticated with the internal token and its response is checked against the model version and observation identities.

WIT-10's current acceptance criteria require a prompt launch confirmation, but do not require SSE. A frontend can submit with its authenticated session and CSRF token, display the returned analysis identifier, and integrate status and results when their separate contracts are defined.

V10 permits at most one `PENDING` or `RUNNING` analysis per capture. A database with pre-existing duplicate open analyses requires a manual review before applying V10; migration does not change those rows.

## Reading completed predictions (WIT-12)

- `GET /api/analyses/{analysisId}/results?page=0` reads predictions for a completed analysis.
- `GET /api/analyses/captures/{captureId}/latest-results?page=0` selects the most recently completed analysis for a capture. Use the returned `analysisId` for subsequent pages so they stay on the same analysis.
- Both requests require the owner's authenticated `USER` session. Missing and cross-account identifiers return the same `404 ANALYSIS_NOT_FOUND`. An owned analysis without complete results returns `409 RESULTS_NOT_READY`.
- Results are ordered by `flowIndex` and paged in groups of up to 50. The index identifies the observation within its analysis.

```json
{
  "analysisId": "2c661677-be88-4f05-ad2e-9daa4f0465c1",
  "page": 0,
  "totalPages": 1,
  "predictions": [
    { "flowIndex": 0, "canonicalLabel": "BENIGN", "predictedClass": "BENIGN", "confidence": 0.0 },
    { "flowIndex": 1, "canonicalLabel": "MALICIOUS", "predictedClass": "DoS", "confidence": null }
  ]
}
```

The UI displays `confidence` as a model score from 0 to 1. It preserves zero and displays a missing score as unavailable. The model score is uncalibrated.

WIT-14 can use the detailed `FlowPrediction` constructor to persist the engine's `predictedClass` and `confidence` with the matching `analysisId` and `flowIndex`. V11 adds nullable columns so existing rows retain their original classification and show missing details as unavailable. Keep the row writes and the transition to `COMPLETED` in the worker's existing completion transaction.
