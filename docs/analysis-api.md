# Analysis submission API (provisional WIT-43 contract)

WIT-43 has not finalized the detection API contract. The current backend proposal is:

- `POST /api/analyses`, authenticated `USER` session with CSRF token.
- JSON request: `{ "captureId": "550e8400-e29b-41d4-a716-446655440000" }`.
- `202 Accepted` JSON response: `{ "id": "<uuid>", "captureId": "<uuid>", "status": "PENDING", "createdAt": "<UTC instant>" }`.
- Errors use `{ "code": "<stable code>", "message": "<safe text>" }`. Invalid bodies return 400; missing or inaccessible captures return 404; unavailable captures and duplicate open analyses return 409; no active evaluated model returns 503. Authentication and role checks run before the controller.

`202` confirms that the analysis and its initial event committed. It does not confirm execution or a prediction. The existing PostgreSQL worker remains idle until WIT-14 supplies an `AnalysisResultService` implementation that prepares trusted observations and persists predictions. Completion then commits result persistence and the terminal status event in one transaction.

V10 permits at most one `PENDING` or `RUNNING` analysis per capture. A database with pre-existing duplicate open analyses requires a manual review before applying V10; migration does not change those rows.
