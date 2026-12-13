# WITNESS Database and Persistence

WITNESS uses PostgreSQL 16 for structured metadata and file references. Capture
files remain in the `witness-captures` volume, generated result files remain in
`witness-results`, and trained model binaries remain outside the database. The
database stores metadata, lifecycle history, predictions, explanations, and
integrity hashes.

Flyway migrations in `database/migrations/` are the only source of schema
changes. The backend packages that directory on its runtime classpath as
`db/migration`; Hibernate runs with `ddl-auto: validate` and checks entity
mappings against the migrated schema. It never creates or updates tables.

## Entity relationship diagram

```mermaid
erDiagram
    users {
        UUID id PK
        VARCHAR email UK
        TEXT password_hash
        VARCHAR first_name
        VARCHAR last_name
        VARCHAR role
        BOOLEAN active
        TIMESTAMPTZ created_at
        TIMESTAMPTZ updated_at
    }
    captures {
        UUID id PK
        UUID owner_id FK
        VARCHAR original_filename
        VARCHAR file_format
        TEXT storage_key UK
        BIGINT size_bytes
        VARCHAR sha256
        VARCHAR status
        TIMESTAMPTZ created_at
        TIMESTAMPTZ deleted_at
    }
    model_versions {
        UUID id PK
        VARCHAR version UK
        VARCHAR algorithm
        TEXT artifact_key
        VARCHAR artifact_sha256
        VARCHAR extractor_name
        VARCHAR extractor_version
        JSONB extractor_config
        JSONB feature_schema
        VARCHAR preprocessing_version
        VARCHAR preprocessing_sha256
        TEXT training_dataset
        TEXT training_dataset_version
        DOUBLE decision_threshold
        BOOLEAN active
        TIMESTAMPTZ created_at
    }
    model_evaluations {
        UUID id PK
        UUID model_version_id FK
        TEXT dataset_name
        TEXT dataset_version
        TEXT split_strategy
        JSONB protocol
        DOUBLE decision_threshold
        BIGINT true_positive
        BIGINT true_negative
        BIGINT false_positive
        BIGINT false_negative
        DOUBLE roc_auc
        DOUBLE pr_auc
        TIMESTAMPTZ evaluated_at
    }
    analyses {
        UUID id PK
        UUID capture_id FK
        UUID requested_by FK
        UUID model_version_id FK
        VARCHAR status
        BIGINT status_version
        TIMESTAMPTZ created_at
        TIMESTAMPTZ started_at
        TIMESTAMPTZ deadline_at
        TIMESTAMPTZ finished_at
        VARCHAR error_code
        VARCHAR error_message
        BIGINT total_flows
        BIGINT benign_flows
        BIGINT malicious_flows
    }
    analysis_events {
        UUID analysis_id PK
        BIGINT status_version PK
        VARCHAR status
        TIMESTAMPTZ occurred_at
    }
    flow_predictions {
        BIGINT id PK
        UUID analysis_id FK
        BIGINT flow_index
        VARCHAR observation_id
        INET source_ip
        INET destination_ip
        INTEGER source_port
        INTEGER destination_port
        SMALLINT protocol_number
        TIMESTAMPTZ flow_started_at
        VARCHAR predicted_label
        DOUBLE malicious_probability
    }
    shap_explanations {
        BIGINT prediction_id PK
        VARCHAR shap_version
        VARCHAR output_space
        VARCHAR explained_label
        DOUBLE base_value
        DOUBLE model_output
        JSONB contributions
        BOOLEAN is_complete
        TIMESTAMPTZ computed_at
    }
    analysis_feature_importance {
        UUID analysis_id PK
        VARCHAR shap_version
        VARCHAR output_space
        VARCHAR scope
        BIGINT sample_size
        JSONB sampling_details
        JSONB importance
        TIMESTAMPTZ computed_at
    }
    analysis_artifacts {
        UUID id PK
        UUID analysis_id FK
        VARCHAR kind
        TEXT storage_key UK
        BIGINT size_bytes
        VARCHAR sha256
        TIMESTAMPTZ created_at
        TIMESTAMPTZ deleted_at
    }
    audit_logs {
        BIGINT id PK
        UUID actor_id FK
        VARCHAR action
        VARCHAR resource_type
        UUID resource_id
        VARCHAR outcome
        JSONB details
        TIMESTAMPTZ occurred_at
    }

    users ||--o{ captures : owns
    users ||--o{ analyses : requests
    captures ||--o{ analyses : analyzed_by
    model_versions ||--o{ analyses : selected_for
    model_versions ||--o{ model_evaluations : evaluated_in
    analyses ||--o{ analysis_events : records
    analyses ||--o{ flow_predictions : classifies
    flow_predictions ||--o| shap_explanations : explained_by
    analyses ||--o| analysis_feature_importance : summarized_by
    analyses ||--o{ analysis_artifacts : produces
    users o|--o{ audit_logs : acts_in
```

The `analyses(capture_id, requested_by)` composite foreign key references
`captures(id, owner_id)`. Along with the explicit `requested_by -> users.id`
foreign key, it guarantees that the requesting user owns the selected capture.
The diagram shows the ownership relationship at the table level; this composite
constraint is what enforces it.

## Tables and how they work together

| Table | Purpose and main rules |
|---|---|
| `users` | Account names, normalized case-insensitive email, password hash, role, and active state. Accounts are deactivated instead of physically deleted. |
| `captures` | Upload metadata, relative file key, and validation lifecycle/result. A capture belongs to one user; positive size, hexadecimal SHA-256, format, statuses, lease fields, and validation-result combinations are constrained. New imports are `PENDING_VALIDATION`; only `AVAILABLE` captures are eligible for previews and new analyses. File bytes remain in the captures volume. |
| `model_versions` | Immutable model identity and the extractor, feature, and preprocessing configuration needed to reproduce an analysis. The artifact is stored outside PostgreSQL. A partial unique index permits at most one active model. |
| `model_evaluations` | Evaluation protocol, threshold, confusion-matrix counts, and optional ROC/PR AUC. Counts remain raw; derived metrics are exposed by `model_evaluation_metrics`. |
| `analyses` | One request to classify a capture with a particular model version. It stores status, event ordering, timestamps, failures, and optional flow totals. Completed flow totals must add up. |
| `analysis_events` | Composite-key history of statuses for one analysis. The key is `(analysis_id, status_version)`; future status and event writes must share a transaction. |
| `flow_predictions` | One row per flow, with the engine observation ID, optional network endpoints, binary label and malicious probability. Unique `(analysis_id, flow_index)` and `(analysis_id, observation_id)` keys prevent duplicates. Rows are paged rather than loaded as an analysis collection. |
| `shap_explanations` | Optional explanation for a single flow prediction. `prediction_id` is both the primary key and foreign key. SHAP values can be positive or negative; raw output is not necessarily a probability. |
| `analysis_feature_importance` | Optional aggregate mean absolute SHAP values for one analysis. The primary key is `analysis_id`; the sample population and sampling method are retained. Aggregate importance is descriptive, not causal evidence. |
| `analysis_artifacts` | Metadata and integrity digest for generated files. The results volume holds file bytes. Each analysis may have one artifact of each kind; logical deletion retains the row. |
| `audit_logs` | Append-only application history with optional actor and generic resource reference. `resource_id` deliberately has no foreign key. Details must not contain passwords, tokens, secrets, or packet payloads. |

A complete analysis begins when a user selects one of their `AVAILABLE`
captures and a model version. Flyway V7 rejects new or retargeted analysis rows
unless the referenced capture is `AVAILABLE`; existing analysis history is
preserved. V8 locks that capture row during the eligibility check so a
concurrent status change cannot invalidate the decision before insertion.
An `analyses` row records those three identifiers and starts as
`PENDING`. Lifecycle changes are recorded in `analysis_events`. When processing
eventually completes, each network flow has its own `flow_predictions` row. A
prediction may have one `shap_explanations` row, while an analysis may have one
aggregate `analysis_feature_importance` row. Files such as exported features or
predictions are referenced through `analysis_artifacts`; their bytes remain in
the results volume. Model evaluation records are independent of an individual
analysis and can be inspected through the metrics view. `audit_logs` can record
important operations across these modules without adding cross-module foreign
keys for generic resources.

## Values, identifiers, and deletion

Enums are stored with `EnumType.STRING`; SQL check constraints use the same
names:

- `UserRole`: `ADMIN`, `USER`
- `CaptureFormat`: `PCAP`, `PCAPNG`
- `CaptureStatus`: `PENDING_VALIDATION`, `VALIDATING`, `AVAILABLE`, `REJECTED`, `VALIDATION_FAILED`, `DELETED`
- `AnalysisStatus`: `PENDING`, `RUNNING`, `COMPLETED`, `FAILED`
- `PredictionLabel`: `BENIGN`, `MALICIOUS`
- `ArtifactKind`: `FEATURES`, `PREDICTIONS`, `EXPLANATIONS`
- `ShapOutputSpace`: `RAW`, `PROBABILITY`
- `FeatureImportanceScope`: `ALL_FLOWS`, `MALICIOUS_FLOWS`
- `AuditOutcome`: `SUCCESS`, `FAILURE`

`algorithm`, extractor names, action names, and resource types remain strings
because their vocabularies are not fixed. `CATBOOST` is the planned initial
algorithm name; no model or evaluation data is seeded.

UUID primary keys are generated in Java with `UUID.randomUUID()` before insert.
The independent `flow_predictions.id` and `audit_logs.id` keys are PostgreSQL
identity columns and map to Java `Long`. `analysis_events` uses the explicit
`AnalysisEventId` embeddable. The SHAP and aggregate-importance tables reuse the
referenced entity identifier as their shared primary key.

Foreign keys use `RESTRICT` to preserve history. The audit actor foreign key
uses `SET NULL`. User accounts, captures, and artifacts are retained through
deactivation or `deleted_at`; model versions are deactivated. There are no
cascading physical deletes or database triggers.

## Java persistence mapping

Entities live in functional modules under
`backend/src/main/java/com/witness/backend/`:

- `identity`: `User`, `UserRole`
- `capture`: `Capture`, `CaptureFormat`, `CaptureStatus`
- `modelregistry`: `ModelVersion`, `ModelEvaluation`
- `analysis`: `Analysis`, `AnalysisEvent`, `AnalysisEventId`, `FlowPrediction`, `AnalysisArtifact`
- `explanation`: `ShapExplanation`, `AnalysisFeatureImportance`, explanation enums
- `audit`: `AuditLog`, `AuditOutcome`
- `integration`: future adapters for the independent AI engine

Cross-module relationships are represented by UUID fields and enforced by SQL
foreign keys. This keeps the Spring Modulith modules independent and avoids
large object graphs. JSONB values use Hibernate's `@JdbcTypeCode(SqlTypes.JSON)`
with Java maps. PostgreSQL `INET` maps to Java `InetAddress`, including both
IPv4 and IPv6. Timestamps use `Instant`, and no prediction collection is stored
on `Analysis`.

Repositories sit with their owning module. They use `JpaRepository` and a few
derived query methods for ownership, lifecycle, flow paging, model history, and
audit history. Capture import and security behavior are described in
[the WIT-6 plan](wit-6-capture-import-plan.md). Capture validation metadata is
maintained by the backend worker; analysis and AI processing remain outside
this persistence foundation.

## Flyway workflow

Migrations run in version order and must be added as new files; never edit a
migration that has already been applied. The current sequence is:

1. `V1__create_users_and_captures.sql`
2. `V2__create_model_registry.sql`
3. `V3__create_analyses_and_events.sql`
4. `V4__create_predictions_and_explanations.sql`
5. `V5__create_artifacts_and_audit_logs.sql`
6. `V6__create_indexes_and_evaluation_view.sql`
7. `V7__add_pending_validation_capture_status.sql`
8. `V8__lock_capture_during_analysis_eligibility_check.sql`
9. `V9__add_capture_validation_lifecycle.sql`
10. `V10__prevent_duplicate_open_analyses.sql`
11. `V11__add_detailed_prediction_fields.sql`
12. `V12__preserve_prediction_observation_ids.sql`

V9 adds an attempt count, active-claim timestamps/lease, retry scheduling time,
completion time, parser version, packet count, allowlisted error code, and
retryable flag. It expands the capture status constraint and enforces lease and
result consistency while preserving pre-existing `AVAILABLE` rows whose
validation metadata predates WIT-7.

V10 prevents duplicate pending or running analyses for one capture. V11 adds
the detailed model class and optional confidence to predictions. V12 adds a
durable observation ID to each prediction, backfills existing rows from their
stable flow index, and enforces per-analysis uniqueness. New rows keep the
identifier returned by the engine.

To change the schema, add the next `V<number>__short_description.sql` file to
`database/migrations/`, update the matching entity and tests, then run the
isolated PostgreSQL persistence tests. Do not reset or remove the named
`witness-postgres-data` volume. Hibernate validates the migrated schema on
normal application startup.

## Local validation and JavaDoc

From `backend/`, run the build and PostgreSQL tests (Docker must be available for
Testcontainers):

```bash
./mvnw -B -ntp clean verify
```

Generate JavaDoc locally with:

```bash
./mvnw -B -ntp javadoc:javadoc
```

Open `backend/target/reports/apidocs/index.html` in a browser. The generated
`target/` output is local build output and should not be committed.

From the repository root, check Compose configuration and start the backend
against the configured PostgreSQL service with:

```bash
docker compose config -q
docker compose up -d --build backend
docker compose ps
docker compose logs --tail=100 backend
```

This uses the existing persistent database volume and applies pending Flyway
migrations without deleting data. Never use `docker compose down -v` for
validation.
