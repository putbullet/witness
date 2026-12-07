-- A functional unique index enforces the required case-insensitive email uniqueness.
CREATE UNIQUE INDEX uq_users_email_ci ON users (lower(email));

-- Partial uniqueness permits historical inactive models while allowing one active model.
CREATE UNIQUE INDEX uq_model_versions_single_active ON model_versions (active)
    WHERE active;

CREATE INDEX idx_captures_owner_created_at ON captures (owner_id, created_at DESC);
CREATE INDEX idx_model_evaluations_model_evaluated_at
    ON model_evaluations (model_version_id, evaluated_at DESC);
CREATE INDEX idx_analyses_requested_by_created_at ON analyses (requested_by, created_at DESC);
CREATE INDEX idx_analyses_capture_id ON analyses (capture_id);
CREATE INDEX idx_analyses_model_version_id ON analyses (model_version_id);
CREATE INDEX idx_analyses_status_created_at ON analyses (status, created_at);
CREATE INDEX idx_analyses_open_deadline ON analyses (deadline_at)
    WHERE status IN ('PENDING', 'RUNNING') AND deadline_at IS NOT NULL;
CREATE INDEX idx_flow_predictions_analysis_label
    ON flow_predictions (analysis_id, predicted_label);
CREATE INDEX idx_audit_logs_occurred_at ON audit_logs (occurred_at DESC);
CREATE INDEX idx_audit_logs_actor_occurred_at ON audit_logs (actor_id, occurred_at DESC);
CREATE INDEX idx_audit_logs_resource_history
    ON audit_logs (resource_type, resource_id, occurred_at DESC);

-- Derived metrics stay out of the base table and become NULL when a denominator is zero.
CREATE VIEW model_evaluation_metrics AS
SELECT
    evaluation.id,
    evaluation.model_version_id,
    evaluation.dataset_name,
    evaluation.dataset_version,
    evaluation.split_strategy,
    evaluation.protocol,
    evaluation.decision_threshold,
    evaluation.true_positive,
    evaluation.true_negative,
    evaluation.false_positive,
    evaluation.false_negative,
    evaluation.roc_auc,
    evaluation.pr_auc,
    evaluation.evaluated_at,
    (evaluation.true_positive::DOUBLE PRECISION + evaluation.true_negative::DOUBLE PRECISION)
        / NULLIF(
            evaluation.true_positive::DOUBLE PRECISION
                + evaluation.true_negative::DOUBLE PRECISION
                + evaluation.false_positive::DOUBLE PRECISION
                + evaluation.false_negative::DOUBLE PRECISION,
            0.0
        ) AS accuracy,
    evaluation.true_positive::DOUBLE PRECISION
        / NULLIF(evaluation.true_positive::DOUBLE PRECISION + evaluation.false_positive::DOUBLE PRECISION, 0.0)
        AS precision,
    evaluation.true_positive::DOUBLE PRECISION
        / NULLIF(evaluation.true_positive::DOUBLE PRECISION + evaluation.false_negative::DOUBLE PRECISION, 0.0)
        AS recall,
    (2.0 * evaluation.true_positive::DOUBLE PRECISION)
        / NULLIF(
            2.0 * evaluation.true_positive::DOUBLE PRECISION
                + evaluation.false_positive::DOUBLE PRECISION
                + evaluation.false_negative::DOUBLE PRECISION,
            0.0
        ) AS f1_score
FROM model_evaluations evaluation;

COMMENT ON VIEW model_evaluation_metrics IS
    'Read-only derived accuracy, precision, recall, and F1 metrics; undefined zero-denominator metrics are NULL.';
