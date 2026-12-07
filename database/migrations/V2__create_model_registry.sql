CREATE TABLE model_versions (
    id UUID NOT NULL,
    version VARCHAR(80) NOT NULL,
    algorithm VARCHAR(20) NOT NULL,
    artifact_key TEXT NOT NULL,
    artifact_sha256 VARCHAR(64) NOT NULL,
    extractor_name VARCHAR(80) NOT NULL,
    extractor_version VARCHAR(100) NOT NULL,
    extractor_config JSONB NOT NULL,
    feature_schema JSONB NOT NULL,
    preprocessing_version VARCHAR(100) NOT NULL,
    preprocessing_sha256 VARCHAR(64) NOT NULL,
    training_dataset TEXT NOT NULL,
    training_dataset_version TEXT NOT NULL,
    decision_threshold DOUBLE PRECISION NOT NULL,
    active BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_model_versions PRIMARY KEY (id),
    CONSTRAINT uq_model_versions_version UNIQUE (version),
    CONSTRAINT ck_model_versions_artifact_sha256 CHECK (artifact_sha256 ~ '^[0-9A-Fa-f]{64}$'),
    CONSTRAINT ck_model_versions_preprocessing_sha256 CHECK (preprocessing_sha256 ~ '^[0-9A-Fa-f]{64}$'),
    CONSTRAINT ck_model_versions_decision_threshold CHECK (decision_threshold BETWEEN 0 AND 1)
);

CREATE TABLE model_evaluations (
    id UUID NOT NULL,
    model_version_id UUID NOT NULL,
    dataset_name TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    split_strategy TEXT NOT NULL,
    protocol JSONB NOT NULL,
    decision_threshold DOUBLE PRECISION NOT NULL,
    true_positive BIGINT NOT NULL,
    true_negative BIGINT NOT NULL,
    false_positive BIGINT NOT NULL,
    false_negative BIGINT NOT NULL,
    roc_auc DOUBLE PRECISION,
    pr_auc DOUBLE PRECISION,
    evaluated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_model_evaluations PRIMARY KEY (id),
    CONSTRAINT fk_model_evaluations_model_version FOREIGN KEY (model_version_id)
        REFERENCES model_versions (id) ON DELETE RESTRICT,
    CONSTRAINT ck_model_evaluations_decision_threshold CHECK (decision_threshold BETWEEN 0 AND 1),
    CONSTRAINT ck_model_evaluations_true_positive CHECK (true_positive >= 0),
    CONSTRAINT ck_model_evaluations_true_negative CHECK (true_negative >= 0),
    CONSTRAINT ck_model_evaluations_false_positive CHECK (false_positive >= 0),
    CONSTRAINT ck_model_evaluations_false_negative CHECK (false_negative >= 0),
    CONSTRAINT ck_model_evaluations_roc_auc CHECK (roc_auc IS NULL OR roc_auc BETWEEN 0 AND 1),
    CONSTRAINT ck_model_evaluations_pr_auc CHECK (pr_auc IS NULL OR pr_auc BETWEEN 0 AND 1)
);

COMMENT ON COLUMN model_versions.extractor_config IS
    'JSONB configuration needed to reproduce flow extraction for this model.';
COMMENT ON COLUMN model_versions.feature_schema IS
    'JSONB description of the ordered feature contract expected by the model.';
COMMENT ON COLUMN model_evaluations.protocol IS
    'JSONB record of the evaluation protocol; derived metrics are exposed by a view.';
