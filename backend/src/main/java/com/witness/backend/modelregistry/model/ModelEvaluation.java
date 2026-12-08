package com.witness.backend.modelregistry.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Stores the raw confusion-matrix counts and protocol for one model evaluation.
 *
 * <p>This model registry record keeps experimental results reproducible without
 * duplicating derived metrics. Accuracy, precision, recall, and F1 are exposed
 * by the read-only {@code model_evaluation_metrics} database view.
 *
 * @see ModelVersion
 */
@Entity
@Table(name = "model_evaluations")
public class ModelEvaluation {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "model_version_id", nullable = false, updatable = false)
    private UUID modelVersionId;

    @Column(name = "dataset_name", nullable = false, columnDefinition = "text")
    private String datasetName;

    @Column(name = "dataset_version", nullable = false, columnDefinition = "text")
    private String datasetVersion;

    @Column(name = "split_strategy", nullable = false, columnDefinition = "text")
    private String splitStrategy;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "protocol", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> protocol;

    @Column(name = "decision_threshold", nullable = false)
    private double decisionThreshold;

    @Column(name = "true_positive", nullable = false)
    private long truePositive;

    @Column(name = "true_negative", nullable = false)
    private long trueNegative;

    @Column(name = "false_positive", nullable = false)
    private long falsePositive;

    @Column(name = "false_negative", nullable = false)
    private long falseNegative;

    @Column(name = "roc_auc", nullable = true)
    private Double rocAuc;

    @Column(name = "pr_auc", nullable = true)
    private Double prAuc;

    @Column(name = "evaluated_at", nullable = false, updatable = false)
    private Instant evaluatedAt;

    /** Required by JPA. Use the public constructor to record an evaluation. */
    protected ModelEvaluation() {
    }

    /**
     * Creates an evaluation record without storing redundant derived metrics.
     *
     * @param modelVersionId evaluated model version
     * @param datasetName evaluation dataset name
     * @param datasetVersion evaluation dataset version
     * @param splitStrategy train/test or cross-validation split description
     * @param protocol JSON-compatible protocol details
     * @param decisionThreshold threshold used for the confusion matrix
     * @param truePositive true-positive count
     * @param trueNegative true-negative count
     * @param falsePositive false-positive count
     * @param falseNegative false-negative count
     * @param rocAuc ROC AUC, or {@code null} if unavailable
     * @param prAuc PR AUC, or {@code null} if unavailable
     * @throws NullPointerException if a required value is {@code null}
     */
    public ModelEvaluation(
            UUID modelVersionId,
            String datasetName,
            String datasetVersion,
            String splitStrategy,
            Map<String, Object> protocol,
            double decisionThreshold,
            long truePositive,
            long trueNegative,
            long falsePositive,
            long falseNegative,
            Double rocAuc,
            Double prAuc) {
        this.id = UUID.randomUUID();
        this.modelVersionId = Objects.requireNonNull(modelVersionId, "modelVersionId");
        this.datasetName = Objects.requireNonNull(datasetName, "datasetName");
        this.datasetVersion = Objects.requireNonNull(datasetVersion, "datasetVersion");
        this.splitStrategy = Objects.requireNonNull(splitStrategy, "splitStrategy");
        this.protocol = new LinkedHashMap<>(Objects.requireNonNull(protocol, "protocol"));
        this.decisionThreshold = decisionThreshold;
        this.truePositive = truePositive;
        this.trueNegative = trueNegative;
        this.falsePositive = falsePositive;
        this.falseNegative = falseNegative;
        this.rocAuc = rocAuc;
        this.prAuc = prAuc;
        this.evaluatedAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public UUID getModelVersionId() {
        return modelVersionId;
    }

    public String getDatasetName() {
        return datasetName;
    }

    public String getDatasetVersion() {
        return datasetVersion;
    }

    public String getSplitStrategy() {
        return splitStrategy;
    }

    public Map<String, Object> getProtocol() {
        return Collections.unmodifiableMap(protocol);
    }

    public double getDecisionThreshold() {
        return decisionThreshold;
    }

    public long getTruePositive() {
        return truePositive;
    }

    public long getTrueNegative() {
        return trueNegative;
    }

    public long getFalsePositive() {
        return falsePositive;
    }

    public long getFalseNegative() {
        return falseNegative;
    }

    public Double getRocAuc() {
        return rocAuc;
    }

    public Double getPrAuc() {
        return prAuc;
    }

    public Instant getEvaluatedAt() {
        return evaluatedAt;
    }
}
