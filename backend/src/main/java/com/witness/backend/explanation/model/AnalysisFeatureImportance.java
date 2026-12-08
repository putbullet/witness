package com.witness.backend.explanation.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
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
 * Stores one aggregate feature-importance result for an analysis.
 *
 * <p>The analysis UUID is also the primary key, which limits each analysis to
 * one global result. The JSONB importance map contains mean absolute SHAP
 * values over the recorded sample and population. Such aggregate importance
 * is descriptive and must not be interpreted as causal evidence.
 *
 * @see FeatureImportanceScope
 * @see ShapOutputSpace
 */
@Entity
@Table(name = "analysis_feature_importance")
public class AnalysisFeatureImportance {

    @Id
    @Column(name = "analysis_id", nullable = false, updatable = false)
    private UUID analysisId;

    @Column(name = "shap_version", nullable = false, length = 80)
    private String shapVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "output_space", nullable = false, length = 20)
    private ShapOutputSpace outputSpace;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope", nullable = false, length = 20)
    private FeatureImportanceScope scope;

    @Column(name = "sample_size", nullable = false)
    private long sampleSize;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "sampling_details", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> samplingDetails;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "importance", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> importance;

    @Column(name = "computed_at", nullable = false, updatable = false)
    private Instant computedAt;

    /** Required by JPA. Use the public constructor to store an aggregate result. */
    protected AnalysisFeatureImportance() {
    }

    /**
     * Creates the single aggregate importance record for an analysis.
     *
     * @param analysisId analysis summarized by this result
     * @param shapVersion SHAP implementation version
     * @param outputSpace output space whose contributions were aggregated
     * @param scope flow population used for the aggregation
     * @param sampleSize number of flows included; must be greater than zero
     * @param samplingDetails JSON-compatible population and sampling description
     * @param importance JSON-compatible feature-name to mean-absolute-value map
     * @throws NullPointerException if a required value is {@code null}
     */
    public AnalysisFeatureImportance(
            UUID analysisId,
            String shapVersion,
            ShapOutputSpace outputSpace,
            FeatureImportanceScope scope,
            long sampleSize,
            Map<String, Object> samplingDetails,
            Map<String, Object> importance) {
        this.analysisId = Objects.requireNonNull(analysisId, "analysisId");
        this.shapVersion = Objects.requireNonNull(shapVersion, "shapVersion");
        this.outputSpace = Objects.requireNonNull(outputSpace, "outputSpace");
        this.scope = Objects.requireNonNull(scope, "scope");
        this.sampleSize = sampleSize;
        this.samplingDetails = new LinkedHashMap<>(Objects.requireNonNull(samplingDetails, "samplingDetails"));
        this.importance = new LinkedHashMap<>(Objects.requireNonNull(importance, "importance"));
        this.computedAt = Instant.now();
    }

    public UUID getAnalysisId() {
        return analysisId;
    }

    public String getShapVersion() {
        return shapVersion;
    }

    public ShapOutputSpace getOutputSpace() {
        return outputSpace;
    }

    public FeatureImportanceScope getScope() {
        return scope;
    }

    public long getSampleSize() {
        return sampleSize;
    }

    public Map<String, Object> getSamplingDetails() {
        return Collections.unmodifiableMap(samplingDetails);
    }

    public Map<String, Object> getImportance() {
        return Collections.unmodifiableMap(importance);
    }

    public Instant getComputedAt() {
        return computedAt;
    }
}
