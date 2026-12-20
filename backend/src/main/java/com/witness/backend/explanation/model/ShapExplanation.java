package com.witness.backend.explanation.model;

import com.witness.backend.analysis.PredictionLabel;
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
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Legacy SHAP projection of the explanation row associated with one flow prediction.
 *
 * <p>The prediction identifier is both this row's primary key and its foreign
 * key. WIT-68 stores separate complete SHAP/LIME wire snapshots in additional
 * columns managed by the explanation snapshot repository. These legacy SHAP
 * fields may be null for a snapshot-only row and must not be used as a complete
 * WIT-58 response. Contributions are
 * JSONB feature-name/value pairs and may be positive or negative. A raw model
 * output is not necessarily a probability; {@code outputSpace} records which
 * quantity the explanation describes.
 *
 * @see ShapOutputSpace
 * @see PredictionLabel
 */
@Entity
@Table(name = "shap_explanations")
public class ShapExplanation {

    @Id
    @Column(name = "prediction_id", nullable = false, updatable = false)
    private Long predictionId;

    @Column(name = "shap_version", length = 80)
    private String shapVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "output_space", length = 20)
    private ShapOutputSpace outputSpace;

    @Enumerated(EnumType.STRING)
    @Column(name = "explained_label", length = 10)
    private PredictionLabel explainedLabel;

    @Column(name = "base_value")
    private Double baseValue;

    @Column(name = "model_output")
    private Double modelOutput;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "contributions", columnDefinition = "jsonb")
    private Map<String, Object> contributions;

    @Column(name = "is_complete", nullable = false)
    private boolean complete;

    @Column(name = "computed_at", nullable = false, updatable = false)
    private Instant computedAt;

    /** Required by JPA. Use the public constructor to store a computed explanation. */
    protected ShapExplanation() {
    }

    /**
     * Creates an explanation row using the shared prediction identifier.
     *
     * @param predictionId BIGINT identifier of the explained flow prediction
     * @param shapVersion SHAP implementation version
     * @param outputSpace model output space being explained
     * @param explainedLabel prediction label being explained
     * @param baseValue SHAP baseline value in the selected output space
     * @param modelOutput model output for the flow in the selected output space
     * @param contributions JSON-compatible feature names and contribution values
     * @param complete whether all feature contributions are stored
     * @throws NullPointerException if a required value is {@code null}
     */
    public ShapExplanation(
            Long predictionId,
            String shapVersion,
            ShapOutputSpace outputSpace,
            PredictionLabel explainedLabel,
            double baseValue,
            double modelOutput,
            Map<String, Object> contributions,
            boolean complete) {
        this.predictionId = Objects.requireNonNull(predictionId, "predictionId");
        this.shapVersion = Objects.requireNonNull(shapVersion, "shapVersion");
        this.outputSpace = Objects.requireNonNull(outputSpace, "outputSpace");
        this.explainedLabel = Objects.requireNonNull(explainedLabel, "explainedLabel");
        this.baseValue = baseValue;
        this.modelOutput = modelOutput;
        this.contributions = new LinkedHashMap<>(Objects.requireNonNull(contributions, "contributions"));
        this.complete = complete;
        this.computedAt = Instant.now();
    }

    public Long getPredictionId() {
        return predictionId;
    }

    public String getShapVersion() {
        return shapVersion;
    }

    public ShapOutputSpace getOutputSpace() {
        return outputSpace;
    }

    public PredictionLabel getExplainedLabel() {
        return explainedLabel;
    }

    public Double getBaseValue() {
        return baseValue;
    }

    public Double getModelOutput() {
        return modelOutput;
    }

    public Map<String, Object> getContributions() {
        return contributions == null ? Map.of() : Collections.unmodifiableMap(contributions);
    }

    public boolean isComplete() {
        return complete;
    }

    public Instant getComputedAt() {
        return computedAt;
    }
}
