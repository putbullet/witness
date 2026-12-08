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
 * Describes a trained model version and the configuration needed to reproduce its inputs.
 *
 * <p>The model registry module owns this record. Binary model artifacts remain
 * outside PostgreSQL; JSONB fields preserve extractor and feature contracts for
 * historical analyses. Analyses and evaluations refer to this record by UUID.
 *
 * @see ModelEvaluation
 */
@Entity
@Table(name = "model_versions")
public class ModelVersion {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "version", nullable = false, length = 80, unique = true)
    private String version;

    @Column(name = "algorithm", nullable = false, length = 20)
    private String algorithm;

    @Column(name = "artifact_key", nullable = false, columnDefinition = "text")
    private String artifactKey;

    @Column(name = "artifact_sha256", nullable = false, length = 64)
    private String artifactSha256;

    @Column(name = "extractor_name", nullable = false, length = 80)
    private String extractorName;

    @Column(name = "extractor_version", nullable = false, length = 100)
    private String extractorVersion;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "extractor_config", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> extractorConfig;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "feature_schema", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> featureSchema;

    @Column(name = "preprocessing_version", nullable = false, length = 100)
    private String preprocessingVersion;

    @Column(name = "preprocessing_sha256", nullable = false, length = 64)
    private String preprocessingSha256;

    @Column(name = "training_dataset", nullable = false, columnDefinition = "text")
    private String trainingDataset;

    @Column(name = "training_dataset_version", nullable = false, columnDefinition = "text")
    private String trainingDatasetVersion;

    @Column(name = "decision_threshold", nullable = false)
    private double decisionThreshold;

    @Column(name = "active", nullable = false)
    private boolean active;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /** Required by JPA. Use the public constructor when registering a model version. */
    protected ModelVersion() {
    }

    /**
     * Creates a model registry record with an application-generated UUID.
     *
     * @param version unique model version label
     * @param algorithm algorithm name, such as {@code CATBOOST}
     * @param artifactKey location of the external model artifact
     * @param artifactSha256 SHA-256 digest of the external artifact
     * @param extractorName flow extractor name
     * @param extractorVersion flow extractor version
     * @param extractorConfig JSON-compatible extractor configuration
     * @param featureSchema JSON-compatible feature contract
     * @param preprocessingVersion preprocessing implementation version
     * @param preprocessingSha256 SHA-256 digest of the preprocessing definition
     * @param trainingDataset training dataset name
     * @param trainingDatasetVersion training dataset version
     * @param decisionThreshold classification threshold in the inclusive interval [0, 1]
     * @param active whether this version is currently active
     * @throws NullPointerException if any required value is {@code null}
     */
    public ModelVersion(
            String version,
            String algorithm,
            String artifactKey,
            String artifactSha256,
            String extractorName,
            String extractorVersion,
            Map<String, Object> extractorConfig,
            Map<String, Object> featureSchema,
            String preprocessingVersion,
            String preprocessingSha256,
            String trainingDataset,
            String trainingDatasetVersion,
            double decisionThreshold,
            boolean active) {
        this.id = UUID.randomUUID();
        this.version = Objects.requireNonNull(version, "version");
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
        this.artifactKey = Objects.requireNonNull(artifactKey, "artifactKey");
        this.artifactSha256 = Objects.requireNonNull(artifactSha256, "artifactSha256");
        this.extractorName = Objects.requireNonNull(extractorName, "extractorName");
        this.extractorVersion = Objects.requireNonNull(extractorVersion, "extractorVersion");
        this.extractorConfig = new LinkedHashMap<>(Objects.requireNonNull(extractorConfig, "extractorConfig"));
        this.featureSchema = new LinkedHashMap<>(Objects.requireNonNull(featureSchema, "featureSchema"));
        this.preprocessingVersion = Objects.requireNonNull(preprocessingVersion, "preprocessingVersion");
        this.preprocessingSha256 = Objects.requireNonNull(preprocessingSha256, "preprocessingSha256");
        this.trainingDataset = Objects.requireNonNull(trainingDataset, "trainingDataset");
        this.trainingDatasetVersion = Objects.requireNonNull(trainingDatasetVersion, "trainingDatasetVersion");
        this.decisionThreshold = decisionThreshold;
        this.active = active;
        this.createdAt = Instant.now();
    }

    /**
     * Deactivates this version while retaining it for historical analyses.
     *
     * <p>Activating another version is a separate operation so a future service
     * can coordinate the partial unique constraint transactionally.
     */
    public void deactivate() {
        active = false;
    }

    public UUID getId() {
        return id;
    }

    public String getVersion() {
        return version;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public String getArtifactKey() {
        return artifactKey;
    }

    public String getArtifactSha256() {
        return artifactSha256;
    }

    public String getExtractorName() {
        return extractorName;
    }

    public String getExtractorVersion() {
        return extractorVersion;
    }

    public Map<String, Object> getExtractorConfig() {
        return Collections.unmodifiableMap(extractorConfig);
    }

    public Map<String, Object> getFeatureSchema() {
        return Collections.unmodifiableMap(featureSchema);
    }

    public String getPreprocessingVersion() {
        return preprocessingVersion;
    }

    public String getPreprocessingSha256() {
        return preprocessingSha256;
    }

    public String getTrainingDataset() {
        return trainingDataset;
    }

    public String getTrainingDatasetVersion() {
        return trainingDatasetVersion;
    }

    public double getDecisionThreshold() {
        return decisionThreshold;
    }

    public boolean isActive() {
        return active;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
