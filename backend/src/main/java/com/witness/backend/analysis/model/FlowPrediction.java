package com.witness.backend.analysis.model;

import com.witness.backend.analysis.PredictionLabel;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.net.InetAddress;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Stores one network flow's classification result and endpoint metadata.
 *
 * <p>The analysis module stores predictions as individual rows so large analyses
 * do not require loading all flows with an {@link Analysis}. PostgreSQL INET is
 * mapped to {@link InetAddress}, which supports both IPv4 and IPv6. Packet
 * payloads are intentionally excluded.
 *
 * @see PredictionLabel
 * @see Analysis
 */
@Entity
@Table(name = "flow_predictions")
public class FlowPrediction {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "analysis_id", nullable = false, updatable = false)
    private UUID analysisId;

    @Column(name = "flow_index", nullable = false)
    private long flowIndex;

    @Column(name = "observation_id", nullable = false, length = 255)
    private String observationId;

    @Column(name = "source_ip", nullable = true, columnDefinition = "inet")
    private InetAddress sourceIp;

    @Column(name = "destination_ip", nullable = true, columnDefinition = "inet")
    private InetAddress destinationIp;

    @Column(name = "source_port", nullable = true)
    private Integer sourcePort;

    @Column(name = "destination_port", nullable = true)
    private Integer destinationPort;

    @Column(name = "protocol_number", nullable = true)
    private Short protocolNumber;

    @Column(name = "flow_started_at", nullable = true)
    private Instant flowStartedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "predicted_label", nullable = false, length = 10)
    private PredictionLabel predictedLabel;

    @Column(name = "malicious_probability", nullable = false)
    private double maliciousProbability;

    @Column(name = "predicted_class", columnDefinition = "text")
    private String predictedClass;

    @Column(name = "confidence")
    private Double confidence;

    /** Required by JPA. Use the public constructor to create a prediction. */
    protected FlowPrediction() {
    }

    /**
     * Creates a flow prediction; its BIGINT identifier is allocated by PostgreSQL.
     *
     * @param analysisId parent analysis identifier
     * @param flowIndex zero-based position of this flow in the analysis
     * @param sourceIp optional source IP address
     * @param destinationIp optional destination IP address
     * @param sourcePort optional source transport port
     * @param destinationPort optional destination transport port
     * @param protocolNumber optional IP protocol number
     * @param flowStartedAt optional time at which the flow began
     * @param predictedLabel binary model label
     * @param maliciousProbability probability assigned to the malicious class
     * @throws NullPointerException if the analysis identifier or label is {@code null}
     */
    public FlowPrediction(
            UUID analysisId,
            long flowIndex,
            InetAddress sourceIp,
            InetAddress destinationIp,
            Integer sourcePort,
            Integer destinationPort,
            Short protocolNumber,
            Instant flowStartedAt,
            PredictionLabel predictedLabel,
            double maliciousProbability) {
        this(analysisId, flowIndex, "flow-" + flowIndex, sourceIp, destinationIp, sourcePort, destinationPort,
                protocolNumber, flowStartedAt, predictedLabel, maliciousProbability, null, null);
    }

    /** Creates a prediction with a stable engine observation identifier. */
    public FlowPrediction(
            UUID analysisId, long flowIndex, String observationId,
            InetAddress sourceIp, InetAddress destinationIp, Integer sourcePort,
            Integer destinationPort, Short protocolNumber, Instant flowStartedAt,
            PredictionLabel predictedLabel, double maliciousProbability) {
        this(analysisId, flowIndex, observationId, sourceIp, destinationIp, sourcePort,
                destinationPort, protocolNumber, flowStartedAt, predictedLabel,
                maliciousProbability, null, null);
    }

    /** Creates a prediction with the detailed model label and optional score for that label. */
    public FlowPrediction(
            UUID analysisId,
            long flowIndex,
            InetAddress sourceIp,
            InetAddress destinationIp,
            Integer sourcePort,
            Integer destinationPort,
            Short protocolNumber,
            Instant flowStartedAt,
            PredictionLabel predictedLabel,
            double maliciousProbability,
            String predictedClass,
            Double confidence) {
        this(analysisId, flowIndex, "flow-" + flowIndex, sourceIp, destinationIp, sourcePort,
                destinationPort, protocolNumber, flowStartedAt, predictedLabel,
                maliciousProbability, predictedClass, confidence);
    }

    /** Creates a prediction retaining both the observation ID and detailed model output. */
    public FlowPrediction(
            UUID analysisId, long flowIndex, String observationId,
            InetAddress sourceIp, InetAddress destinationIp, Integer sourcePort,
            Integer destinationPort, Short protocolNumber, Instant flowStartedAt,
            PredictionLabel predictedLabel, double maliciousProbability,
            String predictedClass, Double confidence) {
        this.analysisId = Objects.requireNonNull(analysisId, "analysisId");
        this.flowIndex = flowIndex;
        this.observationId = Objects.requireNonNull(observationId, "observationId");
        this.sourceIp = sourceIp;
        this.destinationIp = destinationIp;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.protocolNumber = protocolNumber;
        this.flowStartedAt = flowStartedAt;
        this.predictedLabel = Objects.requireNonNull(predictedLabel, "predictedLabel");
        this.maliciousProbability = maliciousProbability;
        this.predictedClass = predictedClass;
        this.confidence = confidence;
    }

    public Long getId() {
        return id;
    }

    public UUID getAnalysisId() {
        return analysisId;
    }

    public long getFlowIndex() {
        return flowIndex;
    }

    public String getObservationId() {
        return observationId;
    }

    public InetAddress getSourceIp() {
        return sourceIp;
    }

    public InetAddress getDestinationIp() {
        return destinationIp;
    }

    public Integer getSourcePort() {
        return sourcePort;
    }

    public Integer getDestinationPort() {
        return destinationPort;
    }

    public Short getProtocolNumber() {
        return protocolNumber;
    }

    public Instant getFlowStartedAt() {
        return flowStartedAt;
    }

    public PredictionLabel getPredictedLabel() {
        return predictedLabel;
    }

    public double getMaliciousProbability() {
        return maliciousProbability;
    }

    public String getPredictedClass() {
        return predictedClass;
    }

    public Double getConfidence() {
        return confidence;
    }
}
