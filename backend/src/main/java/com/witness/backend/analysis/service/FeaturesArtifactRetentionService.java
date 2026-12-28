package com.witness.backend.analysis.service;

import com.witness.backend.analysis.model.AnalysisArtifact;
import com.witness.backend.analysis.model.ArtifactKind;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.AnalysisArtifactRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.data.domain.Pageable;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;

/** Requests engine retention of WIT-58 FEATURES artifacts after classification commits. */
@Service
@Profile("!init")
public class FeaturesArtifactRetentionService {
    private static final Logger LOGGER = LoggerFactory.getLogger(FeaturesArtifactRetentionService.class);
    private static final long MAX_FEATURES_ARTIFACT_BYTES = 16L * 1024 * 1024;

    private final FlowPredictionRepository predictions;
    private final AnalysisArtifactRepository artifacts;
    private final TransactionTemplate readTx;
    private final TransactionTemplate writeTx;
    private final RestClient client;
    private final String token;

    public FeaturesArtifactRetentionService(
            FlowPredictionRepository predictions,
            AnalysisArtifactRepository artifacts,
            PlatformTransactionManager transactions,
            @Value("${witness.engine.base-url:http://localhost:8000}") String baseUrl,
            @Value("${witness.engine.internal-token:}") String token,
            @Value("${witness.analysis.classification-timeout-seconds:600}") long timeoutSeconds) {
        this.predictions = predictions;
        this.artifacts = artifacts;
        this.readTx = new TransactionTemplate(transactions);
        this.readTx.setReadOnly(true);
        this.writeTx = new TransactionTemplate(transactions);
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(5));
        factory.setReadTimeout(Duration.ofSeconds(Math.min(Math.max(timeoutSeconds, 5), 120)));
        this.client = RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
        this.token = token == null ? "" : token;
    }

    public void retain(AnalysisClaim claim, AnalysisResultService.PreparedBatch batch,
            AnalysisEngineClient.ClassificationResponse response) {
        if (token.isBlank() || claim == null || batch == null || response == null
                || response.predictions() == null || response.predictions().isEmpty()) {
            return;
        }
        Map<Long, Long> predictionIdsByFlow = readTx.execute(status -> {
            List<FlowPrediction> rows = predictions
                    .findAllByAnalysisIdOrderByFlowIndex(claim.id(), Pageable.unpaged())
                    .getContent();
            Map<Long, Long> map = new HashMap<>(rows.size() * 2);
            for (FlowPrediction row : rows) {
                map.put(row.getFlowIndex(), row.getId());
            }
            return map;
        });
        if (predictionIdsByFlow == null || predictionIdsByFlow.size() != batch.observations().size()) {
            LOGGER.warn("Analysis {} prediction count mismatch during FEATURES retention", claim.id());
            return;
        }

        Map<Long, AnalysisResultService.Observation> obsByFlow = new HashMap<>(batch.observations().size() * 2);
        for (AnalysisResultService.Observation obs : batch.observations()) {
            obsByFlow.put(obs.flowIndex(), obs);
        }

        List<ObservationEntry> entries = new ArrayList<>(response.predictions().size());
        for (AnalysisEngineClient.Prediction pred : response.predictions()) {
            AnalysisResultService.Observation obs = obsByFlow.get(pred.flowIndex());
            Long predictionId = predictionIdsByFlow.get(pred.flowIndex());
            if (obs == null || predictionId == null || !obs.observationId().equals(pred.observationId())) {
                LOGGER.warn("Analysis {} missing flow {} for FEATURES retention", claim.id(), pred.flowIndex());
                return;
            }
            entries.add(new ObservationEntry(
                    pred.observationId(),
                    pred.flowIndex(),
                    Long.toString(predictionId),
                    pred.predictedClass(),
                    pred.canonicalLabel(),
                    pred.maliciousProbability(),
                    pred.confidence(),
                    obs.features()));
        }

        RetentionResponse result = client.post()
                .uri("/internal/explanations/features-artifact")
                .headers(headers -> headers.setBearerAuth(token))
                .body(new RetentionRequest(
                        claim.id().toString(),
                        claim.modelVersionId().toString(),
                        response.modelVersion(),
                        entries))
                .retrieve()
                .body(RetentionResponse.class);

        if (result == null || !result.retained()) {
            LOGGER.info("Analysis {} FEATURES artifact not retained (reason={})",
                    claim.id(), result == null ? "EMPTY_RESPONSE" : result.reason());
            return;
        }
        String expectedStorageKey = claim.id() + "/features.json";
        if (!expectedStorageKey.equals(result.storageKey())
                || result.sizeBytes() == null || result.sizeBytes() <= 0
                || result.sizeBytes() > MAX_FEATURES_ARTIFACT_BYTES
                || result.sha256() == null || !result.sha256().matches("[0-9a-f]{64}")) {
            LOGGER.warn("Analysis {} FEATURES retention response contains invalid metadata", claim.id());
            return;
        }

        UUID analysisId = claim.id();
        writeTx.executeWithoutResult(status -> {
            boolean alreadyRegistered = artifacts
                    .findAllByAnalysisIdAndDeletedAtIsNullOrderByCreatedAtDesc(analysisId)
                    .stream()
                    .anyMatch(a -> a.getKind() == ArtifactKind.FEATURES);
            if (!alreadyRegistered) {
                artifacts.saveAndFlush(new AnalysisArtifact(
                        analysisId, ArtifactKind.FEATURES, result.storageKey(), result.sizeBytes(), result.sha256()));
            }
        });
    }

    private record ObservationEntry(
            String observationId,
            long flowIndex,
            String predictionId,
            String predictedClass,
            String canonicalLabel,
            double maliciousProbability,
            Double confidence,
            Map<String, Double> features) {}

    private record RetentionRequest(
            String analysisId,
            String modelVersionId,
            String modelVersion,
            List<ObservationEntry> observations) {}

    private record RetentionResponse(
            boolean retained,
            String storageKey,
            Long sizeBytes,
            String sha256,
            String reason) {}
}
