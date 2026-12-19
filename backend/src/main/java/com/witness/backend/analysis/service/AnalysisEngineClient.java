package com.witness.backend.analysis.service;

import java.time.Duration;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Client for the engine's existing prepared-observation classification endpoint. */
@Component
public class AnalysisEngineClient {
    private final RestClient client;
    private final String token;

    public AnalysisEngineClient(
            @Value("${witness.engine.base-url:http://localhost:8000}") String baseUrl,
            @Value("${witness.engine.internal-token:}") String token,
            @Value("${witness.analysis.classification-timeout-seconds:600}") long timeoutSeconds) {
        if (timeoutSeconds < 1) throw new IllegalArgumentException("Classification timeout must be positive");
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(5));
        factory.setReadTimeout(Duration.ofSeconds(timeoutSeconds));
        this.client = RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
        this.token = token;
    }

    public ClassificationResponse classify(AnalysisResultService.PreparedBatch batch) {
        if (token.isBlank()) {
            throw new AnalysisEngineException(AnalysisEngineException.Code.AUTHENTICATION);
        }
        if (batch == null || batch.modelVersion() == null || batch.modelVersion().isBlank()
                || batch.observations() == null || batch.observations().isEmpty()) {
            throw new AnalysisEngineException(AnalysisEngineException.Code.INVALID_RESPONSE);
        }
        try {
            ClassificationResponse response = client.post()
                    .uri("/internal/predictions/classify")
                    .headers(headers -> headers.setBearerAuth(token))
                    .body(new ClassificationRequest(batch.observations(), batch.modelVersion()))
                    .retrieve().body(ClassificationResponse.class);
            if (!valid(response, batch)) {
                throw new AnalysisEngineException(AnalysisEngineException.Code.INVALID_RESPONSE);
            }
            return response;
        } catch (HttpClientErrorException.Unauthorized | HttpClientErrorException.Forbidden exception) {
            throw new AnalysisEngineException(AnalysisEngineException.Code.AUTHENTICATION);
        } catch (HttpClientErrorException exception) {
            throw new AnalysisEngineException(exception.getStatusCode().value() == 422
                    ? AnalysisEngineException.Code.INVALID_RESPONSE
                    : AnalysisEngineException.Code.UNAVAILABLE);
        } catch (RestClientException exception) {
            throw new AnalysisEngineException(AnalysisEngineException.Code.UNAVAILABLE);
        }
    }

    private boolean valid(ClassificationResponse response, AnalysisResultService.PreparedBatch batch) {
        if (response == null || !response.complete()
                || !batch.modelVersion().equals(response.modelVersion())
                || response.totalObservations() != batch.observations().size()
                || response.normalCount() < 0 || response.suspiciousCount() < 0
                || response.normalCount() + response.suspiciousCount() != response.totalObservations()
                || response.predictions() == null
                || response.predictions().size() != response.totalObservations()) {
            return false;
        }
        long normal = 0;
        long suspicious = 0;
        for (int i = 0; i < batch.observations().size(); i++) {
            var expected = batch.observations().get(i);
            var actual = response.predictions().get(i);
            if (actual == null || !expected.observationId().equals(actual.observationId())
                    || actual.flowIndex() == null || expected.flowIndex() != actual.flowIndex()
                    || actual.predictedClass() == null || actual.predictedClass().isBlank()
                    || !("BENIGN".equals(actual.canonicalLabel()) || "MALICIOUS".equals(actual.canonicalLabel()))
                    || !("normal".equals(actual.classification()) || "suspicious".equals(actual.classification()))
                    || ("BENIGN".equals(actual.canonicalLabel()) != "normal".equals(actual.classification()))
                    || actual.maliciousProbability() == null
                    || actual.maliciousProbability() < 0 || actual.maliciousProbability() > 1
                    || !Double.isFinite(actual.maliciousProbability())
                    || !optionalUnitScore(actual.confidence())) {
                return false;
            }
            if ("normal".equals(actual.classification())) {
                normal++;
            } else {
                suspicious++;
            }
        }
        return normal == response.normalCount() && suspicious == response.suspiciousCount();
    }

    private boolean optionalUnitScore(Double score) {
        return score == null || (score >= 0 && score <= 1 && Double.isFinite(score));
    }

    private record ClassificationRequest(List<AnalysisResultService.Observation> observations,
            String expectedModelVersion) {}

    public record ClassificationResponse(String modelVersion, long totalObservations,
            long normalCount, long suspiciousCount, boolean complete,
            List<Prediction> predictions) {}

    public record Prediction(String observationId, Long flowIndex, String classification,
            String canonicalLabel, String predictedClass, Double confidence,
            Double maliciousProbability, String sourceIp, String destinationIp,
            Integer sourcePort, Integer destinationPort, Short protocolNumber,
            String flowStartedAt) {}
}
