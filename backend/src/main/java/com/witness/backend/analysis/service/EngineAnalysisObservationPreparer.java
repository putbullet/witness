package com.witness.backend.analysis.service;

import com.witness.backend.capture.CaptureLookup;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Verifies the selected model and prepares owned capture bytes through the internal engine. */
@Component
@Profile("!init")
public class EngineAnalysisObservationPreparer implements AnalysisObservationPreparer {
    private final CaptureLookup captures;
    private final ValidatedModelLookup models;
    private final RestClient healthClient;
    private final RestClient preparationClient;
    private final String token;

    public EngineAnalysisObservationPreparer(CaptureLookup captures, ValidatedModelLookup models,
            @Value("${witness.engine.base-url:http://localhost:8000}") String baseUrl,
            @Value("${witness.engine.internal-token:}") String token,
            @Value("${witness.analysis.preparation-timeout-seconds:300}") long timeoutSeconds) {
        if (timeoutSeconds < 1) throw new IllegalArgumentException("Preparation timeout must be positive");
        this.captures = captures;
        this.models = models;
        this.healthClient = client(baseUrl, Duration.ofSeconds(3));
        this.preparationClient = client(baseUrl, Duration.ofSeconds(timeoutSeconds));
        this.token = token;
    }

    private static RestClient client(String baseUrl, Duration readTimeout) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(5));
        factory.setReadTimeout(readTimeout);
        return RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
    }

    @Override
    public boolean isReady() {
        if (token.isBlank()) {
            return false;
        }
        var activeVersion = models.activeValidatedModelId().flatMap(models::version);
        if (activeVersion.isEmpty()) {
            return false;
        }
        try {
            EngineHealth health = healthClient.get().uri("/internal/analysis-readiness")
                    .headers(headers -> headers.setBearerAuth(token))
                    .retrieve().body(EngineHealth.class);
            return health != null && health.analysisPipelineReady()
                    && activeVersion.get().equals(health.modelVersion());
        } catch (RestClientException exception) {
            return false;
        }
    }

    @Override
    public AnalysisResultService.PreparedBatch prepare(AnalysisClaim claim) {
        String version = models.version(claim.modelVersionId())
                .orElseThrow(EngineAnalysisObservationPreparer::invalidResponse);
        var capture = captures.findForProcessing(claim.captureId())
                .filter(item -> item.available() && !item.deleted())
                .orElseThrow(EngineAnalysisObservationPreparer::invalidResponse);
        if (token.isBlank() || !capture.storageKey().matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.(pcap|pcapng)")
                || capture.sizeBytes() <= 0 || capture.sha256() == null
                || !capture.sha256().matches("[0-9a-f]{64}")) {
            throw invalidResponse();
        }
        try {
            PreparedObservations response = preparationClient.post()
                    .uri("/internal/captures/{key}/observations", capture.storageKey())
                    .headers(headers -> headers.setBearerAuth(token))
                    .body(new PrepareRequest(capture.sizeBytes(), capture.sha256(), version))
                    .retrieve().body(PreparedObservations.class);
            if (!valid(response, version)) {
                throw invalidResponse();
            }
            return new AnalysisResultService.PreparedBatch(version, response.observations());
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

    private static boolean valid(PreparedObservations response, String version) {
        if (response == null || !version.equals(response.modelVersion())
                || response.observations() == null || response.observations().isEmpty()
                || response.totalObservations() != response.observations().size()) {
            return false;
        }
        Set<String> ids = new HashSet<>();
        for (int index = 0; index < response.observations().size(); index++) {
            var observation = response.observations().get(index);
            if (observation == null || observation.flowIndex() != index
                    || observation.observationId() == null || observation.observationId().isBlank()
                    || observation.observationId().length() > 255
                    || !ids.add(observation.observationId())
                    || observation.features() == null || observation.features().isEmpty()
                    || observation.features().values().stream().anyMatch(
                            value -> value == null || !Double.isFinite(value))) {
                return false;
            }
        }
        return true;
    }

    private static AnalysisEngineException invalidResponse() {
        return new AnalysisEngineException(AnalysisEngineException.Code.INVALID_RESPONSE);
    }

    private record EngineHealth(boolean analysisPipelineReady, String modelVersion) {}
    private record PrepareRequest(long expectedSizeBytes, String expectedSha256, String expectedModelVersion) {}
    private record PreparedObservations(String modelVersion, long totalObservations,
            List<AnalysisResultService.Observation> observations) {}
}
