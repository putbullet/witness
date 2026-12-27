package com.witness.backend.modelregistry.service;

import com.witness.backend.modelregistry.dto.ModelInfoResponse;
import com.witness.backend.modelregistry.dto.ModelInfoResponse.ConsistencyStatus;
import com.witness.backend.modelregistry.dto.ModelInfoResponse.EngineModelStatus;
import com.witness.backend.modelregistry.dto.ModelInfoResponse.RegisteredModelSummary;
import com.witness.backend.modelregistry.dto.ModelInfoResponse.RegisteredVersionEntry;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Aggregates registered model metadata from PostgreSQL with live engine model state. */
@Service
@Profile("!init")
public class ModelInfoService {

    private final ModelVersionRepository modelVersions;
    private final ModelEvaluationRepository modelEvaluations;
    private final RestClient engineClient;
    private final ObjectMapper objectMapper;
    private final String expectedModelVersion;
    private final Clock clock;

    @Autowired
    public ModelInfoService(
            ModelVersionRepository modelVersions,
            ModelEvaluationRepository modelEvaluations,
            ObjectMapper objectMapper,
            @Value("${witness.engine.base-url:http://localhost:8000}") String engineBaseUrl,
            @Value("${witness.model.expected-version:${WITNESS_EXPECTED_MODEL_VERSION:}}") String expectedModelVersion) {
        this(
                modelVersions,
                modelEvaluations,
                objectMapper,
                buildEngineClient(engineBaseUrl),
                expectedModelVersion,
                Clock.systemUTC());
    }

    public ModelInfoService(
            ModelVersionRepository modelVersions,
            ModelEvaluationRepository modelEvaluations,
            ObjectMapper objectMapper,
            RestClient engineClient,
            String expectedModelVersion,
            Clock clock) {
        this.modelVersions = modelVersions;
        this.modelEvaluations = modelEvaluations;
        this.objectMapper = objectMapper;
        this.engineClient = engineClient;
        this.expectedModelVersion = normalizeBlank(expectedModelVersion);
        this.clock = clock;
    }

    private static RestClient buildEngineClient(String baseUrl) {
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(2));
        requestFactory.setReadTimeout(Duration.ofSeconds(2));
        return RestClient.builder().baseUrl(baseUrl).requestFactory(requestFactory).build();
    }

    @Transactional(readOnly = true)
    public ModelInfoResponse getCurrentModelInfo() {
        Optional<ModelVersion> activeEntity = modelVersions.findByActiveTrue();
        List<ModelVersion> allEntities = modelVersions.findAllByOrderByCreatedAtDesc();

        RegisteredModelSummary activeSummary = activeEntity.map(this::toRegisteredSummary).orElse(null);
        Map<UUID, Integer> evalCountsByVersion = loadEvaluationCounts();
        List<RegisteredVersionEntry> history = allEntities.stream()
                .map(entity -> toHistoryEntry(entity, evalCountsByVersion.getOrDefault(entity.getId(), 0)))
                .toList();
        EngineModelStatus engineStatus = probeEngineHealth();

        ConsistencyStatus consistency = resolveConsistency(activeSummary, engineStatus);
        String summary = describeConsistency(consistency, activeSummary, engineStatus);

        return new ModelInfoResponse(
                consistency,
                summary,
                expectedModelVersion,
                activeSummary,
                engineStatus,
                history);
    }

    private RegisteredModelSummary toRegisteredSummary(ModelVersion entity) {
        List<ModelEvaluation> evals = modelEvaluations.findAllByModelVersionIdOrderByEvaluatedAtDesc(entity.getId());
        Instant latestEvaluatedAt = evals.isEmpty() ? null : evals.get(0).getEvaluatedAt();
        List<String> featureNames = extractFeatureNames(entity.getFeatureSchema());
        return new RegisteredModelSummary(
                entity.getId(),
                entity.getVersion(),
                entity.getAlgorithm(),
                entity.getArtifactKey(),
                entity.getArtifactSha256(),
                entity.getExtractorName(),
                entity.getExtractorVersion(),
                entity.getExtractorConfig(),
                featureNames.size(),
                featureNames,
                entity.getPreprocessingVersion(),
                entity.getPreprocessingSha256(),
                entity.getTrainingDataset(),
                entity.getTrainingDatasetVersion(),
                entity.getDecisionThreshold(),
                entity.isActive(),
                entity.getCreatedAt(),
                evals.size(),
                latestEvaluatedAt);
    }

    private Map<UUID, Integer> loadEvaluationCounts() {
        Map<UUID, Integer> counts = new HashMap<>();
        for (Object[] row : modelEvaluations.countGroupedByModelVersion()) {
            if (row != null && row.length >= 2 && row[0] instanceof UUID id && row[1] instanceof Number count) {
                counts.put(id, count.intValue());
            }
        }
        return counts;
    }

    private RegisteredVersionEntry toHistoryEntry(ModelVersion entity, int evalCount) {
        return new RegisteredVersionEntry(
                entity.getId(),
                entity.getVersion(),
                entity.getAlgorithm(),
                entity.getTrainingDatasetVersion(),
                entity.getDecisionThreshold(),
                entity.isActive(),
                entity.getCreatedAt(),
                evalCount);
    }

    private EngineModelStatus probeEngineHealth() {
        Instant checkedAt = clock.instant();
        try {
            String rawBody = engineClient.get().uri("/health").retrieve().body(String.class);
            return parseEnginePayload(rawBody, checkedAt, null);
        } catch (RestClientResponseException responseEx) {
            String body = responseEx.getResponseBodyAsString();
            if (body != null && !body.isBlank()) {
                EngineModelStatus parsed = parseEnginePayload(body, checkedAt, responseEx.getStatusCode().toString());
                if (parsed.reachable()) {
                    return parsed;
                }
            }
            return new EngineModelStatus(
                    false,
                    "UNAVAILABLE",
                    false,
                    null,
                    false,
                    "Engine health check returned HTTP " + responseEx.getStatusCode().value() + ".",
                    checkedAt);
        } catch (RestClientException ex) {
            return new EngineModelStatus(
                    false,
                    "UNAVAILABLE",
                    false,
                    null,
                    false,
                    "Analysis engine health endpoint could not be reached.",
                    checkedAt);
        }
    }

    private EngineModelStatus parseEnginePayload(String rawBody, Instant checkedAt, String httpStatusNote) {
        if (rawBody == null || rawBody.isBlank()) {
            return new EngineModelStatus(
                    false,
                    "UNAVAILABLE",
                    false,
                    null,
                    false,
                    "Engine health check returned an empty response.",
                    checkedAt);
        }
        try {
            JsonNode root = objectMapper.readTree(rawBody);
            if (!root.isObject() || !root.has("model_ready")) {
                return new EngineModelStatus(
                        false,
                        "UNAVAILABLE",
                        false,
                        null,
                        false,
                        "Engine health response did not match the expected schema.",
                        checkedAt);
            }
            String status = root.path("status").asText("unknown");
            boolean modelReady = root.path("model_ready").asBoolean(false);
            String modelVersion = normalizeBlank(root.path("model_version").asText(null));
            boolean pipelineReady = root.path("analysis_pipeline_ready").asBoolean(false);
            String detail = modelReady
                    ? "Engine reports an approved model artifact is loaded."
                    : (httpStatusNote != null
                            ? "Engine is reachable (" + httpStatusNote + "), but no model artifact is currently loaded."
                            : "Engine is reachable, but no model artifact is currently loaded.");
            return new EngineModelStatus(true, status, modelReady, modelVersion, pipelineReady, detail, checkedAt);
        } catch (Exception ex) {
            return new EngineModelStatus(
                    false,
                    "UNAVAILABLE",
                    false,
                    null,
                    false,
                    "Engine health response could not be parsed.",
                    checkedAt);
        }
    }

    private ConsistencyStatus resolveConsistency(RegisteredModelSummary activeModel, EngineModelStatus engine) {
        if (activeModel == null) {
            return ConsistencyStatus.NO_ACTIVE_MODEL;
        }
        if (!engine.reachable()) {
            return ConsistencyStatus.ENGINE_UNAVAILABLE;
        }
        if (!engine.modelReady() || engine.modelVersion() == null) {
            return ConsistencyStatus.MODEL_NOT_LOADED;
        }
        if (!Objects.equals(activeModel.version(), engine.modelVersion())) {
            return ConsistencyStatus.VERSION_MISMATCH;
        }
        if (expectedModelVersion != null
                && (!Objects.equals(expectedModelVersion, activeModel.version())
                        || !Objects.equals(expectedModelVersion, engine.modelVersion()))) {
            return ConsistencyStatus.VERSION_MISMATCH;
        }
        return ConsistencyStatus.CONSISTENT;
    }

    private String describeConsistency(
            ConsistencyStatus status,
            RegisteredModelSummary activeModel,
            EngineModelStatus engine) {
        return switch (status) {
            case CONSISTENT -> expectedModelVersion != null
                    ? "Active PostgreSQL registration, loaded ML engine model, and expected deployment version match (" + activeModel.version() + ")."
                    : "Active PostgreSQL registration and loaded ML engine model match (" + activeModel.version() + ").";
            case VERSION_MISMATCH -> "Version mismatch detected between database registration ("
                    + (activeModel != null ? activeModel.version() : "none")
                    + "), engine runtime (" + (engine.modelVersion() != null ? engine.modelVersion() : "none")
                    + ")" + (expectedModelVersion != null ? ", and expected version (" + expectedModelVersion + ")" : "") + ".";
            case MODEL_NOT_LOADED -> "Active model " + activeModel.version()
                    + " is registered in PostgreSQL, but the ML engine does not have a ready model loaded.";
            case ENGINE_UNAVAILABLE -> "Active model " + activeModel.version()
                    + " is registered in PostgreSQL, but live engine verification could not be completed.";
            case NO_ACTIVE_MODEL -> "No active model version is currently registered in PostgreSQL.";
        };
    }

    private static List<String> extractFeatureNames(Map<String, Object> schema) {
        if (schema == null) {
            return List.of();
        }
        Object fields = schema.get("fields");
        if (fields instanceof List<?> list) {
            return list.stream().filter(Objects::nonNull).map(Object::toString).toList();
        }
        return List.of();
    }

    private static String normalizeBlank(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() || "null".equalsIgnoreCase(trimmed) ? null : trimmed;
    }
}
