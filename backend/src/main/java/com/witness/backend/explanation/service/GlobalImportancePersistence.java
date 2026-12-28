package com.witness.backend.explanation.service;

import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

import com.witness.backend.analysis.PredictionExplanationSource.AnalysisSnapshot;
import com.witness.backend.explanation.repository.GlobalImportanceSnapshotRepository;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Stores and validates WIT-58 GlobalImportance snapshots per analysis. */
@Service
@Profile("!init")
public class GlobalImportancePersistence {
    private final GlobalImportanceSnapshotRepository repository;
    private final ExplanationJson json;
    private final ExplanationResponseValidator validator;

    public GlobalImportancePersistence(GlobalImportanceSnapshotRepository repository,
            ExplanationJson json, ExplanationResponseValidator validator) {
        this.repository = repository;
        this.json = json;
        this.validator = validator;
    }

    @Transactional(readOnly = true, timeout = 2)
    public Optional<JsonNode> find(AnalysisSnapshot snapshot, String requestedScope) {
        return repository.find(snapshot.analysisId()).flatMap(payload -> {
            try {
                if (payload.length() > 1024 * 1024) throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                JsonNode saved = json.parse(payload.getBytes(StandardCharsets.UTF_8));
                if (!saved.isObject() || !saved.propertyNames().equals(java.util.Set.of("request", "response"))
                        || !saved.path("response").isString()) {
                    throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                }
                JsonNode response = json.parse(saved.get("response").asText().getBytes(StandardCharsets.UTF_8));
                validator.globalResponse(saved.get("request"), response);
                if (!snapshot.analysisId().toString().equals(response.path("analysisId").asText())
                        || !snapshot.modelVersionId().toString().equals(response.path("modelVersionId").asText())
                        || saved.get("request").path("populationSize").asLong() != snapshot.totalFlows()) {
                    throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                }
                if (requestedScope != null && !requestedScope.isBlank()
                        && !requestedScope.equals(response.path("scope").asText())) {
                    return Optional.empty();
                }
                return Optional.of(response);
            } catch (RuntimeException e) {
                throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
            }
        });
    }

    @Transactional(timeout = 2)
    public JsonNode save(AnalysisSnapshot snapshot, JsonNode request, JsonNode response) {
        if (Thread.currentThread().isInterrupted()) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
        validator.globalResponse(request, response);
        if (!snapshot.analysisId().toString().equals(response.path("analysisId").asText())
                || !snapshot.modelVersionId().toString().equals(response.path("modelVersionId").asText())
                || request.path("populationSize").asLong() != snapshot.totalFlows()) {
            throw new ExplanationFailure(ENGINE_INVALID_RESPONSE);
        }

        ObjectNode importanceMap = json.mapper.createObjectNode();
        for (JsonNode entry : response.get("importance")) {
            importanceMap.put(entry.get("featureName").asText(), entry.get("value").doubleValue());
        }
        ObjectNode envelope = json.mapper.createObjectNode();
        envelope.set("request", request);
        envelope.put("response", response.toString());

        repository.upsert(
                snapshot.analysisId(),
                response.path("methodVersion").asText(),
                response.path("outputSpace").asText(),
                response.path("scope").asText(),
                response.path("sampleSize").asLong(),
                response.get("samplingDetails").toString(),
                importanceMap.toString(),
                envelope.toString(),
                Instant.parse(response.path("calculation").path("computedAt").asText()));

        return find(snapshot, response.path("scope").asText())
                .orElseThrow(() -> new ExplanationFailure(STORED_EXPLANATION_INVALID));
    }
}
