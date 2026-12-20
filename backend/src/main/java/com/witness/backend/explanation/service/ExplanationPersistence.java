package com.witness.backend.explanation.service;

import com.witness.backend.analysis.PredictionExplanationSource.Snapshot;
import com.witness.backend.explanation.repository.ExplanationSnapshotRepository;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

/** Original validation context is retained so reads never depend on active model files/profiles. */
@Service
@Profile("!init")
public class ExplanationPersistence {
    private final ExplanationSnapshotRepository repository;
    private final ExplanationJson json;
    private final ExplanationResponseValidator validator;

    public ExplanationPersistence(ExplanationSnapshotRepository repository, ExplanationJson json,
            ExplanationResponseValidator validator) {
        this.repository = repository; this.json = json; this.validator = validator;
    }

    @Transactional(readOnly = true, timeout = 2)
    public Optional<JsonNode> find(Snapshot snapshot, String method) {
        return repository.find(snapshot.predictionId(), method).map(payload -> {
            try {
                if (payload.length() > 1024 * 1024) throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                JsonNode saved = json.parse(payload.getBytes(StandardCharsets.UTF_8));
                if (!saved.isObject() || !saved.propertyNames().equals(java.util.Set.of(
                        "request", "response", "approvedReferences", "targetProbability")))
                    throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                JsonNode request = saved.get("request");
                if (!saved.path("response").isString()) throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                JsonNode response = json.parse(saved.get("response").asText().getBytes(StandardCharsets.UTF_8));
                validator.request(request);
                JsonNode probability = saved.get("targetProbability");
                if (!probability.isNull() && (!probability.isNumber() || !Double.isFinite(probability.doubleValue())
                        || probability.doubleValue() < 0 || probability.doubleValue() > 1))
                    throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                JsonNode references = saved.get("approvedReferences");
                if (!references.isArray() || references.size() > 16) throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
                for (JsonNode reference : references) json.require("Reference", reference, STORED_EXPLANATION_INVALID);
                validator.response(request, response, saved.get("approvedReferences"),
                        probability.isNull() ? null : probability.doubleValue());
                matches(snapshot, method, request);
                return response;
            } catch (RuntimeException e) { throw new ExplanationFailure(STORED_EXPLANATION_INVALID); }
        });
    }

    @Transactional(timeout = 2)
    public JsonNode save(Snapshot snapshot, String method, ExplanationInputResolver.Input input, JsonNode response) {
        checkCancellation();
        validator.request(input.request());
        validator.response(input.request(), response, input.approvedReferences(), input.targetProbability());
        matches(snapshot, method, input.request());
        var payload = json.mapper.createObjectNode();
        payload.set("request", input.request());
        // JSONB normalizes numeric negative zero. Preserve the exact serialized response as a string.
        payload.put("response", response.toString());
        payload.set("approvedReferences", input.approvedReferences());
        payload.set("targetProbability", json.mapper.valueToTree(input.targetProbability()));
        repository.insert(snapshot.predictionId(), method, payload.toString(),
                Instant.parse(response.path("calculation").path("computedAt").asText()));
        JsonNode stored = find(snapshot, method).orElseThrow(() -> new ExplanationFailure(STORED_EXPLANATION_INVALID));
        checkCancellation(); // Exception rolls the entire insert back; never return an uncommitted result.
        return stored;
    }

    private static void checkCancellation() {
        if (Thread.currentThread().isInterrupted()) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
    }

    private static void matches(Snapshot snapshot, String method, JsonNode request) {
        JsonNode identity = request.path("identity"), expected = request.path("expectedPrediction");
        if (!method.equals(request.path("method").asText())
                || !snapshot.analysisId().toString().equals(identity.path("analysisId").asText())
                || !Long.toString(snapshot.predictionId()).equals(identity.path("predictionId").asText())
                || !snapshot.observationId().equals(identity.path("observationId").asText())
                || snapshot.flowIndex() != identity.path("flowIndex").asLong()
                || !snapshot.modelVersionId().toString().equals(identity.path("modelVersionId").asText())
                || !snapshot.predictedClass().equals(identity.path("predictedClass").asText())
                || !snapshot.canonicalLabel().equals(expected.path("canonicalLabel").asText())
                || snapshot.maliciousProbability() != expected.path("maliciousProbability").doubleValue()
                || (snapshot.confidence() == null ? !expected.path("confidence").isNull()
                    : expected.path("confidence").isNull() || snapshot.confidence() != expected.path("confidence").doubleValue())) {
            throw new ExplanationFailure(STORED_EXPLANATION_INVALID);
        }
    }
}
