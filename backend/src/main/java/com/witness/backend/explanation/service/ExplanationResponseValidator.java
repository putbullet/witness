package com.witness.backend.explanation.service;

import java.math.BigInteger;
import java.util.HashSet;
import java.util.Set;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

@Component
public class ExplanationResponseValidator {
    private final ExplanationJson json;
    public ExplanationResponseValidator(ExplanationJson json) { this.json = json; }

    public void request(JsonNode request) {
        json.require("InternalRequest", request, FEATURES_UNAVAILABLE);
        if (new BigInteger(request.path("identity").path("predictionId").asText()).bitLength() > 63
                || !request.path("identity").path("targetClass").equals(request.path("identity").path("predictedClass"))) {
            throw new ExplanationFailure(FEATURES_UNAVAILABLE);
        }
        Set<String> names = new HashSet<>();
        for (JsonNode feature : request.get("features")) {
            if (!names.add(feature.path("name").asText())) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
        }
    }

    public void response(JsonNode request, JsonNode response, JsonNode approvedReferences) {
        response(request, response, approvedReferences, null);
    }

    public void response(JsonNode request, JsonNode response, JsonNode approvedReferences, Double targetProbability) {
        json.require("ExplanationResponse", response, ENGINE_INVALID_RESPONSE);
        if (json.bytes(response).length > ExplanationJson.MAX_BYTES) throw new ExplanationFailure(ENGINE_INVALID_RESPONSE);
        for (String field : new String[]{"contractVersion", "identity", "method", "provenance"}) {
            require(request.get(field).equals(response.get(field)));
        }
        JsonNode features = request.get("features"), actual = response.get("features");
        require(features.size() == actual.size());
        Set<String> names = new HashSet<>();
        for (int i = 0; i < features.size(); i++) {
            JsonNode f = features.get(i), a = actual.get(i);
            require(f.get("name").equals(a.get("name")) && f.get("unit").equals(a.get("unit"))
                    && f.get("value").doubleValue() == a.get("value").doubleValue());
            names.add(f.get("name").asText());
        }
        JsonNode calculation = response.get("calculation"), reference = calculation.get("referenceData");
        require(calculation.get("durationMs").asLong() <= request.get("timeoutMs").asLong());
        if (!reference.isNull()) {
            boolean approved = false;
            for (JsonNode candidate : approvedReferences) if (candidate.equals(reference)) approved = true;
            require(approved);
        }
        if (response.get("method").asText().equals("SHAP")) {
            JsonNode shap = response.get("shap"), contributions = shap.get("contributions");
            require(contributions.size() == features.size());
            double sum = shap.get("baseline").doubleValue();
            for (int i = 0; i < contributions.size(); i++) {
                require(contributions.get(i).get("featureName").equals(features.get(i).get("name")));
                sum += contributions.get(i).get("value").doubleValue();
            }
            double output = shap.get("modelOutput").doubleValue();
            double residual = output - sum;
            double tolerance = shap.get("absoluteTolerance").doubleValue()
                    + shap.get("relativeTolerance").doubleValue() * Math.abs(output);
            require(Double.isFinite(sum) && Double.isFinite(residual) && Math.abs(residual) <= tolerance
                    && Math.abs(residual - shap.get("additivityResidual").doubleValue()) <= 1e-12);
        } else {
            JsonNode lime = response.get("lime"), conditions = lime.get("conditions");
            require(!reference.isNull() && conditions.size() == lime.get("numFeatures").asInt()
                    && conditions.size() <= features.size());
            Set<String> used = new HashSet<>();
            for (JsonNode condition : conditions) {
                String name = condition.get("featureName").asText();
                require(names.contains(name) && used.add(name));
            }
            // Multiclass threshold overrides may persist aggregate confidence, not the detailed target probability.
            if (targetProbability != null) require(close(lime.get("modelOutput").doubleValue(), targetProbability));
        }
    }

    public void globalResponse(JsonNode request, JsonNode response) {
        json.require("GlobalImportance", response, ENGINE_INVALID_RESPONSE);
        if (json.bytes(response).length > ExplanationJson.MAX_BYTES) throw new ExplanationFailure(ENGINE_INVALID_RESPONSE);
        for (String field : new String[]{"contractVersion", "analysisId", "modelVersionId", "modelVersion",
                "featureSchemaVersion", "method", "scope", "targetClass", "targetClassIndex", "provenance"}) {
            require(request.get(field).equals(response.get(field)));
        }
        require("RAW".equals(response.path("outputSpace").asText()));
        require("MEAN_ABSOLUTE_SHAP".equals(response.path("aggregation").asText()));
        JsonNode calculation = response.get("calculation");
        require(calculation.get("durationMs").asLong() <= request.get("timeoutMs").asLong());
        long sampleSize = response.path("sampleSize").asLong();
        long populationSize = response.path("samplingDetails").path("populationSize").asLong();
        require(sampleSize >= 1 && sampleSize <= populationSize && sampleSize <= request.path("observations").size());
        require(sampleSize <= request.path("requestedSampleSize").asLong()
                && populationSize == request.path("populationSize").asLong()
                && response.path("samplingDetails").path("strategy").equals(request.get("samplingStrategy"))
                && response.path("samplingDetails").path("seed").equals(request.get("seed")));
        JsonNode catalog = request.get("featureCatalog");
        JsonNode importance = response.get("importance");
        require(catalog.isArray() && importance.isArray() && importance.size() == catalog.size());
        Set<String> expectedNames = new HashSet<>();
        for (JsonNode entry : catalog) expectedNames.add(entry.get("name").asText());
        Set<String> seenNames = new HashSet<>();
        for (JsonNode item : importance) {
            String featureName = item.path("featureName").asText();
            double value = item.path("value").doubleValue();
            require(expectedNames.contains(featureName) && seenNames.add(featureName)
                    && Double.isFinite(value) && value >= 0.0);
        }
    }

    private static boolean close(double a, double b) { return Math.abs(a - b) <= 1e-8 + 1e-6 * Math.abs(b); }
    private static void require(boolean valid) { if (!valid) throw new ExplanationFailure(ENGINE_INVALID_RESPONSE); }
}
