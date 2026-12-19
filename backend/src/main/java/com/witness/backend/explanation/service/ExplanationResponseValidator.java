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

    private static boolean close(double a, double b) { return Math.abs(a - b) <= 1e-8 + 1e-6 * Math.abs(b); }
    private static void require(boolean valid) { if (!valid) throw new ExplanationFailure(ENGINE_INVALID_RESPONSE); }
}
