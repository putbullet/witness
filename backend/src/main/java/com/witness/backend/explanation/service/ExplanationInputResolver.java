package com.witness.backend.explanation.service;

import com.witness.backend.analysis.PredictionExplanationSource.AnalysisSnapshot;
import com.witness.backend.analysis.PredictionExplanationSource.FeatureArtifact;
import com.witness.backend.analysis.PredictionExplanationSource.Snapshot;
import com.witness.backend.modelregistry.ExplanationModelLookup;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

/** Consumes retained model-ready FEATURES only; never writes artifacts or reruns extraction. */
@Component
@Profile("!init")
public class ExplanationInputResolver {
    private static final int ARTIFACT_LIMIT = 16 * 1024 * 1024;
    private final ExplanationModelLookup models;
    private final ExplanationJson json;
    private final ExplanationResponseValidator validator;
    private final Path results;
    private final String profilesPath;
    private final String profilesSha256;

    public ExplanationInputResolver(ExplanationModelLookup models, ExplanationJson json,
            ExplanationResponseValidator validator,
            @Value("${witness.storage.results-path:/data/results}") String results,
            @Value("${witness.explanation.profiles-path:}") String profilesPath,
            @Value("${witness.explanation.profiles-sha256:}") String profilesSha256) {
        this.models = models; this.json = json; this.validator = validator;
        this.results = Path.of(results).toAbsolutePath().normalize();
        this.profilesPath = profilesPath; this.profilesSha256 = profilesSha256;
    }

    public record Input(JsonNode request, JsonNode approvedReferences, Double targetProbability) {}

    private record VerifiedContext(
            ExplanationModelLookup.Model model,
            JsonNode profile,
            JsonNode provenance,
            String actualSchemaVersion,
            JsonNode savedFeatures) {}

    private VerifiedContext loadVerifiedContext(UUID modelVersionId, List<FeatureArtifact> artifacts, long expectedTotalFlows) {
        if (artifacts.size() != 1) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
        var model = models.find(modelVersionId)
                .orElseThrow(() -> new ExplanationFailure(HISTORICAL_MODEL_UNAVAILABLE));
        if (profilesPath.isBlank() || !profilesSha256.matches("[0-9a-f]{64}")) {
            throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
        }
        try {
            JsonNode profiles = json.parse(verified(Path.of(profilesPath), -1, profilesSha256, ExplanationJson.MAX_BYTES));
            if (!profiles.isObject() || !profiles.propertyNames().equals(java.util.Set.of("models"))
                    || !profiles.path("models").isArray()) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            JsonNode profile = null;
            for (JsonNode candidate : profiles.get("models")) {
                if (modelVersionId.toString().equals(candidate.path("modelVersionId").asText())) {
                    if (profile != null) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
                    profile = candidate;
                }
            }
            if (profile == null) throw new ExplanationFailure(HISTORICAL_MODEL_UNAVAILABLE);
            if (!model.version().equals(profile.path("modelVersion").asText())) throw new ExplanationFailure(MODEL_VERSION_MISMATCH);
            json.require("Provenance", profile.get("provenance"), FEATURE_SCHEMA_INCOMPATIBLE);
            JsonNode provenance = profile.get("provenance");
            Object schemaVersion = model.extractorConfig().get("feature_schema_version");
            String actualSchemaVersion = schemaVersion instanceof String version && !version.isBlank() ? version : model.version();
            if (!json.mapper.valueToTree(model.extractorConfig()).equals(profile.get("extractorConfig"))
                    || !profile.path("decisionThreshold").isNumber()
                    || !Double.isFinite(model.decisionThreshold()) || model.decisionThreshold() < 0 || model.decisionThreshold() > 1
                    || model.decisionThreshold() != profile.get("decisionThreshold").doubleValue()) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            if (!model.artifactSha256().equals(provenance.path("artifactSha256").asText())
                    || !model.preprocessingVersion().equals(provenance.path("preprocessingVersion").asText())
                    || !java.util.Objects.equals(model.preprocessingSha256(), provenance.get("preprocessingSha256").isNull()
                            ? null : provenance.get("preprocessingSha256").asText())
                    || !model.extractorName().equals(provenance.path("extractorName").asText())
                    || !model.extractorVersion().equals(provenance.path("extractorVersion").asText())
                    || !actualSchemaVersion.equals(profile.path("featureSchemaVersion").asText())) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            if (!profile.path("references").isArray() || profile.get("references").size() > 16) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            for (JsonNode ref : profile.get("references")) json.require("Reference", ref, FEATURE_SCHEMA_INCOMPATIBLE);
            var artifact = artifacts.getFirst();
            Path base = results.toRealPath();
            Path file = base.resolve(artifact.storageKey()).normalize();
            if (!file.startsWith(base) || !file.toRealPath().startsWith(base)) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            JsonNode saved = json.parse(verified(file, artifact.sizeBytes(), artifact.sha256(), ARTIFACT_LIMIT));
            if (!saved.isObject() || !saved.propertyNames().equals(java.util.Set.of("contractVersion", "observations"))
                    || !"1.0.0".equals(saved.path("contractVersion").asText()) || !saved.path("observations").isArray()
                    || saved.get("observations").size() != expectedTotalFlows) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            return new VerifiedContext(model, profile, provenance, actualSchemaVersion, saved);
        } catch (ExplanationFailure e) { throw e; }
        catch (Exception e) { throw new ExplanationFailure(FEATURES_UNAVAILABLE); }
    }

    public JsonNode resolveGlobal(AnalysisSnapshot snapshot, String scope, int requestedSampleSize) {
        if (!"ALL_FLOWS".equals(scope) && !"MALICIOUS_FLOWS".equals(scope)) {
            throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        }
        var ctx = loadVerifiedContext(snapshot.modelVersionId(), snapshot.artifacts(), snapshot.totalFlows());
        var model = ctx.model();
        JsonNode profile = ctx.profile();
        try {
            Object fields = model.featureSchema().get("fields");
            if (!(fields instanceof List<?> ordered) || !profile.path("features").isArray()
                    || profile.get("features").size() != ordered.size()) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            for (int i = 0; i < ordered.size(); i++) {
                if (!ordered.get(i).equals(profile.get("features").get(i).path("name").asText())) {
                    throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
                }
            }
            JsonNode classes = profile.path("classes");
            if (!classes.isArray() || classes.isEmpty() || classes.size() > 256) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            Object mapping = model.featureSchema().get("label_mapping");
            if (!(mapping instanceof java.util.Map<?, ?> labels)) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            Object benignValue = model.featureSchema().get("benign_labels");
            if (!(benignValue instanceof List<?> benign)) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);

            String targetClass = null;
            int targetClassIndex = -1;
            for (int i = 0; i < classes.size(); i++) {
                String raw = classes.get(i).asText();
                String mapped = labels.containsKey(raw) ? String.valueOf(labels.get(raw)) : raw;
                if (!benign.contains(raw) && !benign.contains(mapped)) {
                    if (targetClassIndex >= 0) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
                    targetClass = mapped;
                    targetClassIndex = i;
                }
            }
            if (targetClassIndex < 0) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);

            List<JsonNode> eligible = new ArrayList<>();
            for (JsonNode candidate : ctx.savedFeatures().get("observations")) {
                validator.request(candidate);
                JsonNode identity = candidate.get("identity");
                if (!snapshot.analysisId().toString().equals(identity.path("analysisId").asText())
                        || !snapshot.modelVersionId().toString().equals(identity.path("modelVersionId").asText())
                        || !model.version().equals(identity.path("modelVersion").asText())
                        || !profile.get("featureSchemaVersion").equals(identity.get("featureSchemaVersion"))
                        || !ctx.provenance().equals(candidate.get("provenance"))) {
                    throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                }
                if ("ALL_FLOWS".equals(scope)
                        || "MALICIOUS".equals(candidate.path("expectedPrediction").path("canonicalLabel").asText())) {
                    eligible.add(candidate);
                }
            }
            if (eligible.isEmpty()) throw new ExplanationFailure(FEATURES_UNAVAILABLE);

            eligible.sort(Comparator.comparingLong((JsonNode n) -> n.path("identity").path("flowIndex").asLong())
                    .thenComparing(n -> n.path("identity").path("observationId").asText()));

            int boundedCap = Math.min(Math.max(1, requestedSampleSize), 180);
            int targetCount = Math.min(eligible.size(), boundedCap);
            List<JsonNode> selected = evenlySpaced(eligible, targetCount);

            ObjectNode req = json.mapper.createObjectNode();
            req.put("contractVersion", "1.0.0");
            req.put("analysisId", snapshot.analysisId().toString());
            req.put("modelVersionId", snapshot.modelVersionId().toString());
            req.put("modelVersion", model.version());
            req.put("featureSchemaVersion", ctx.actualSchemaVersion());
            req.put("method", "SHAP");
            req.put("scope", scope);
            req.put("populationSize", snapshot.totalFlows());
            req.put("targetClass", targetClass);
            req.put("targetClassIndex", targetClassIndex);
            req.put("requestedSampleSize", requestedSampleSize);
            req.put("samplingStrategy", eligible.size() <= selected.size()
                    ? "ALL" : "EVENLY_SPACED_DETERMINISTIC");
            req.putNull("seed");
            req.put("timeoutMs", 10000);
            req.set("featureCatalog", profile.get("features").deepCopy());
            req.set("provenance", ctx.provenance().deepCopy());
            req.set("observations", globalObservations(selected));
            while (json.bytes(req).length > 240 * 1024 && selected.size() > 1) {
                selected = evenlySpaced(eligible, selected.size() - 1);
                req.set("observations", globalObservations(selected));
                req.put("samplingStrategy", eligible.size() <= selected.size()
                        ? "ALL" : "EVENLY_SPACED_DETERMINISTIC");
            }
            if (json.bytes(req).length > ExplanationJson.MAX_BYTES) throw new ExplanationFailure(EXPLANATION_LIMIT_EXCEEDED);
            return req;
        } catch (ExplanationFailure e) { throw e; }
        catch (Exception e) { throw new ExplanationFailure(FEATURES_UNAVAILABLE); }
    }

    private static List<JsonNode> evenlySpaced(List<JsonNode> population, int sampleSize) {
        List<JsonNode> selected = new ArrayList<>(sampleSize);
        if (population.size() <= sampleSize) {
            selected.addAll(population);
            return selected;
        }
        for (int i = 0; i < sampleSize; i++) {
            int position = (int) Math.floor((double) i * population.size() / sampleSize);
            selected.add(population.get(position));
        }
        return selected;
    }

    private tools.jackson.databind.node.ArrayNode globalObservations(List<JsonNode> selected) {
        var observations = json.mapper.createArrayNode();
        for (JsonNode entry : selected) {
            ObjectNode item = json.mapper.createObjectNode();
            item.put("observationId", entry.path("identity").path("observationId").asText());
            item.put("flowIndex", entry.path("identity").path("flowIndex").asLong());
            var values = json.mapper.createArrayNode();
            for (JsonNode feature : entry.get("features")) values.add(feature.get("value"));
            item.set("values", values);
            ObjectNode expected = ((ObjectNode) entry.get("expectedPrediction").deepCopy());
            expected.put("predictedClass", entry.path("identity").path("predictedClass").asText());
            item.set("expectedPrediction", expected);
            observations.add(item);
        }
        return observations;
    }

    public Input resolve(Snapshot snapshot, String method) {
        var ctx = loadVerifiedContext(snapshot.modelVersionId(), snapshot.artifacts(), snapshot.totalFlows());
        var model = ctx.model();
        JsonNode profile = ctx.profile();
        JsonNode provenance = ctx.provenance();
        JsonNode saved = ctx.savedFeatures();
        try {
            ObjectNode request = null;
            for (JsonNode candidate : saved.get("observations")) {
                if (snapshot.observationId().equals(candidate.path("identity").path("observationId").asText())) {
                    if (request != null || !candidate.isObject()) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                    request = ((ObjectNode)candidate).deepCopy();
                }
            }
            if (request == null) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            request.put("method", method).put("timeoutMs", 10000);
            if (request.path("features").isArray() && request.get("features").size() > 256) throw new ExplanationFailure(EXPLANATION_LIMIT_EXCEEDED);
            validator.request(request);
            JsonNode identity = request.get("identity");
            if (!snapshot.analysisId().toString().equals(identity.path("analysisId").asText())
                    || !Long.toString(snapshot.predictionId()).equals(identity.path("predictionId").asText())
                    || snapshot.flowIndex() != identity.path("flowIndex").asLong()
                    || !snapshot.modelVersionId().toString().equals(identity.path("modelVersionId").asText())
                    || !snapshot.predictedClass().equals(identity.path("predictedClass").asText())) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            if (!model.version().equals(identity.path("modelVersion").asText())) throw new ExplanationFailure(MODEL_VERSION_MISMATCH);
            if (!profile.get("featureSchemaVersion").equals(identity.get("featureSchemaVersion"))
                    || !provenance.equals(request.get("provenance"))) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            JsonNode expected = request.get("expectedPrediction");
            if (!snapshot.canonicalLabel().equals(expected.path("canonicalLabel").asText())
                    || snapshot.maliciousProbability() != expected.path("maliciousProbability").doubleValue()
                    || (snapshot.confidence() == null ? !expected.get("confidence").isNull()
                        : expected.get("confidence").isNull() || snapshot.confidence() != expected.get("confidence").doubleValue())) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            JsonNode features = request.get("features");
            Object fields = model.featureSchema().get("fields");
            if (!(fields instanceof List<?> ordered) || ordered.size() != features.size()
                    || !profile.path("features").isArray() || profile.get("features").size() != features.size()) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            for (int i = 0; i < features.size(); i++) {
                JsonNode f = features.get(i), approved = profile.get("features").get(i);
                if (!ordered.get(i).equals(f.get("name").asText()) || !f.get("name").equals(approved.get("name"))
                        || !f.get("unit").equals(approved.get("unit"))) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            }
            JsonNode classes = profile.path("classes");
            if (!classes.isArray() || classes.isEmpty() || classes.size() > 256) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            Object mapping = model.featureSchema().get("label_mapping");
            if (!(mapping instanceof java.util.Map<?, ?> labels)) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            int index = -1;
            var unique = new HashSet<String>();
            for (int i = 0; i < classes.size(); i++) {
                String raw = classes.get(i).asText();
                if (!classes.get(i).isString() || raw.isBlank() || !unique.add(raw)) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
                Object target = labels.containsKey(raw) ? labels.get(raw) : raw;
                if (snapshot.predictedClass().equals(target)) {
                    if (index >= 0) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                    index = i;
                }
            }
            if (index < 0 || identity.path("targetClassIndex").asInt() != index) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            Object benignValue = model.featureSchema().get("benign_labels");
            if (!(benignValue instanceof List<?> benign)) throw new ExplanationFailure(FEATURE_SCHEMA_INCOMPATIBLE);
            String raw = classes.get(index).asText();
            Object mapped = labels.containsKey(raw) ? labels.get(raw) : raw;
            String canonical = benign.contains(raw) || benign.contains(mapped) ? "BENIGN" : "MALICIOUS";
            if (!canonical.equals(snapshot.canonicalLabel())
                    || (snapshot.maliciousProbability() >= model.decisionThreshold()) != canonical.equals("MALICIOUS")) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
            int benignClasses = 0;
            for (JsonNode cls : classes) {
                String name = cls.asText();
                if (benign.contains(name) || benign.contains(labels.containsKey(name) ? labels.get(name) : name)) benignClasses++;
            }
            Double targetProbability = classes.size() == 2 && benignClasses == 1
                    ? (canonical.equals("MALICIOUS") ? snapshot.maliciousProbability() : 1 - snapshot.maliciousProbability()) : null;
            return new Input(request, profile.get("references"), targetProbability);
        } catch (ExplanationFailure e) { throw e; }
        catch (Exception e) { throw new ExplanationFailure(FEATURES_UNAVAILABLE); }
    }

    private static byte[] verified(Path path, long size, String hash, int limit) throws Exception {
        if (!hash.matches("[0-9a-f]{64}") || size > limit || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
        byte[] bytes;
        try (InputStream stream = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) { bytes = stream.readNBytes(limit + 1); }
        if (bytes.length > limit || size >= 0 && bytes.length != size
                || !HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)).equals(hash)) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
        return bytes;
    }
}
