package com.witness.backend.explanation.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.analysis.PredictionExplanationSource.AnalysisSnapshot;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.AuthorityUtils;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

class GlobalExplanationServiceTests {
    final ExplanationJson json = new ExplanationJson();
    final PredictionExplanationSource source = mock(PredictionExplanationSource.class);
    final AuthenticatedUserResolver users = mock(AuthenticatedUserResolver.class);
    final ExplanationInputResolver inputs = mock(ExplanationInputResolver.class);
    final ExplanationAdmission admission = mock(ExplanationAdmission.class);
    final ExplanationEngineClient engine = mock(ExplanationEngineClient.class);
    final ExplanationResponseValidator validator = new ExplanationResponseValidator(json);
    final GlobalImportancePersistence persistence = mock(GlobalImportancePersistence.class);
    final AuthenticatedUser user = new AuthenticatedUser(UUID.randomUUID(), "global@example.test", "unused", true,
            AuthorityUtils.createAuthorityList("ROLE_USER"), Instant.now());
    final UUID analysisId = UUID.fromString("11111111-1111-4111-8111-111111111111");
    final UUID modelId = UUID.fromString("22222222-2222-4222-8222-222222222222");

    @Test
    void computesValidatesAndPersistsGlobalImportanceFromRetainedInputs() throws Exception {
        var snapshot = new AnalysisSnapshot(analysisId, modelId, 2, 2, 1, 1, List.of());
        JsonNode globalResponse = json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/global-importance.json")));
        ObjectNode globalRequest = json.mapper.createObjectNode();
        globalRequest.put("contractVersion", "1.0.0");
        globalRequest.put("analysisId", analysisId.toString());
        globalRequest.put("modelVersionId", modelId.toString());
        globalRequest.set("modelVersion", globalResponse.get("modelVersion"));
        globalRequest.set("featureSchemaVersion", globalResponse.get("featureSchemaVersion"));
        globalRequest.put("method", "SHAP");
        globalRequest.put("scope", "ALL_FLOWS");
        globalRequest.put("populationSize", globalResponse.path("samplingDetails").path("populationSize").asLong());
        globalRequest.set("targetClass", globalResponse.get("targetClass"));
        globalRequest.set("targetClassIndex", globalResponse.get("targetClassIndex"));
        globalRequest.put("requestedSampleSize", 2);
        globalRequest.put("samplingStrategy", "ALL");
        globalRequest.putNull("seed");
        globalRequest.put("timeoutMs", 10000);
        var catalog = json.mapper.createArrayNode();
        for (JsonNode item : globalResponse.get("importance")) {
            catalog.add(json.mapper.createObjectNode().put("name", item.get("featureName").asText()).put("unit", "packet"));
        }
        globalRequest.set("featureCatalog", catalog);
        globalRequest.set("provenance", globalResponse.get("provenance"));
        var obs = json.mapper.createArrayNode();
        for (int i = 0; i < 2; i++) {
            obs.add(json.mapper.createObjectNode().put("observationId", "flow-" + i).put("flowIndex", i));
        }
        globalRequest.set("observations", obs);
        ObjectNode inaccuratePopulation = (ObjectNode) globalResponse.deepCopy();
        ((ObjectNode) inaccuratePopulation.get("samplingDetails")).put("populationSize", 3);
        assertThrows(ExplanationFailure.class,
                () -> validator.globalResponse(globalRequest, inaccuratePopulation));

        when(users.resolve(user.getUsername())).thenReturn(Optional.of(user));
        when(source.findAnalysis(analysisId, user.getId())).thenReturn(snapshot);
        when(persistence.find(snapshot, "ALL_FLOWS")).thenReturn(Optional.empty());
        when(admission.run(eq(user.getId()), any())).thenAnswer(inv -> ((Supplier<?>) inv.getArgument(1)).get());
        when(inputs.resolveGlobal(snapshot, "ALL_FLOWS", 150)).thenReturn(globalRequest);
        when(engine.explainGlobal(any())).thenReturn(globalResponse);
        when(persistence.save(eq(snapshot), any(), eq(globalResponse))).thenReturn(globalResponse);

        var service = new GlobalExplanationService(source, users, inputs, admission, engine, validator, persistence);
        try {
            JsonNode out = service.compute(analysisId, "ALL_FLOWS", 150, user);
            assertEquals("MEAN_ABSOLUTE_SHAP", out.path("aggregation").asText());
            verify(engine).explainGlobal(any());
            verify(persistence).save(eq(snapshot), any(), eq(globalResponse));
        } finally {
            service.close();
        }
    }

    @Test
    void returnsNullOnReadOnlyMissWithoutInvokingEngine() throws Exception {
        var snapshot = new AnalysisSnapshot(analysisId, modelId, 2, 2, 1, 1, List.of());
        when(users.resolve(user.getUsername())).thenReturn(Optional.of(user));
        when(source.findAnalysis(analysisId, user.getId())).thenReturn(snapshot);
        when(persistence.find(snapshot, null)).thenReturn(Optional.empty());

        var service = new GlobalExplanationService(source, users, inputs, admission, engine, validator, persistence);
        try {
            assertNull(service.retrieve(analysisId, null, user));
            verifyNoInteractions(inputs, engine, admission);
        } finally {
            service.close();
        }
    }
}
