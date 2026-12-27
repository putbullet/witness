package com.witness.backend.modelregistry.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.witness.backend.modelregistry.dto.ModelInfoResponse;
import com.witness.backend.modelregistry.dto.ModelInfoResponse.ConsistencyStatus;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.net.SocketTimeoutException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

class ModelInfoServiceTests {

    private static final Instant NOW = Instant.parse("2026-12-27T16:00:00Z");

    private final ModelVersionRepository modelVersions = mock(ModelVersionRepository.class);
    private final ModelEvaluationRepository modelEvaluations = mock(ModelEvaluationRepository.class);
    private final RestClient.Builder clientBuilder = RestClient.builder().baseUrl("http://engine.internal:8000");
    private final MockRestServiceServer engineServer = MockRestServiceServer.bindTo(clientBuilder).build();
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    @Test
    void reportsConsistentWhenDbEngineAndExpectedVersionsMatch() {
        ModelVersion active = sampleVersion("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0", true);
        UUID activeId = active.getId();
        ModelEvaluation eval = mock(ModelEvaluation.class);
        when(eval.getEvaluatedAt()).thenReturn(NOW.minusSeconds(300));
        when(modelVersions.findByActiveTrue()).thenReturn(Optional.of(active));
        when(modelVersions.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(active));
        when(modelEvaluations.findAllByModelVersionIdOrderByEvaluatedAtDesc(activeId))
                .thenReturn(List.of(eval));
        when(modelEvaluations.countGroupedByModelVersion())
                .thenReturn(List.<Object[]>of(new Object[]{activeId, 1L}));

        engineServer.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withSuccess("""
                        {
                          "status": "ok",
                          "service": "witness-ml-engine",
                          "model_ready": true,
                          "model_version": "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
                          "analysis_pipeline_ready": true
                        }
                        """, MediaType.APPLICATION_JSON));

        ModelInfoService service = new ModelInfoService(
                modelVersions,
                modelEvaluations,
                objectMapper,
                clientBuilder.build(),
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
                clock);

        ModelInfoResponse response = service.getCurrentModelInfo();

        assertThat(response.consistencyStatus()).isEqualTo(ConsistencyStatus.CONSISTENT);
        assertThat(response.activeModel()).isNotNull();
        assertThat(response.activeModel().version()).isEqualTo("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0");
        assertThat(response.activeModel().featureCount()).isEqualTo(3);
        assertThat(response.activeModel().featureNames()).containsExactly("Flow Duration", "Total Fwd Packet", "is_tcp");
        assertThat(response.activeModel().evaluationCount()).isEqualTo(1);
        assertThat(response.engineStatus().reachable()).isTrue();
        assertThat(response.engineStatus().modelReady()).isTrue();
        assertThat(response.engineStatus().modelVersion()).isEqualTo("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0");
        assertThat(response.registeredVersions()).hasSize(1);
        engineServer.verify();
    }

    @Test
    void reportsVersionMismatchWhenEngineRunsDifferentVersion() {
        ModelVersion active = sampleVersion("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0", true);
        when(modelVersions.findByActiveTrue()).thenReturn(Optional.of(active));
        when(modelVersions.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(active));
        when(modelEvaluations.findAllByModelVersionIdOrderByEvaluatedAtDesc(active.getId())).thenReturn(List.of());

        engineServer.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withSuccess("""
                        {
                          "status": "ok",
                          "service": "witness-ml-engine",
                          "model_ready": true,
                          "model_version": "WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0",
                          "analysis_pipeline_ready": true
                        }
                        """, MediaType.APPLICATION_JSON));

        ModelInfoService service = new ModelInfoService(
                modelVersions, modelEvaluations, objectMapper, clientBuilder.build(), "", clock);

        ModelInfoResponse response = service.getCurrentModelInfo();

        assertThat(response.consistencyStatus()).isEqualTo(ConsistencyStatus.VERSION_MISMATCH);
        assertThat(response.expectedModelVersion()).isNull();
        assertThat(response.engineStatus().modelVersion()).isEqualTo("WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0");
        engineServer.verify();
    }

    @Test
    void parses503HealthBodyAndReportsModelNotLoaded() {
        ModelVersion active = sampleVersion("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0", true);
        when(modelVersions.findByActiveTrue()).thenReturn(Optional.of(active));
        when(modelVersions.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(active));
        when(modelEvaluations.findAllByModelVersionIdOrderByEvaluatedAtDesc(active.getId())).thenReturn(List.of());

        engineServer.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("""
                                {
                                  "status": "unhealthy",
                                  "service": "witness-ml-engine",
                                  "model_ready": false,
                                  "model_version": null,
                                  "analysis_pipeline_ready": false
                                }
                                """));

        ModelInfoService service = new ModelInfoService(
                modelVersions, modelEvaluations, objectMapper, clientBuilder.build(), null, clock);

        ModelInfoResponse response = service.getCurrentModelInfo();

        assertThat(response.consistencyStatus()).isEqualTo(ConsistencyStatus.MODEL_NOT_LOADED);
        assertThat(response.engineStatus().reachable()).isTrue();
        assertThat(response.engineStatus().modelReady()).isFalse();
        assertThat(response.engineStatus().modelVersion()).isNull();
        engineServer.verify();
    }

    @Test
    void reportsEngineUnavailableWithoutLeakingInternalAddresses() {
        ModelVersion active = sampleVersion("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0", true);
        when(modelVersions.findByActiveTrue()).thenReturn(Optional.of(active));
        when(modelVersions.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(active));
        when(modelEvaluations.findAllByModelVersionIdOrderByEvaluatedAtDesc(active.getId())).thenReturn(List.of());

        engineServer.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withException(new SocketTimeoutException("http://engine.internal:8000 timed out")));

        ModelInfoService service = new ModelInfoService(
                modelVersions, modelEvaluations, objectMapper, clientBuilder.build(), null, clock);

        ModelInfoResponse response = service.getCurrentModelInfo();

        assertThat(response.consistencyStatus()).isEqualTo(ConsistencyStatus.ENGINE_UNAVAILABLE);
        assertThat(response.engineStatus().reachable()).isFalse();
        assertThat(response.engineStatus().detail()).doesNotContain("engine.internal");
        engineServer.verify();
    }

    @Test
    void reportsNoActiveModelWhenDatabaseHasNone() {
        when(modelVersions.findByActiveTrue()).thenReturn(Optional.empty());
        when(modelVersions.findAllByOrderByCreatedAtDesc()).thenReturn(List.of());

        engineServer.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("""
                                {"status": "unhealthy", "model_ready": false, "model_version": null, "analysis_pipeline_ready": false}
                                """));

        ModelInfoService service = new ModelInfoService(
                modelVersions, modelEvaluations, objectMapper, clientBuilder.build(), null, clock);

        ModelInfoResponse response = service.getCurrentModelInfo();

        assertThat(response.consistencyStatus()).isEqualTo(ConsistencyStatus.NO_ACTIVE_MODEL);
        assertThat(response.activeModel()).isNull();
        engineServer.verify();
    }

    private static ModelVersion sampleVersion(String version, boolean active) {
        ModelVersion entity = mock(ModelVersion.class);
        when(entity.getId()).thenReturn(UUID.fromString("1b1ba02e-a508-5a93-a034-035c9e9e0956"));
        when(entity.getVersion()).thenReturn(version);
        when(entity.getAlgorithm()).thenReturn("CATBOOST");
        when(entity.getArtifactKey()).thenReturn(version + "/" + version + ".cbm");
        when(entity.getArtifactSha256()).thenReturn("12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221");
        when(entity.getExtractorName()).thenReturn("cicflowmeter");
        when(entity.getExtractorVersion()).thenReturn("0.5.0");
        when(entity.getExtractorConfig()).thenReturn(Map.of("profile", "witness_v1_2"));
        when(entity.getFeatureSchema()).thenReturn(Map.of("fields", List.of("Flow Duration", "Total Fwd Packet", "is_tcp")));
        when(entity.getPreprocessingVersion()).thenReturn("median-imputer-v1");
        when(entity.getPreprocessingSha256()).thenReturn("29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a");
        when(entity.getTrainingDataset()).thenReturn("WITNESS Multi-Source Disjoint PCAP Corpus");
        when(entity.getTrainingDatasetVersion()).thenReturn("1.2.0");
        when(entity.getDecisionThreshold()).thenReturn(0.54);
        when(entity.isActive()).thenReturn(active);
        when(entity.getCreatedAt()).thenReturn(NOW.minusSeconds(3600));
        return entity;
    }
}
