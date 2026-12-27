package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.sun.net.httpserver.HttpServer;
import com.witness.backend.analysis.model.AnalysisArtifact;
import com.witness.backend.analysis.model.ArtifactKind;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.AnalysisArtifactRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;
import org.springframework.web.client.RestClientResponseException;

class FeaturesArtifactRetentionServiceTests {
    private static final String MODEL_VERSION = "approved-model-v1";
    private static final String INTERNAL_TOKEN = "test-internal-token";

    private final FlowPredictionRepository predictions = mock(FlowPredictionRepository.class);
    private final AnalysisArtifactRepository artifacts = mock(AnalysisArtifactRepository.class);
    private final UUID analysisId = UUID.randomUUID();
    private final UUID modelVersionId = UUID.randomUUID();
    private final AnalysisClaim claim = new AnalysisClaim(
            analysisId, UUID.randomUUID(), modelVersionId, 1, Instant.now().plusSeconds(60));
    private final AnalysisResultService.PreparedBatch batch = new AnalysisResultService.PreparedBatch(
            MODEL_VERSION,
            List.of(new AnalysisResultService.Observation(
                    "flow-000001", 0, Map.of("duration", 1.25))));
    private final AnalysisEngineClient.ClassificationResponse classification = new AnalysisEngineClient.ClassificationResponse(
            MODEL_VERSION,
            1,
            0,
            1,
            true,
            List.of(new AnalysisEngineClient.Prediction(
                    "flow-000001", 0L, "suspicious", "MALICIOUS", "ATTACK", 0.9, 0.9,
                    null, null, null, null, null, null)));

    @Test
    void sendsAuthenticatedRetentionRequestAndPersistsReturnedMetadata() throws IOException {
        AtomicReference<String> authorization = new AtomicReference<>();
        AtomicReference<String> requestBody = new AtomicReference<>();
        HttpServer server = stubEngine(200,
                "{\"retained\":true,\"storageKey\":\"" + analysisId
                        + "/features.json\",\"sizeBytes\":12,\"sha256\":\"" + "a".repeat(64)
                        + "\",\"reason\":null}",
                authorization, requestBody);
        try {
            preparePredictionRows();
            when(artifacts.findAllByAnalysisIdAndDeletedAtIsNullOrderByCreatedAtDesc(analysisId))
                    .thenReturn(List.of());

            retentionService(server).retain(claim, batch, classification);

            assertEquals("Bearer " + INTERNAL_TOKEN, authorization.get());
            assertTrue(requestBody.get().contains("\"analysisId\":\"" + analysisId + "\""));
            assertTrue(requestBody.get().contains("\"modelVersionId\":\"" + modelVersionId + "\""));
            assertTrue(requestBody.get().contains("\"predictionId\":\"42\""));
            assertTrue(requestBody.get().contains("\"canonicalLabel\":\"MALICIOUS\""));
            assertTrue(requestBody.get().contains("\"features\":{\"duration\":1.25}"));

            var saved = org.mockito.ArgumentCaptor.forClass(AnalysisArtifact.class);
            verify(artifacts).saveAndFlush(saved.capture());
            assertEquals(analysisId, saved.getValue().getAnalysisId());
            assertEquals(ArtifactKind.FEATURES, saved.getValue().getKind());
            assertEquals(analysisId + "/features.json", saved.getValue().getStorageKey());
            assertEquals(12, saved.getValue().getSizeBytes());
            assertEquals("a".repeat(64), saved.getValue().getSha256());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void doesNotPersistWhenEngineReportsFeaturesWereNotRetained() throws IOException {
        HttpServer server = stubEngine(200,
                "{\"retained\":false,\"storageKey\":null,\"sizeBytes\":null,\"sha256\":null,"
                        + "\"reason\":\"XAI_UNCONFIGURED\"}",
                new AtomicReference<>(), new AtomicReference<>());
        try {
            preparePredictionRows();

            retentionService(server).retain(claim, batch, classification);

            verifyNoInteractions(artifacts);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rejectsRetentionMetadataThatDoesNotMatchTheExpectedArtifact() throws IOException {
        preparePredictionRows();
        for (String metadata : List.of(
                "\"storageKey\":\"other-analysis/features.json\",\"sizeBytes\":12,\"sha256\":\"" + "a".repeat(64) + "\"",
                "\"storageKey\":\"" + analysisId + "/features.json\",\"sizeBytes\":16777217,\"sha256\":\"" + "a".repeat(64) + "\"",
                "\"storageKey\":\"" + analysisId + "/features.json\",\"sizeBytes\":12,\"sha256\":\"invalid\"")) {
            HttpServer server = stubEngine(200,
                    "{\"retained\":true," + metadata + ",\"reason\":null}",
                    new AtomicReference<>(), new AtomicReference<>());
            try {
                retentionService(server).retain(claim, batch, classification);

                verifyNoInteractions(artifacts);
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void propagatesNonSuccessEngineStatusForCompletionHookToIsolate() throws IOException {
        HttpServer server = stubEngine(503,
                "{\"detail\":{\"code\":\"ENGINE_UNAVAILABLE\",\"message\":\"unavailable\"}}",
                new AtomicReference<>(), new AtomicReference<>());
        try {
            preparePredictionRows();

            assertThrows(RestClientResponseException.class,
                    () -> retentionService(server).retain(claim, batch, classification));
            verifyNoInteractions(artifacts);
        } finally {
            server.stop(0);
        }
    }

    private void preparePredictionRows() {
        FlowPrediction prediction = mock(FlowPrediction.class);
        when(prediction.getFlowIndex()).thenReturn(0L);
        when(prediction.getId()).thenReturn(42L);
        when(predictions.findAllByAnalysisIdOrderByFlowIndex(eq(analysisId), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(prediction)));
    }

    private FeaturesArtifactRetentionService retentionService(HttpServer server) {
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        return new FeaturesArtifactRetentionService(
                predictions, artifacts, new NoOpTransactionManager(), baseUrl, INTERNAL_TOKEN, 5);
    }

    private static HttpServer stubEngine(
            int status, String response, AtomicReference<String> authorization, AtomicReference<String> requestBody)
            throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/explanations/features-artifact", exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            requestBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = response.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static final class NoOpTransactionManager extends AbstractPlatformTransactionManager {
        @Override
        protected Object doGetTransaction() {
            return new Object();
        }

        @Override
        protected void doBegin(Object transaction, TransactionDefinition definition) {}

        @Override
        protected void doCommit(DefaultTransactionStatus status) {}

        @Override
        protected void doRollback(DefaultTransactionStatus status) {}
    }
}
