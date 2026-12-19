package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.sun.net.httpserver.HttpServer;
import com.witness.backend.capture.CaptureLookup;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class EngineAnalysisObservationPreparerTests {
    private static final String TOKEN = "internal-test-token";
    private static final String KEY = "12345678-1234-1234-1234-123456789abc.pcap";
    private static final String SHA = "a".repeat(64);
    private final UUID modelId = UUID.randomUUID();
    private final UUID captureId = UUID.randomUUID();
    private final AnalysisClaim claim = new AnalysisClaim(UUID.randomUUID(), captureId, modelId,
            1, Instant.now().plusSeconds(60));
    private final CaptureLookup captures = mock(CaptureLookup.class);
    private final ValidatedModelLookup models = mock(ValidatedModelLookup.class);

    @Test
    void preparesOnlyAnAvailableCaptureWithMatchingModelAndToken() throws Exception {
        when(models.activeValidatedModelId()).thenReturn(Optional.of(modelId));
        when(models.version(modelId)).thenReturn(Optional.of("approved-v1"));
        when(captures.findForProcessing(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureProcessingMetadata(captureId, true, false, KEY, 100, SHA)));
        try (Server server = new Server("approved-v1", validResponse(), 200)) {
            var preparer = new EngineAnalysisObservationPreparer(captures, models, server.url(), TOKEN, 300);
            assertTrue(preparer.isReady());
            var batch = preparer.prepare(claim);
            assertEquals("approved-v1", batch.modelVersion());
            assertEquals(1, batch.observations().size());
            assertEquals("flow-000000", batch.observations().get(0).observationId());
            assertEquals("Bearer " + TOKEN, server.authorization);
            assertTrue(server.requestBody.contains("\"expectedModelVersion\":\"approved-v1\""));
            assertTrue(server.requestBody.contains("\"expectedSizeBytes\":100"));
            assertTrue(server.requestBody.contains(SHA));
        }
    }

    @Test
    void waitsWhenEngineModelDoesNotMatchActiveDatabaseVersion() throws Exception {
        when(models.activeValidatedModelId()).thenReturn(Optional.of(modelId));
        when(models.version(modelId)).thenReturn(Optional.of("approved-v1"));
        try (Server server = new Server("other-version", validResponse(), 200)) {
            assertFalse(new EngineAnalysisObservationPreparer(captures, models, server.url(), TOKEN, 300).isReady());
        }
    }

    @Test
    void rejectsDeletedCaptureBeforeContactingEngine() throws Exception {
        when(models.version(modelId)).thenReturn(Optional.of("approved-v1"));
        when(captures.findForProcessing(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureProcessingMetadata(captureId, false, true, KEY, 100, SHA)));
        try (Server server = new Server("approved-v1", validResponse(), 200)) {
            var preparer = new EngineAnalysisObservationPreparer(captures, models, server.url(), TOKEN, 300);
            assertEquals(AnalysisEngineException.Code.INVALID_RESPONSE,
                    assertThrows(AnalysisEngineException.class, () -> preparer.prepare(claim)).getCode());
            assertNull(server.requestBody);
        }
    }

    @Test
    void rejectsIncompleteObservationBatch() throws Exception {
        when(models.version(modelId)).thenReturn(Optional.of("approved-v1"));
        when(captures.findForProcessing(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureProcessingMetadata(captureId, true, false, KEY, 100, SHA)));
        try (Server server = new Server("approved-v1", validResponse().replace(
                "\"totalObservations\":1", "\"totalObservations\":2"), 200)) {
            var preparer = new EngineAnalysisObservationPreparer(captures, models, server.url(), TOKEN, 300);
            assertEquals(AnalysisEngineException.Code.INVALID_RESPONSE,
                    assertThrows(AnalysisEngineException.class, () -> preparer.prepare(claim)).getCode());
        }
    }

    private static String validResponse() {
        return """
                {"modelVersion":"approved-v1","totalObservations":1,"observations":[
                {"observationId":"flow-000000","flowIndex":0,"features":{"duration":1.25}}]}
                """;
    }

    private static final class Server implements AutoCloseable {
        private final HttpServer server;
        private volatile String authorization;
        private volatile String requestBody;

        Server(String engineVersion, String observations, int status) throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/internal/analysis-readiness", exchange -> {
                authorization = exchange.getRequestHeaders().getFirst("Authorization");
                respond(exchange, 200,
                        "{\"analysisPipelineReady\":true,\"modelVersion\":\""
                                + engineVersion + "\"}");
            });
            server.createContext("/internal/captures/" + KEY + "/observations", exchange -> {
                authorization = exchange.getRequestHeaders().getFirst("Authorization");
                requestBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                respond(exchange, status, observations);
            });
            server.start();
        }

        private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status, String body)
                throws java.io.IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            try (var output = exchange.getResponseBody()) {
                output.write(bytes);
            }
        }

        String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }

        @Override
        public void close() { server.stop(0); }
    }
}
