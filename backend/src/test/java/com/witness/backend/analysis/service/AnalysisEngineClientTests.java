package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AnalysisEngineClientTests {
    private final AnalysisResultService.PreparedBatch batch = new AnalysisResultService.PreparedBatch(
            "model-1", List.of(new AnalysisResultService.Observation("obs-1", 0, Map.of("duration", 1.0))));

    @Test
    void acceptsCompleteMatchingResponseAndSendsInternalToken() throws Exception {
        try (Server server = new Server(200, validResponse())) {
            var response = new AnalysisEngineClient(server.url(), "secret").classify(batch);
            assertEquals(1, response.totalObservations());
            assertEquals("BENIGN", response.predictions().get(0).predictedClass());
            assertEquals(0.0, response.predictions().get(0).confidence());
            assertEquals("Bearer secret", server.authorization);
            assertTrue(server.requestBody.contains("\"expectedModelVersion\":\"model-1\""));
        }
    }

    @Test
    void rejectsMismatchedModelAndIncompletePredictions() throws Exception {
        try (Server server = new Server(200, validResponse().replace("model-1", "other-model"))) {
            assertEquals(AnalysisEngineException.Code.INVALID_RESPONSE,
                    assertThrows(AnalysisEngineException.class,
                            () -> new AnalysisEngineClient(server.url(), "secret").classify(batch)).getCode());
        }
        try (Server server = new Server(200, validResponse().replace("\"complete\":true", "\"complete\":false"))) {
            assertEquals(AnalysisEngineException.Code.INVALID_RESPONSE,
                    assertThrows(AnalysisEngineException.class,
                            () -> new AnalysisEngineClient(server.url(), "secret").classify(batch)).getCode());
        }
        try (Server server = new Server(200, validResponse().replace(
                "\"maliciousProbability\":0.1", "\"ignored\":0"))) {
            assertEquals(AnalysisEngineException.Code.INVALID_RESPONSE,
                    assertThrows(AnalysisEngineException.class,
                            () -> new AnalysisEngineClient(server.url(), "secret").classify(batch)).getCode());
        }
    }

    @Test
    void translatesCommunicationAndAuthenticationFailures() throws Exception {
        try (Server server = new Server(503, "{}")) {
            assertEquals(AnalysisEngineException.Code.UNAVAILABLE,
                    assertThrows(AnalysisEngineException.class,
                            () -> new AnalysisEngineClient(server.url(), "secret").classify(batch)).getCode());
        }
        try (Server server = new Server(401, "{}")) {
            assertEquals(AnalysisEngineException.Code.AUTHENTICATION,
                    assertThrows(AnalysisEngineException.class,
                            () -> new AnalysisEngineClient(server.url(), "secret").classify(batch)).getCode());
        }
        try (Server server = new Server(422, "{}")) {
            assertEquals(AnalysisEngineException.Code.INVALID_RESPONSE,
                    assertThrows(AnalysisEngineException.class,
                            () -> new AnalysisEngineClient(server.url(), "secret").classify(batch)).getCode());
        }
        assertEquals(AnalysisEngineException.Code.AUTHENTICATION,
                assertThrows(AnalysisEngineException.class,
                        () -> new AnalysisEngineClient("http://localhost:1", "").classify(batch)).getCode());
    }

    private static String validResponse() {
        return """
                {"modelVersion":"model-1","totalObservations":1,"normalCount":1,
                "suspiciousCount":0,"complete":true,"predictions":[{"observationId":"obs-1",
                "flowIndex":0,"classification":"normal","canonicalLabel":"BENIGN",
                "predictedClass":"BENIGN","confidence":0.0,"maliciousProbability":0.1}]}
                """;
    }

    private static final class Server implements AutoCloseable {
        private final HttpServer server;
        private volatile String authorization;
        private volatile String requestBody;

        Server(int status, String body) throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/internal/predictions/classify", exchange -> {
                authorization = exchange.getRequestHeaders().getFirst("Authorization");
                requestBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, bytes.length);
                try (var output = exchange.getResponseBody()) {
                    output.write(bytes);
                }
            });
            server.start();
        }

        String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }

        @Override
        public void close() { server.stop(0); }
    }
}
