package com.witness.backend.explanation.service;

import static org.junit.jupiter.api.Assertions.*;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

class ExplanationEngineClientTests {
    private final ExplanationJson json = new ExplanationJson();

    @Test void sendsBearerAndPreservesExactContractRequest() throws Exception {
        try (Server server = new Server(200, new String(ExplanationContractTests.fixtureBytes("shap-success"), StandardCharsets.UTF_8), 0)) {
            var client = new ExplanationEngineClient(server.url(), "synthetic-test-token", json);
            try {
                var request = json.parse(ExplanationContractTests.fixtureBytes("internal-request"));
                assertEquals("SHAP", client.explain(request).path("method").asText());
                assertEquals("Bearer synthetic-test-token", server.authorization);
                assertEquals(request, json.parse(server.request));
            } finally { client.close(); }
        }
    }

    @Test void boundsResponsesRejectsRedirectsAndSanitizesBusinessErrors() throws Exception {
        for (var item : java.util.List.of(
                new Case(302, "{}", ExplanationFailure.Code.ENGINE_INVALID_RESPONSE),
                new Case(404, "{}", ExplanationFailure.Code.ENGINE_INVALID_RESPONSE),
                new Case(401, "{}", ExplanationFailure.Code.ENGINE_UNAVAILABLE),
                new Case(200, " ".repeat(ExplanationJson.MAX_BYTES + 1), ExplanationFailure.Code.ENGINE_INVALID_RESPONSE),
                new Case(200, "{\"a\":0,\"a\":1}", ExplanationFailure.Code.ENGINE_INVALID_RESPONSE),
                new Case(422, "{\"detail\":{\"code\":\"MODEL_VERSION_MISMATCH\",\"message\":\"private path\"}}", ExplanationFailure.Code.MODEL_VERSION_MISMATCH),
                new Case(503, "{\"detail\":\"unconfigured private path\"}", ExplanationFailure.Code.ENGINE_UNAVAILABLE),
                new Case(503, "{\"detail\":{\"code\":\"EXPLANATION_UNAVAILABLE\",\"message\":\"private\"}}", ExplanationFailure.Code.EXPLANATION_UNAVAILABLE),
                new Case(503, "{\"detail\":{\"code\":\"ACCESS_DENIED\",\"message\":\"private\"}}", ExplanationFailure.Code.ENGINE_INVALID_RESPONSE))) {
            try (Server server = new Server(item.status(), item.body(), 0)) {
                var client = new ExplanationEngineClient(server.url(), "synthetic-test-token", json);
                try {
                    var failure = assertThrows(ExplanationFailure.class, () -> client.explain(json.mapper.createObjectNode()));
                    assertEquals(item.code(), failure.code()); assertFalse(failure.getMessage().contains("private"));
                } finally { client.close(); }
            }
        }
    }

    @Test void deadlineIncludesSlowResponseBodyAndCancelsStream() throws Exception {
        try (Server server = new Server(200, "{}", 500)) {
            var client = new ExplanationEngineClient(server.url(), "test-token", json, 100);
            try {
                long start = System.nanoTime();
                assertEquals(ExplanationFailure.Code.EXPLANATION_TIMEOUT,
                        assertThrows(ExplanationFailure.class, () -> client.explain(json.mapper.createObjectNode())).code());
                assertTrue(java.time.Duration.ofNanos(System.nanoTime() - start).toMillis() < 1000);
            } finally { client.close(); }
        }
    }

    @Test void missingTokenDoesNotStartRequest() {
        var client = new ExplanationEngineClient("http://127.0.0.1:1", "", json);
        try { assertEquals(ExplanationFailure.Code.ENGINE_UNAVAILABLE,
                assertThrows(ExplanationFailure.class, () -> client.explain(json.mapper.createObjectNode())).code()); }
        finally { client.close(); }
    }

    private record Case(int status, String body, ExplanationFailure.Code code) {}
    private static class Server implements AutoCloseable {
        final HttpServer server;
        final java.util.concurrent.ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
        volatile String authorization;
        volatile byte[] request;
        Server(int status, String body, long delay) throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.setExecutor(executor);
            server.createContext("/internal/explanations", exchange -> {
                authorization = exchange.getRequestHeaders().getFirst("Authorization");
                request = exchange.getRequestBody().readAllBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(status, 0);
                try (var out = exchange.getResponseBody()) {
                    if (delay > 0) { out.write(' '); out.flush(); try { Thread.sleep(delay); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }
                    out.write(bytes);
                } finally { exchange.close(); }
            });
            server.start();
        }
        String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }
        @Override public void close() { server.stop(0); executor.shutdownNow(); }
    }
}
