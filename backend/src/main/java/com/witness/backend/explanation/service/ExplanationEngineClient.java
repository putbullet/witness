package com.witness.backend.explanation.service;

import jakarta.annotation.PreDestroy;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

/** Separate explanation transport: no redirects/retries, bounded streaming body and wall-clock deadline. */
@Component
public class ExplanationEngineClient {
    private final HttpClient client;
    private final URI endpoint;
    private final URI globalEndpoint;
    private final String token;
    private final ExplanationJson json;
    private final long timeoutMs;

    @org.springframework.beans.factory.annotation.Autowired
    public ExplanationEngineClient(@Value("${witness.engine.base-url:http://localhost:8000}") String baseUrl,
            @Value("${witness.engine.internal-token:}") String token, ExplanationJson json) {
        this(baseUrl, token, json, 12000);
    }

    ExplanationEngineClient(String baseUrl, String token, ExplanationJson json, long timeoutMs) {
        this.endpoint = URI.create(baseUrl).resolve("/internal/explanations");
        this.globalEndpoint = URI.create(baseUrl).resolve("/internal/explanations/global");
        if (!List.of("http", "https").contains(endpoint.getScheme()) || endpoint.getHost() == null
                || endpoint.getUserInfo() != null || timeoutMs < 1 || timeoutMs > 12000) throw new IllegalArgumentException("Invalid explanation transport configuration");
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        this.token = token; this.json = json; this.timeoutMs = timeoutMs;
    }

    public JsonNode explain(JsonNode input) {
        return postExplanation(endpoint, input);
    }

    public JsonNode explainGlobal(JsonNode input) {
        return postExplanation(globalEndpoint, input);
    }

    private JsonNode postExplanation(URI targetEndpoint, JsonNode input) {
        if (token.isBlank()) throw new ExplanationFailure(ENGINE_UNAVAILABLE);
        byte[] body = json.bytes(input);
        if (body.length > ExplanationJson.MAX_BYTES) throw new ExplanationFailure(EXPLANATION_LIMIT_EXCEEDED);
        var request = HttpRequest.newBuilder(targetEndpoint).timeout(Duration.ofMillis(timeoutMs))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .header("Accept", "application/json").header("Accept-Encoding", "identity")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        LimitedBody subscriber = new LimitedBody();
        var future = client.sendAsync(request, info -> subscriber);
        try {
            HttpResponse<byte[]> response = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            if (response.statusCode() == 401 || response.statusCode() == 403) throw new ExplanationFailure(ENGINE_UNAVAILABLE);
            if (!response.headers().firstValue("Content-Type").orElse("").split(";", 2)[0].trim().equalsIgnoreCase("application/json")
                    || !response.headers().firstValue("Content-Encoding").orElse("identity").equalsIgnoreCase("identity")) throw new ExplanationFailure(ENGINE_INVALID_RESPONSE);
            JsonNode value;
            try { value = json.parse(response.body()); }
            catch (RuntimeException e) { throw new ExplanationFailure(ENGINE_INVALID_RESPONSE); }
            if (response.statusCode() == 200) return value;
            if (response.statusCode() == 503 && value.path("detail").isString()) {
                json.require("InternalAuthenticationError", value, ENGINE_INVALID_RESPONSE);
                throw new ExplanationFailure(ENGINE_UNAVAILABLE);
            }
            json.require("InternalError", value, ENGINE_INVALID_RESPONSE);
            ExplanationFailure.Code code;
            try { code = ExplanationFailure.Code.valueOf(value.path("detail").path("code").asText()); }
            catch (IllegalArgumentException e) { throw new ExplanationFailure(ENGINE_INVALID_RESPONSE); }
            int expected = switch (code) {
                case MODEL_VERSION_MISMATCH, FEATURE_SCHEMA_INCOMPATIBLE -> 422;
                case FEATURES_UNAVAILABLE -> 409;
                case HISTORICAL_MODEL_UNAVAILABLE, ENGINE_UNAVAILABLE, EXPLANATION_UNAVAILABLE -> 503;
                case EXPLANATION_TIMEOUT -> 504;
                case EXPLANATION_BUSY -> 429;
                case EXPLANATION_LIMIT_EXCEEDED -> 413;
                case ENGINE_INVALID_RESPONSE -> 500;
                default -> -1;
            };
            if (response.statusCode() != expected) throw new ExplanationFailure(ENGINE_INVALID_RESPONSE);
            throw new ExplanationFailure(code);
        } catch (TimeoutException e) { throw new ExplanationFailure(EXPLANATION_TIMEOUT); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new ExplanationFailure(EXPLANATION_TIMEOUT); }
        catch (ExecutionException e) {
            if (e.getCause() instanceof ExplanationFailure failure) throw failure;
            if (e.getCause() instanceof java.net.http.HttpTimeoutException) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
            throw new ExplanationFailure(ENGINE_UNAVAILABLE);
        } finally { subscriber.cancel(); future.cancel(true); }
    }

    @PreDestroy
    public void close() { client.shutdownNow(); }

    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private volatile Flow.Subscription subscription;
        private volatile boolean cancelled;
        @Override public CompletionStage<byte[]> getBody() { return result; }
        @Override public void onSubscribe(Flow.Subscription s) { subscription = s; if (cancelled) s.cancel(); else s.request(1); }
        @Override public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                if (buffer.remaining() > ExplanationJson.MAX_BYTES - bytes.size()) {
                    cancel(); result.completeExceptionally(new ExplanationFailure(ENGINE_INVALID_RESPONSE)); return;
                }
                byte[] chunk = new byte[buffer.remaining()]; buffer.get(chunk); bytes.writeBytes(chunk);
            }
            if (!cancelled) subscription.request(1);
        }
        @Override public void onError(Throwable e) { result.completeExceptionally(e); }
        @Override public void onComplete() { result.complete(bytes.toByteArray()); }
        void cancel() { cancelled = true; if (subscription != null) subscription.cancel(); }
    }
}
