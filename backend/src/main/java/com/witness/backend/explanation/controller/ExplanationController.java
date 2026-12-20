package com.witness.backend.explanation.controller;

import com.witness.backend.explanation.service.ExplanationFailure;
import com.witness.backend.explanation.service.ExplanationGateway;
import com.witness.backend.explanation.service.ExplanationJson;
import com.witness.backend.identity.AuthenticatedUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.parameters.RequestBody;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.annotation.PreDestroy;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ReadListener;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.security.core.context.SecurityContext;
import jakarta.validation.Validator;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.io.IOException;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

@RestController
@Profile("!init")
public class ExplanationController {
    private final ExplanationGateway gateway;
    private final ExplanationJson json;
    private final Validator validator;
    public ExplanationController(ExplanationGateway gateway, ExplanationJson json, Validator validator) {
        this.gateway = gateway; this.json = json; this.validator = validator;
        timer.setRemoveOnCancelPolicy(true);
    }

    @Schema(additionalProperties = Schema.AdditionalPropertiesValue.FALSE)
    public record Request(@NotBlank @Schema(maxLength = 255) String observationId,
            @NotBlank @Size(max = 4) @Schema(allowableValues = {"SHAP", "LIME"}) String method) {}

    @Operation(operationId = "requestObservationExplanation", summary = "Explain one owned completed prediction",
            description = "Returns the validated saved WIT-58 v1 explanation first. On a miss, validates retained historical inputs, calculates and atomically saves the complete response. Shared schemas: docs/api/xai/v1/schemas.json.",
            requestBody = @RequestBody(required = true,
                    content = @Content(mediaType = "application/json", schema = @Schema(implementation = Request.class))))
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Validated SHAP RAW or LIME probability explanation (WIT-58 v1)"),
            @ApiResponse(responseCode = "400", description = "Invalid request or method"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "USER role and CSRF required"),
            @ApiResponse(responseCode = "404", description = "Analysis or observation not found"),
            @ApiResponse(responseCode = "409", description = "Incomplete results or incompatible/unavailable historical inputs"),
            @ApiResponse(responseCode = "413", description = "Request or features exceed limits"),
            @ApiResponse(responseCode = "429", description = "Capacity exhausted"),
            @ApiResponse(responseCode = "502", description = "Invalid engine response"),
            @ApiResponse(responseCode = "503", description = "Engine, historical model or explanation unavailable"),
            @ApiResponse(responseCode = "504", description = "Processing deadline exceeded")})
    @PostMapping(value = "/api/analyses/{analysisId}/explanations", produces = "application/json")
    public void explain(@PathVariable String analysisId, HttpServletRequest http,
            HttpServletResponse response,
            @AuthenticationPrincipal AuthenticatedUser user) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        if (http.getContentType() == null || !http.getContentType().split(";", 2)[0].trim().equalsIgnoreCase("application/json")) {
            throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        }
        if (http.getContentLengthLong() > 2048) throw new ExplanationFailure(EXPLANATION_LIMIT_EXCEEDED);
        if (http.getQueryString() != null || http.getHeader("Content-Encoding") != null
                && !http.getHeader("Content-Encoding").equalsIgnoreCase("identity")) throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        UUID id;
        try {
            id = UUID.fromString(analysisId);
            if (!id.toString().equalsIgnoreCase(analysisId)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException e) { throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST); }
        var exchange = start(http, response, id, user, deadline);
        try { http.getInputStream().setReadListener(exchange); }
        catch (RuntimeException e) { exchange.fail(ENGINE_UNAVAILABLE); }
    }

    private AsyncExchange start(HttpServletRequest http, HttpServletResponse response, UUID id,
            AuthenticatedUser user, long deadline) {
        if (!bodySlot.tryAcquire()) throw new ExplanationFailure(EXPLANATION_BUSY);
        AsyncContext async;
        try { async = http.startAsync(); }
        catch (RuntimeException e) { bodySlot.release(); throw e; }
        var exchange = new AsyncExchange(async, http, response, id, user, deadline);
        async.setTimeout(15000);
        async.addListener(exchange);
        exchange.timeout = timer.schedule(exchange::expire,
                Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        return exchange;
    }

    private final Semaphore bodySlot = new Semaphore(1);

    @Operation(operationId = "retrieveObservationExplanation", summary = "Retrieve a saved explanation without calculation",
            description = "Owned completed prediction and active USER session required. Returns the original validated WIT-58 response, independently of active model files. Never invokes the engine.")
    @ApiResponses({@ApiResponse(responseCode = "200", description = "Validated saved WIT-58 explanation"),
            @ApiResponse(responseCode = "204", description = "No saved explanation for this method"),
            @ApiResponse(responseCode = "409", description = "Incomplete or incompatible saved explanation"),
            @ApiResponse(responseCode = "503", description = "Explanation storage unavailable")})
    @GetMapping(value = "/api/analyses/{analysisId}/explanations", produces = "application/json")
    public void retrieve(@PathVariable String analysisId, @RequestParam String observationId,
            @RequestParam String method, HttpServletRequest http, HttpServletResponse response,
            @AuthenticationPrincipal AuthenticatedUser user) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        UUID id;
        try {
            id = UUID.fromString(analysisId);
            if (!id.toString().equalsIgnoreCase(analysisId)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException e) { throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST); }
        if (!http.getParameterMap().keySet().equals(java.util.Set.of("observationId", "method"))
                || http.getParameterValues("observationId").length != 1 || http.getParameterValues("method").length != 1)
            throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        var exchange = start(http, response, id, user, deadline);
        exchange.run(() -> gateway.retrieve(id, observationId, method, user));
    }
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1,
            Thread.ofPlatform().daemon().name("explanation-deadline-", 0).factory());
    @PreDestroy public void close() { timer.shutdownNow(); }

    /** Servlet nonblocking reads keep slow clients out of worker threads and share the processing deadline. */
    private final class AsyncExchange implements ReadListener, AsyncListener {
        private final AsyncContext async;
        private final HttpServletRequest http;
        private final HttpServletResponse response;
        private final UUID id;
        private final AuthenticatedUser user;
        private final long deadline;
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final AtomicBoolean finished = new AtomicBoolean();
        private Thread runner;
        private boolean interrupted;
        private final AtomicBoolean completed = new AtomicBoolean();
        private volatile ScheduledFuture<?> timeout;
        private final AtomicBoolean released = new AtomicBoolean();

        AsyncExchange(AsyncContext async, HttpServletRequest http,
                HttpServletResponse response, UUID id, AuthenticatedUser user, long deadline) {
            this.async = async; this.http = http; this.response = response;
            this.id = id; this.user = user; this.deadline = deadline;
        }
        @Override public void onDataAvailable() throws IOException {
            if (finished.get()) return;
            var stream = http.getInputStream();
            byte[] chunk = new byte[2049];
            while (!finished.get() && stream.isReady() && !stream.isFinished()) {
                int n = stream.read(chunk, 0, Math.min(chunk.length, 2049 - bytes.size()));
                if (n < 0) break;
                bytes.write(chunk, 0, n);
                if (bytes.size() > 2048) { fail(EXPLANATION_LIMIT_EXCEEDED); return; }
            }
        }
        @Override public void onAllDataRead() {
            run(() -> {
                Request request = parse(bytes.toByteArray());
                return gateway.explain(id, request.observationId(), request.method(), user, deadline);
            });
        }
        private void run(java.util.function.Supplier<JsonNode> operation) {
            if (finished.get()) return;
            async.start(() -> {
                synchronized (this) { runner = Thread.currentThread(); }
                try {
                    if (finished.get() || deadline - System.nanoTime() <= 0) { fail(EXPLANATION_TIMEOUT); return; }
                    JsonNode result = operation.get();
                    if (finished.get()) return;
                    var session = http.getSession(false);
                    if (session == null || !(session.getAttribute("SPRING_SECURITY_CONTEXT")
                            instanceof SecurityContext context)
                            || context.getAuthentication() == null || !context.getAuthentication().isAuthenticated()
                            || !(context.getAuthentication().getPrincipal() instanceof AuthenticatedUser current)
                            || !current.getId().equals(user.getId())
                            || !Objects.equals(current.getAccountUpdatedAt(), user.getAccountUpdatedAt())) {
                        fail(AUTHENTICATION_REQUIRED); return;
                    }
                    finish(result == null ? 204 : 200, result);
                } catch (ExplanationFailure e) { fail(e.code()); }
                catch (RuntimeException e) { fail(ENGINE_UNAVAILABLE); }
                finally {
                    synchronized (this) {
                        runner = null;
                        if (interrupted) { Thread.interrupted(); interrupted = false; }
                    }
                }
            });
        }
        @Override public void onError(Throwable error) { interrupt(); fail(ENGINE_UNAVAILABLE); }
        @Override public void onTimeout(AsyncEvent event) { expire(); }
        @Override public void onError(AsyncEvent event) { onError(event.getThrowable()); }
        @Override public synchronized void onComplete(AsyncEvent event) { completed.set(true); release(); }
        private void release() {
            if (timeout != null) timeout.cancel(false);
            if (released.compareAndSet(false, true)) bodySlot.release();
        }
        @Override public void onStartAsync(AsyncEvent event) { }
        private synchronized void interrupt() {
            if (runner != null) { interrupted = true; runner.interrupt(); }
        }
        private synchronized void expire() {
            interrupt();
            if (finished.get()) { complete(); return; }
            fail(EXPLANATION_TIMEOUT);
            // A nonreading peer must not retain the body slot after its error response deadline.
            if (!completed.get()) timeout = timer.schedule(this::complete, 100, TimeUnit.MILLISECONDS);
        }
        private synchronized void complete() {
            if (!completed.compareAndSet(false, true)) return;
            release();
            try { async.complete(); } catch (IllegalStateException ignored) { /* Already disconnected/completed. */ }
        }
        private void fail(ExplanationFailure.Code code) {
            finish(code.status, json.mapper.valueToTree(Map.of("code", code.name(), "message", code.message)));
        }
        private synchronized void finish(int status, JsonNode value) {
            if (!finished.compareAndSet(false, true) || completed.get()) return;
            try {
                if (status == 504 || status == 413) response.setHeader("Connection", "close");
                response.setStatus(status); response.setHeader("Cache-Control", "no-store");
                response.setContentType("application/json"); response.setCharacterEncoding("UTF-8");
                byte[] payload = status == 204 ? new byte[0] : json.bytes(value);
                response.setContentLength(payload.length);
                var output = response.getOutputStream();
                output.setWriteListener(new WriteListener() {
                    private int offset;
                    @Override public void onWritePossible() {
                        synchronized (AsyncExchange.this) {
                            if (completed.get()) return;
                            try {
                                while (offset < payload.length && output.isReady()) {
                                    int count = Math.min(8192, payload.length - offset);
                                    output.write(payload, offset, count); offset += count;
                                }
                                if (offset == payload.length) complete();
                            } catch (IOException | IllegalStateException ignored) { interrupt(); complete(); }
                        }
                    }
                    @Override public void onError(Throwable error) { interrupt(); complete(); }
                });
            } catch (IOException | IllegalStateException ignored) { complete(); }
        }
    }

    private Request parse(byte[] body) {
        try {
            JsonNode data = json.parse(body);
            if (data != null && data.path("method").isString()
                    && !data.get("method").asText().equals("SHAP") && !data.get("method").asText().equals("LIME")) throw new ExplanationFailure(UNSUPPORTED_EXPLANATION_METHOD);
            json.require("PublicRequest", data, INVALID_EXPLANATION_REQUEST);
            Request request = json.mapper.treeToValue(data, Request.class);
            if (!validator.validate(request).isEmpty()) throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
            return request;
        } catch (ExplanationFailure e) { throw e; }
        catch (RuntimeException e) { throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST); }
    }
}
