package com.witness.backend.explanation.service;

import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.annotation.PreDestroy;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.RejectedExecutionException;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

/** One bounded worker, no queue and no transaction held across HTTP. Never persists explanations. */
@Service
@Profile("!init")
public class ExplanationGateway {
    private final PredictionExplanationSource predictions;
    private final AuthenticatedUserResolver users;
    private final ExplanationInputResolver inputs;
    private final ExplanationAdmission admission;
    private final ExplanationEngineClient engine;
    private final ExplanationResponseValidator validator;
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
            new SynchronousQueue<>(), Thread.ofPlatform().daemon().name("explanation-gateway-", 0).factory(),
            new ThreadPoolExecutor.AbortPolicy());

    public ExplanationGateway(PredictionExplanationSource predictions, AuthenticatedUserResolver users,
            ExplanationInputResolver inputs, ExplanationAdmission admission,
            ExplanationEngineClient engine, ExplanationResponseValidator validator) {
        this.predictions = predictions; this.users = users; this.inputs = inputs;
        this.admission = admission; this.engine = engine; this.validator = validator;
    }

    public JsonNode explain(UUID analysisId, String observationId, String method, AuthenticatedUser user) {
        return explain(analysisId, observationId, method, user, System.nanoTime() + TimeUnit.SECONDS.toNanos(15));
    }

    public JsonNode explain(UUID analysisId, String observationId, String method, AuthenticatedUser user, long deadlineNanos) {
        final long boundedDeadline = Math.min(deadlineNanos, System.nanoTime() + TimeUnit.SECONDS.toNanos(15));
        if (boundedDeadline - System.nanoTime() <= 0) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
        if (user == null) throw new ExplanationFailure(AUTHENTICATION_REQUIRED);
        if (analysisId == null || observationId == null || observationId.isBlank()
                || observationId.codePointCount(0, observationId.length()) > 255) throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        if (!"SHAP".equals(method) && !"LIME".equals(method)) throw new ExplanationFailure(UNSUPPORTED_EXPLANATION_METHOD);
        java.util.concurrent.Future<JsonNode> future;
        try {
            future = worker.submit(() -> {
                active(user);
                return admission.run(user.getId(), () -> {
                    var snapshot = predictions.find(analysisId, user.getId(), observationId);
                    var input = inputs.resolve(snapshot, method);
                    long remainingMs = TimeUnit.NANOSECONDS.toMillis(boundedDeadline - System.nanoTime());
                    if (remainingMs <= 2000) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
                    var engineRequest = ((tools.jackson.databind.node.ObjectNode)input.request()).deepCopy();
                    engineRequest.put("timeoutMs", Math.min(10000, remainingMs - 2000));
                    JsonNode result = engine.explain(engineRequest);
                    validator.response(engineRequest, result, input.approvedReferences(), input.targetProbability());
                    active(user);
                    var current = predictions.find(analysisId, user.getId(), observationId);
                    if (!snapshot.equals(current)) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                    var fresh = inputs.resolve(current, method);
                    if (!input.equals(fresh)) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                    return result;
                });
            });
        } catch (RejectedExecutionException e) { throw new ExplanationFailure(EXPLANATION_BUSY); }
        try { return future.get(Math.max(1, boundedDeadline - System.nanoTime()), TimeUnit.NANOSECONDS); }
        catch (TimeoutException e) { throw new ExplanationFailure(EXPLANATION_TIMEOUT); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new ExplanationFailure(EXPLANATION_TIMEOUT); }
        catch (ExecutionException e) {
            if (e.getCause() instanceof ExplanationFailure failure) throw failure;
            if (e.getCause() instanceof PredictionExplanationSource.Failure failure) {
                throw new ExplanationFailure(ExplanationFailure.Code.valueOf(failure.code().name()));
            }
            throw new ExplanationFailure(ENGINE_UNAVAILABLE);
        } finally { future.cancel(true); }
    }

    private void active(AuthenticatedUser user) {
        if (user.getAuthorities().stream().noneMatch(a -> a.getAuthority().equals("ROLE_USER"))) throw new ExplanationFailure(ACCESS_DENIED);
        var current = users.resolve(user.getUsername()).orElseThrow(() -> new ExplanationFailure(ACCOUNT_INACTIVE));
        if (!current.getId().equals(user.getId()) || user.getAccountUpdatedAt() == null
                || !user.getAccountUpdatedAt().equals(current.getAccountUpdatedAt())) throw new ExplanationFailure(AUTHENTICATION_REQUIRED);
        if (current.getAuthorities().stream().noneMatch(a -> a.getAuthority().equals("ROLE_USER"))) throw new ExplanationFailure(ACCESS_DENIED);
    }

    @PreDestroy
    public void close() { worker.shutdownNow(); }
}
