package com.witness.backend.explanation.service;

import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.annotation.PreDestroy;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.RejectedExecutionException;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

/** One admitted request at a time, with no database transaction held across HTTP. */
@Service
@Profile("!init")
public class ExplanationGateway {
    private final PredictionExplanationSource predictions;
    private final AuthenticatedUserResolver users;
    private final ExplanationInputResolver inputs;
    private final ExplanationAdmission admission;
    private final ExplanationEngineClient engine;
    private final ExplanationResponseValidator validator;
    private final ExplanationPersistence persistence;
    private final Semaphore workerSlot = new Semaphore(1);
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(1), Thread.ofPlatform().daemon().name("explanation-gateway-", 0).factory(),
            new ThreadPoolExecutor.AbortPolicy());

    public ExplanationGateway(PredictionExplanationSource predictions, AuthenticatedUserResolver users,
            ExplanationInputResolver inputs, ExplanationAdmission admission,
            ExplanationEngineClient engine, ExplanationResponseValidator validator, ExplanationPersistence persistence) {
        this.predictions = predictions; this.users = users; this.inputs = inputs;
        this.admission = admission; this.engine = engine; this.validator = validator;
        this.persistence = persistence;
    }

    public JsonNode explain(UUID analysisId, String observationId, String method, AuthenticatedUser user) {
        return explain(analysisId, observationId, method, user, System.nanoTime() + TimeUnit.SECONDS.toNanos(15));
    }

    public JsonNode explain(UUID analysisId, String observationId, String method, AuthenticatedUser user, long deadlineNanos) {
        return execute(analysisId, observationId, method, user, deadlineNanos, true);
    }

    public JsonNode retrieve(UUID analysisId, String observationId, String method, AuthenticatedUser user) {
        return execute(analysisId, observationId, method, user, System.nanoTime() + TimeUnit.SECONDS.toNanos(15), false);
    }

    private JsonNode execute(UUID analysisId, String observationId, String method, AuthenticatedUser user,
            long deadlineNanos, boolean calculate) {
        final long boundedDeadline = Math.min(deadlineNanos, System.nanoTime() + TimeUnit.SECONDS.toNanos(15));
        if (boundedDeadline - System.nanoTime() <= 0) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
        if (user == null) throw new ExplanationFailure(AUTHENTICATION_REQUIRED);
        if (analysisId == null || observationId == null || observationId.isBlank()
                || observationId.codePointCount(0, observationId.length()) > 255) throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        if (!"SHAP".equals(method) && !"LIME".equals(method)) throw new ExplanationFailure(UNSUPPORTED_EXPLANATION_METHOD);
        if (!workerSlot.tryAcquire()) throw new ExplanationFailure(EXPLANATION_BUSY);
        var finished = new CountDownLatch(1);
        var future = new FutureTask<JsonNode>(() -> {
            active(user);
            var initial = predictions.find(analysisId, user.getId(), observationId);
            var saved = persistence.find(initial, method);
            if (saved.isPresent() || !calculate) {
                active(user);
                if (!initial.equals(predictions.find(analysisId, user.getId(), observationId))) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                return saved.orElse(null);
            }
            return admission.run(user.getId(), () -> {
                var snapshot = predictions.find(analysisId, user.getId(), observationId);
                // Another backend may have completed between our first read and admission.
                var existing = persistence.find(snapshot, method);
                if (existing.isPresent()) {
                    active(user);
                    if (!snapshot.equals(predictions.find(analysisId, user.getId(), observationId)))
                        throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                    return existing.get();
                }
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
                if (Thread.currentThread().isInterrupted() || boundedDeadline - System.nanoTime() <= 0)
                    throw new ExplanationFailure(EXPLANATION_TIMEOUT);
                return persistence.save(current, method,
                        new ExplanationInputResolver.Input(engineRequest, input.approvedReferences(), input.targetProbability()), result);
            });
        });
        try {
            // The slot rejects overlapping work. The single queue position only allows handoff
            // while the worker returns to its idle state after finishing the previous task.
            worker.execute(() -> {
                try { future.run(); }
                finally {
                    workerSlot.release();
                    finished.countDown();
                }
            });
        } catch (RejectedExecutionException e) {
            workerSlot.release();
            throw new ExplanationFailure(EXPLANATION_BUSY);
        }
        try {
            if (!finished.await(Math.max(1, boundedDeadline - System.nanoTime()), TimeUnit.NANOSECONDS))
                throw new TimeoutException();
            return future.get();
        } catch (TimeoutException e) { throw new ExplanationFailure(EXPLANATION_TIMEOUT); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new ExplanationFailure(EXPLANATION_TIMEOUT); }
        catch (ExecutionException e) {
            if (e.getCause() instanceof ExplanationFailure failure) throw failure;
            if (e.getCause() instanceof PredictionExplanationSource.Failure failure) {
                throw new ExplanationFailure(ExplanationFailure.Code.valueOf(failure.code().name()));
            }
            if (e.getCause() instanceof org.springframework.dao.DataAccessException
                    || e.getCause() instanceof org.springframework.transaction.TransactionException)
                throw new ExplanationFailure(EXPLANATION_STORAGE_UNAVAILABLE);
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
