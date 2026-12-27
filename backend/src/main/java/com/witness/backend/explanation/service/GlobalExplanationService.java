package com.witness.backend.explanation.service;

import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.annotation.PreDestroy;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Admits, computes, validates, and persists WIT-17 GlobalImportance results per analysis. */
@Service
@Profile("!init")
public class GlobalExplanationService {
    private final PredictionExplanationSource predictions;
    private final AuthenticatedUserResolver users;
    private final ExplanationInputResolver inputs;
    private final ExplanationAdmission admission;
    private final ExplanationEngineClient engine;
    private final ExplanationResponseValidator validator;
    private final GlobalImportancePersistence persistence;
    private final Semaphore workerSlot = new Semaphore(1);
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(1), Thread.ofPlatform().daemon().name("global-xai-", 0).factory(),
            new ThreadPoolExecutor.AbortPolicy());

    public GlobalExplanationService(
            PredictionExplanationSource predictions,
            AuthenticatedUserResolver users,
            ExplanationInputResolver inputs,
            ExplanationAdmission admission,
            ExplanationEngineClient engine,
            ExplanationResponseValidator validator,
            GlobalImportancePersistence persistence) {
        this.predictions = predictions;
        this.users = users;
        this.inputs = inputs;
        this.admission = admission;
        this.engine = engine;
        this.validator = validator;
        this.persistence = persistence;
    }

    public JsonNode retrieve(UUID analysisId, String scope, AuthenticatedUser user) {
        return execute(analysisId, scope, 150, user, System.nanoTime() + TimeUnit.SECONDS.toNanos(15), false);
    }

    public JsonNode compute(UUID analysisId, String scope, int sampleSize, AuthenticatedUser user) {
        return execute(analysisId, scope, sampleSize, user, System.nanoTime() + TimeUnit.SECONDS.toNanos(15), true);
    }

    private JsonNode execute(UUID analysisId, String scope, int sampleSize, AuthenticatedUser user,
            long deadlineNanos, boolean calculate) {
        final long boundedDeadline = Math.min(deadlineNanos, System.nanoTime() + TimeUnit.SECONDS.toNanos(15));
        if (boundedDeadline - System.nanoTime() <= 0) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
        if (user == null) throw new ExplanationFailure(AUTHENTICATION_REQUIRED);
        if (analysisId == null) throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        if (calculate) {
            if (!"ALL_FLOWS".equals(scope) && !"MALICIOUS_FLOWS".equals(scope)) {
                throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
            }
            if (sampleSize < 1 || sampleSize > 500) {
                throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
            }
        } else if (scope != null && !scope.isBlank()
                && !"ALL_FLOWS".equals(scope) && !"MALICIOUS_FLOWS".equals(scope)) {
            throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        }
        if (!workerSlot.tryAcquire()) throw new ExplanationFailure(EXPLANATION_BUSY);

        var finished = new CountDownLatch(1);
        var future = new FutureTask<JsonNode>(() -> {
            active(user);
            var initial = predictions.findAnalysis(analysisId, user.getId());
            var saved = persistence.find(initial, scope);
            if (saved.isPresent() || !calculate) {
                active(user);
                if (!initial.equals(predictions.findAnalysis(analysisId, user.getId()))) {
                    throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                }
                return saved.orElse(null);
            }
            return admission.run(user.getId(), () -> {
                var snapshot = predictions.findAnalysis(analysisId, user.getId());
                var existing = persistence.find(snapshot, scope);
                if (existing.isPresent()) {
                    active(user);
                    if (!snapshot.equals(predictions.findAnalysis(analysisId, user.getId()))) {
                        throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                    }
                    return existing.get();
                }
                var req = ((ObjectNode) inputs.resolveGlobal(snapshot, scope, sampleSize)).deepCopy();
                long remainingMs = TimeUnit.NANOSECONDS.toMillis(boundedDeadline - System.nanoTime());
                if (remainingMs <= 2000) throw new ExplanationFailure(EXPLANATION_TIMEOUT);
                req.put("timeoutMs", Math.min(10000, remainingMs - 2000));
                JsonNode result = engine.explainGlobal(req);
                validator.globalResponse(req, result);
                active(user);
                var current = predictions.findAnalysis(analysisId, user.getId());
                if (!snapshot.equals(current)) throw new ExplanationFailure(FEATURES_UNAVAILABLE);
                if (Thread.currentThread().isInterrupted() || boundedDeadline - System.nanoTime() <= 0) {
                    throw new ExplanationFailure(EXPLANATION_TIMEOUT);
                }
                return persistence.save(current, req, result);
            });
        });

        try {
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
            if (!finished.await(Math.max(1, boundedDeadline - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                throw new TimeoutException();
            }
            return future.get();
        } catch (TimeoutException e) {
            throw new ExplanationFailure(EXPLANATION_TIMEOUT);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ExplanationFailure(EXPLANATION_TIMEOUT);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof ExplanationFailure failure) throw failure;
            if (e.getCause() instanceof PredictionExplanationSource.Failure failure) {
                throw new ExplanationFailure(ExplanationFailure.Code.valueOf(failure.code().name()));
            }
            if (e.getCause() instanceof org.springframework.dao.DataAccessException
                    || e.getCause() instanceof org.springframework.transaction.TransactionException) {
                throw new ExplanationFailure(EXPLANATION_STORAGE_UNAVAILABLE);
            }
            throw new ExplanationFailure(ENGINE_UNAVAILABLE);
        } finally {
            future.cancel(true);
        }
    }

    private void active(AuthenticatedUser user) {
        if (user.getAuthorities().stream().noneMatch(a -> a.getAuthority().equals("ROLE_USER"))) {
            throw new ExplanationFailure(ACCESS_DENIED);
        }
        var current = users.resolve(user.getUsername()).orElseThrow(() -> new ExplanationFailure(ACCOUNT_INACTIVE));
        if (!current.getId().equals(user.getId()) || user.getAccountUpdatedAt() == null
                || !user.getAccountUpdatedAt().equals(current.getAccountUpdatedAt())) {
            throw new ExplanationFailure(AUTHENTICATION_REQUIRED);
        }
        if (current.getAuthorities().stream().noneMatch(a -> a.getAuthority().equals("ROLE_USER"))) {
            throw new ExplanationFailure(ACCESS_DENIED);
        }
    }

    @PreDestroy
    public void close() {
        worker.shutdownNow();
    }
}
