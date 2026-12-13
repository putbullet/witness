package com.witness.backend.analysis.service;

import com.witness.backend.modelregistry.ValidatedModelLookup;
import org.springframework.beans.factory.ObjectProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/** Runs one committed claim without holding a transaction during the engine call. */
@Service
public class AnalysisExecutionService {
    private static final Logger LOGGER = LoggerFactory.getLogger(AnalysisExecutionService.class);
    private final AnalysisLifecycleService lifecycle;
    private final AnalysisEngineClient engine;
    private final ObjectProvider<AnalysisResultService> resultProvider;
    private final ValidatedModelLookup models;

    public AnalysisExecutionService(AnalysisLifecycleService lifecycle, AnalysisEngineClient engine,
            ObjectProvider<AnalysisResultService> resultProvider, ValidatedModelLookup models) {
        this.lifecycle = lifecycle;
        this.engine = engine;
        this.resultProvider = resultProvider;
        this.models = models;
    }

    public boolean processOne() {
        AnalysisResultService results = resultProvider.getIfAvailable();
        if (results == null || !results.isReady()) {
            return false;
        }
        AnalysisClaim claim = lifecycle.claimNext();
        if (claim == null) {
            return false;
        }
        try {
            var batch = results.prepare(claim);
            if (batch == null || !models.version(claim.modelVersionId())
                    .filter(version -> version.equals(batch.modelVersion())).isPresent()) {
                throw new AnalysisEngineException(AnalysisEngineException.Code.INVALID_RESPONSE);
            }
            var response = engine.classify(batch);
            lifecycle.complete(claim, response.normalCount(), response.suspiciousCount(), results, response);
        } catch (AnalysisEngineException exception) {
            LOGGER.warn("Analysis {} engine failure: {}", claim.id(), exception.getCode());
            markFailed(claim, "ENGINE_" + exception.getCode().name());
        } catch (Exception exception) {
            LOGGER.warn("Analysis {} execution failure: {}", claim.id(), exception.getClass().getSimpleName());
            markFailed(claim, "EXECUTION_FAILED");
        }
        return true;
    }

    public boolean isReady() {
        AnalysisResultService results = resultProvider.getIfAvailable();
        return results != null && results.isReady();
    }

    private void markFailed(AnalysisClaim claim, String code) {
        try {
            lifecycle.fail(claim, code);
        } catch (IllegalStateException stale) {
            LOGGER.info("Analysis {} failure was ignored because its claim is stale or expired", claim.id());
        }
    }
}
