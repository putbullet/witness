package com.witness.backend.analysis.service;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import com.witness.backend.modelregistry.ValidatedModelLookup;

/** Runs one committed claim without holding a transaction during the engine call. */
@Service
@Profile("!init")
public class AnalysisExecutionService {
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
        if (results == null) {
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
            lifecycle.fail(claim, "ENGINE_" + exception.getCode().name());
        } catch (Exception exception) {
            lifecycle.fail(claim, "EXECUTION_FAILED");
        }
        return true;
    }

    public boolean isReady() {
        return resultProvider.getIfAvailable() != null;
    }
}
