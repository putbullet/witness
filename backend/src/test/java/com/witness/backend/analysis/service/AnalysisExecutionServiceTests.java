package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

class AnalysisExecutionServiceTests {
    private final AnalysisLifecycleService lifecycle = mock(AnalysisLifecycleService.class);
    private final AnalysisEngineClient engine = mock(AnalysisEngineClient.class);
    private final ValidatedModelLookup models = mock(ValidatedModelLookup.class);
    private final AnalysisResultService results = mock(AnalysisResultService.class);
    private final FeaturesArtifactRetentionService retention = mock(FeaturesArtifactRetentionService.class);
    @SuppressWarnings("unchecked")
    private final ObjectProvider<AnalysisResultService> provider = mock(ObjectProvider.class);
    @SuppressWarnings("unchecked")
    private final ObjectProvider<FeaturesArtifactRetentionService> retentionProvider = mock(ObjectProvider.class);
    private final AnalysisExecutionService execution =
            new AnalysisExecutionService(lifecycle, engine, provider, models, retentionProvider);
    private final AnalysisClaim claim = new AnalysisClaim(UUID.randomUUID(), UUID.randomUUID(),
            UUID.randomUUID(), 1, Instant.now().plusSeconds(60));
    private final AnalysisResultService.PreparedBatch batch = new AnalysisResultService.PreparedBatch(
            "v1", List.of(new AnalysisResultService.Observation("obs-1", 0, Map.of("duration", 1.0))));

    @Test
    void leavesPendingAnalysesUnclaimedWithoutResultIntegration() {
        assertFalse(execution.isReady());
        assertFalse(execution.processOne());
        verifyNoInteractions(lifecycle, engine);
    }

    @Test
    void completesOnlyAfterPreparationModelCheckAndEngineResponse() {
        ready();
        var response = new AnalysisEngineClient.ClassificationResponse("v1", 1, 1, 0, true, List.of());
        when(engine.classify(batch)).thenReturn(response);
        assertTrue(execution.processOne());
        var order = inOrder(lifecycle, results, models, engine);
        order.verify(lifecycle).claimNext();
        order.verify(results).prepare(claim);
        order.verify(models).version(claim.modelVersionId());
        order.verify(engine).classify(batch);
        order.verify(lifecycle).complete(claim, 1, 0, results, response);
        verify(lifecycle, never()).fail(any(), anyString());
    }

    @Test
    void retainsFeaturesOnlyAfterAnalysisCompletion() {
        ready();
        when(retentionProvider.getIfAvailable()).thenReturn(retention);
        var response = new AnalysisEngineClient.ClassificationResponse("v1", 1, 1, 0, true, List.of());
        when(engine.classify(batch)).thenReturn(response);

        assertTrue(execution.processOne());

        var order = inOrder(lifecycle, retention);
        order.verify(lifecycle).complete(claim, 1, 0, results, response);
        order.verify(retention).retain(claim, batch, response);
        verify(lifecycle, never()).fail(any(), anyString());
    }

    @Test
    void retentionFailureDoesNotFailCommittedAnalysis() {
        ready();
        when(retentionProvider.getIfAvailable()).thenReturn(retention);
        var response = new AnalysisEngineClient.ClassificationResponse("v1", 1, 1, 0, true, List.of());
        when(engine.classify(batch)).thenReturn(response);
        doThrow(new IllegalStateException("retention unavailable")).when(retention).retain(claim, batch, response);

        assertTrue(execution.processOne());

        verify(lifecycle).complete(claim, 1, 0, results, response);
        verify(retention).retain(claim, batch, response);
        verify(lifecycle, never()).fail(any(), anyString());
    }

    @Test
    void rejectsPreparedBatchForDifferentModelBeforeEngineCall() {
        ready();
        when(models.version(claim.modelVersionId())).thenReturn(Optional.of("other"));
        assertTrue(execution.processOne());
        verifyNoInteractions(engine);
        verify(lifecycle).fail(claim, "ENGINE_INVALID_RESPONSE");
    }

    @Test
    void ignoresFailureTransitionWhenClaimExpiredOrRecovered() {
        ready();
        when(engine.classify(batch)).thenThrow(new AnalysisEngineException(AnalysisEngineException.Code.UNAVAILABLE));
        doThrow(new IllegalStateException("Analysis claim is stale")).when(lifecycle)
                .fail(claim, "ENGINE_UNAVAILABLE");
        assertTrue(execution.processOne());
        verify(lifecycle).fail(claim, "ENGINE_UNAVAILABLE");
        verify(lifecycle, never()).complete(any(), anyLong(), anyLong(), any(), any());
    }

    @Test
    void persistenceFailureNeverReportsCompletion() {
        ready();
        var response = new AnalysisEngineClient.ClassificationResponse("v1", 1, 1, 0, true, List.of());
        when(engine.classify(batch)).thenReturn(response);
        doThrow(new IllegalStateException("write failed")).when(lifecycle)
                .complete(claim, 1, 0, results, response);
        assertTrue(execution.processOne());
        verify(lifecycle).fail(claim, "EXECUTION_FAILED");
    }

    private void ready() {
        when(provider.getIfAvailable()).thenReturn(results);
        when(results.isReady()).thenReturn(true);
        when(lifecycle.claimNext()).thenReturn(claim);
        when(results.prepare(claim)).thenReturn(batch);
        when(models.version(claim.modelVersionId())).thenReturn(Optional.of("v1"));
    }
}
