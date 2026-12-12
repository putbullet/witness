package com.witness.backend.analysis.worker;

import static org.mockito.Mockito.*;

import com.witness.backend.analysis.service.AnalysisExecutionService;
import com.witness.backend.analysis.service.AnalysisLifecycleService;
import org.junit.jupiter.api.Test;

class AnalysisWorkerTests {
    private final AnalysisExecutionService execution = mock(AnalysisExecutionService.class);
    private final AnalysisLifecycleService lifecycle = mock(AnalysisLifecycleService.class);

    @Test
    void recoversExpiredExecutionsEvenWhenResultIntegrationIsUnavailable() {
        new AnalysisWorker(execution, lifecycle, true).poll();
        verify(lifecycle).failNextExpired();
        verify(execution).isReady();
        verify(execution, never()).processOne();
    }

    @Test
    void disabledWorkerDoesNothing() {
        new AnalysisWorker(execution, lifecycle, false).poll();
        verifyNoInteractions(lifecycle, execution);
    }
}
