package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisEvent;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class AnalysisLifecycleTests {
    private final AnalysisRepository analyses = mock(AnalysisRepository.class);
    private final AnalysisEventRepository events = mock(AnalysisEventRepository.class);
    private final AnalysisLifecycleService service = new AnalysisLifecycleService(analyses, events, 1200, 1);

    @Test
    void claimsOnceAndRecordsRunningEvent() {
        Analysis analysis = pending();
        when(analyses.lockNextPendingId()).thenReturn(Optional.of(analysis.getId()), Optional.empty());
        when(analyses.findById(analysis.getId())).thenReturn(Optional.of(analysis));
        AnalysisClaim claim = service.claimNext();
        assertEquals(AnalysisStatus.RUNNING, analysis.getStatus());
        assertEquals(1, claim.statusVersion());
        assertNotNull(analysis.getStartedAt());
        ArgumentCaptor<AnalysisEvent> event = ArgumentCaptor.forClass(AnalysisEvent.class);
        verify(events).save(event.capture());
        assertEquals(AnalysisStatus.RUNNING, event.getValue().getStatus());
        assertEquals(1, event.getValue().getId().getStatusVersion());
        assertNull(service.claimNext());
    }

    @Test
    void leavesPendingWorkUnclaimedAtRunningLimit() {
        when(analyses.countRunning()).thenReturn(1L);
        assertNull(service.claimNext());
        verify(analyses, never()).lockNextPendingId();
        verifyNoInteractions(events);
    }

    @Test
    void rejectsInvalidAndStaleTransitions() {
        Analysis analysis = pending();
        assertThrows(IllegalStateException.class, () -> analysis.complete(Instant.now(), 1, 0));
        analysis.start(Instant.now(), Instant.now().plusSeconds(60));
        AnalysisClaim stale = new AnalysisClaim(analysis.getId(), analysis.getCaptureId(),
                analysis.getModelVersionId(), 0, analysis.getDeadlineAt());
        when(analyses.findLockedById(analysis.getId())).thenReturn(Optional.of(analysis));
        assertThrows(IllegalStateException.class, () -> service.fail(stale, "FAILED"));
        assertEquals(AnalysisStatus.RUNNING, analysis.getStatus());
    }

    @Test
    void completionPersistsResultsBeforeStatusChange() {
        Analysis analysis = pending();
        analysis.start(Instant.now(), Instant.now().plusSeconds(60));
        AnalysisClaim claim = new AnalysisClaim(analysis.getId(), analysis.getCaptureId(),
                analysis.getModelVersionId(), 1, analysis.getDeadlineAt());
        when(analyses.findLockedById(analysis.getId())).thenReturn(Optional.of(analysis));
        AnalysisResultService results = mock(AnalysisResultService.class);
        doAnswer(invocation -> {
            assertEquals(AnalysisStatus.RUNNING, analysis.getStatus());
            return null;
        }).when(results).persist(eq(claim), any());
        var response = new AnalysisEngineClient.ClassificationResponse("v1", 2, 1, 1, true, java.util.List.of());
        service.complete(claim, 1, 1, results, response);
        assertEquals(AnalysisStatus.COMPLETED, analysis.getStatus());
        assertEquals(2, analysis.getStatusVersion());
        assertEquals(2, analysis.getTotalFlows());
        verify(events).save(argThat(event -> event.getStatus() == AnalysisStatus.COMPLETED));
    }

    @Test
    void resultPersistenceFailureLeavesEntityRunning() {
        Analysis analysis = pending();
        analysis.start(Instant.now(), Instant.now().plusSeconds(60));
        AnalysisClaim claim = new AnalysisClaim(analysis.getId(), analysis.getCaptureId(),
                analysis.getModelVersionId(), 1, analysis.getDeadlineAt());
        when(analyses.findLockedById(analysis.getId())).thenReturn(Optional.of(analysis));
        AnalysisResultService results = mock(AnalysisResultService.class);
        doThrow(new IllegalStateException("write failed")).when(results).persist(eq(claim), any());
        assertThrows(IllegalStateException.class, () -> service.complete(claim, 1, 0, results,
                new AnalysisEngineClient.ClassificationResponse("v1", 1, 1, 0, true, java.util.List.of())));
        assertEquals(AnalysisStatus.RUNNING, analysis.getStatus());
        verifyNoInteractions(events);
    }

    private Analysis pending() {
        return new Analysis(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), null);
    }
}
