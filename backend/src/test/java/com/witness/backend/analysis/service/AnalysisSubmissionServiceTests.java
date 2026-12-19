package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisEvent;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.capture.CaptureLookup;
import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import org.hibernate.exception.ConstraintViolationException;
import java.sql.SQLException;

class AnalysisSubmissionServiceTests {
    private final AccountStatusChecker accounts = mock(AccountStatusChecker.class);
    private final CaptureLookup captures = mock(CaptureLookup.class);
    private final ValidatedModelLookup models = mock(ValidatedModelLookup.class);
    private final AnalysisRepository analyses = mock(AnalysisRepository.class);
    private final AnalysisEventRepository events = mock(AnalysisEventRepository.class);
    private final AnalysisSubmissionService service = new AnalysisSubmissionService(
            accounts, captures, models, analyses, events, 32);
    private final UUID userId = UUID.randomUUID();
    private final UUID captureId = UUID.randomUUID();
    private final AuthenticatedUser user = new AuthenticatedUser(userId, "user@example.test", "hash", true, List.of());

    @Test
    void createsPendingAnalysisAndMatchingInitialEvent() {
        eligible();
        var response = service.submit(new AnalysisRequest(captureId), user);
        ArgumentCaptor<Analysis> analysis = ArgumentCaptor.forClass(Analysis.class);
        ArgumentCaptor<AnalysisEvent> event = ArgumentCaptor.forClass(AnalysisEvent.class);
        verify(analyses).saveAndFlush(analysis.capture());
        verify(events).save(event.capture());
        assertEquals(response.id(), analysis.getValue().getId());
        assertEquals(captureId, response.captureId());
        assertEquals(AnalysisStatus.PENDING, response.status());
        assertEquals(0, analysis.getValue().getStatusVersion());
        assertEquals(response.createdAt(), event.getValue().getOccurredAt());
        assertEquals(AnalysisStatus.PENDING, event.getValue().getStatus());
        assertEquals(0, event.getValue().getId().getStatusVersion());
    }

    @Test
    void rejectsMissingOrForeignCapture() {
        when(accounts.isActive(userId)).thenReturn(true);
        assertStatus(HttpStatus.NOT_FOUND);
        when(captures.find(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureMetadata(captureId, UUID.randomUUID(), true, false)));
        assertStatus(HttpStatus.NOT_FOUND);
        verifyNoInteractions(analyses);
    }

    @Test
    void rejectsUnavailableCaptureInactiveAccountAndMissingModel() {
        assertStatus(HttpStatus.FORBIDDEN);
        when(accounts.isActive(userId)).thenReturn(true);
        when(captures.find(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureMetadata(captureId, userId, false, false)));
        assertStatus(HttpStatus.CONFLICT);
        when(captures.find(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureMetadata(captureId, userId, true, false)));
        assertStatus(HttpStatus.SERVICE_UNAVAILABLE);
        verifyNoInteractions(analyses);
    }

    @Test
    void translatesConcurrentDuplicateToConflict() {
        eligible();
        when(analyses.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("unique constraint",
                new ConstraintViolationException("duplicate", new SQLException(), "uq_analyses_open_capture")));
        assertStatus(HttpStatus.CONFLICT);
        verifyNoInteractions(events);
    }

    @Test
    void rejectsSubmissionWhenPendingQueueIsFull() {
        eligible();
        when(analyses.countPending()).thenReturn(32L);
        AnalysisSubmissionException failure = assertThrows(AnalysisSubmissionException.class,
                () -> service.submit(new AnalysisRequest(captureId), user));
        assertEquals(AnalysisSubmissionException.Code.QUEUE_FULL, failure.getCode());
        verify(analyses, never()).saveAndFlush(any());
    }

    private void eligible() {
        when(accounts.isActive(userId)).thenReturn(true);
        when(captures.find(captureId)).thenReturn(Optional.of(
                new CaptureLookup.CaptureMetadata(captureId, userId, true, false)));
        when(models.activeValidatedModelId()).thenReturn(Optional.of(UUID.randomUUID()));
    }

    private void assertStatus(HttpStatus status) {
        RuntimeException exception = assertThrows(RuntimeException.class,
                () -> service.submit(new AnalysisRequest(captureId), user));
        if (exception instanceof ResponseStatusException ownership) {
            assertEquals(status, ownership.getStatusCode());
        } else if (exception instanceof AnalysisSubmissionException failure) {
            HttpStatus mapped = switch (failure.getCode()) {
                case INVALID_CAPTURE_ID -> HttpStatus.BAD_REQUEST;
                case ACCOUNT_INACTIVE -> HttpStatus.FORBIDDEN;
                case CAPTURE_NOT_FOUND -> HttpStatus.NOT_FOUND;
                case CAPTURE_NOT_AVAILABLE, DUPLICATE_ANALYSIS -> HttpStatus.CONFLICT;
                case QUEUE_FULL -> HttpStatus.TOO_MANY_REQUESTS;
                case MODEL_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            };
            assertEquals(status, mapped);
        } else {
            fail("Unexpected exception: " + exception);
        }
    }
}
