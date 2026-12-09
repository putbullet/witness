package com.witness.backend.capture.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;

import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.AuthenticatedUser;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.test.util.ReflectionTestUtils;

class CapturePreviewServiceTests {

    private final CaptureRepository repository = mock(CaptureRepository.class);
    private final CaptureEngineClient previewClient = mock(CaptureEngineClient.class);
    private final CapturePreviewService service = new CapturePreviewService(
            new CaptureQueryService(repository), previewClient);

    private final UUID ownerId = UUID.randomUUID();
    private final UUID captureId = UUID.randomUUID();
    private Capture capture;

    @BeforeEach
    void setUp() {
        capture = new Capture(ownerId, "sample.pcap", CaptureFormat.PCAP, captureId + ".pcap", 64, "a".repeat(64));
        when(repository.findById(captureId)).thenReturn(Optional.of(capture));
    }

    @Test
    void delegatesPreviewForAnOwnedAvailableCapture() {
        ReflectionTestUtils.setField(capture, "status", CaptureStatus.AVAILABLE);
        CapturePreviewResponse response = new CapturePreviewResponse(
                new CapturePreviewResponse.Summary(
                        1, 6, 0, 64, Map.of("UDP", 1L),
                        new CapturePreviewResponse.NumericStatistics(64L, 64L, 64.0, 0.0)),
                List.of("Packet", "Timestamp (UTC)", "Source IP", "Destination IP", "Protocol", "Length"),
                List.of());
        when(previewClient.preview(any())).thenReturn(response);

        assertEquals(response, service.getPreview(user(ownerId), captureId));
        verify(previewClient).preview(any());
    }

    @Test
    void rejectsPendingCapturesWithoutCallingThePreviewEngine() {
        CapturePreviewException failure = assertThrows(
                CapturePreviewException.class,
                () -> service.getPreview(user(ownerId), captureId));

        assertEquals(CapturePreviewException.Code.CAPTURE_NOT_READY, failure.getCode());
        verify(previewClient, never()).preview(any());
    }

    @Test
    void rejectsRejectedCapturesWithoutCallingThePreviewEngine() {
        ReflectionTestUtils.setField(capture, "status", CaptureStatus.REJECTED);

        CapturePreviewException failure = assertThrows(
                CapturePreviewException.class,
                () -> service.getPreview(user(ownerId), captureId));

        assertEquals(CapturePreviewException.Code.CAPTURE_NOT_READY, failure.getCode());
        verify(previewClient, never()).preview(any());
    }

    @Test
    void hidesCapturesOwnedByAnotherUserBeforeCallingThePreviewEngine() {
        CaptureImportException failure = assertThrows(
                CaptureImportException.class,
                () -> service.getPreview(user(UUID.randomUUID()), captureId));

        assertEquals(CaptureImportException.Code.CAPTURE_NOT_FOUND, failure.getCode());
        verify(previewClient, never()).preview(any());
    }

    private static AuthenticatedUser user(UUID id) {
        return new AuthenticatedUser(
                id,
                "owner@witness.test",
                "unused",
                true,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
    }
}
