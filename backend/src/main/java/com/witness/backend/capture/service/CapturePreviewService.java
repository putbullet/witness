package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.identity.AuthenticatedUser;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

/** Requests previews only for available captures owned by the caller. */
@Service
@Profile("!init")
public class CapturePreviewService {
    private final CaptureQueryService queryService;
    private final CaptureEngineClient engineClient;

    public CapturePreviewService(CaptureQueryService queryService, CaptureEngineClient engineClient) {
        this.queryService = queryService;
        this.engineClient = engineClient;
    }

    public CapturePreviewResponse getPreview(AuthenticatedUser user, UUID captureId) {
        Capture capture = queryService.findOwnedCapture(user, captureId);
        if (capture.getStatus() != CaptureStatus.AVAILABLE) {
            throw new CapturePreviewException(CapturePreviewException.Code.CAPTURE_NOT_READY);
        }
        return engineClient.preview(new CaptureEngineRequest(
                capture.getStorageKey(), capture.getSizeBytes(), capture.getSha256()));
    }
}
