package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.dto.CaptureResponse;
import com.witness.backend.identity.AuthenticatedUser;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/** Delegates the capture API operations to their focused services. */
@Service
@Profile("!init")
public class CaptureService {
    private final CaptureImportService importService;
    private final CaptureQueryService queryService;
    private final CapturePreviewService previewService;

    public CaptureService(CaptureImportService importService, CaptureQueryService queryService,
            CapturePreviewService previewService) {
        this.importService = importService;
        this.queryService = queryService;
        this.previewService = previewService;
    }

    public CaptureResponse importCapture(AuthenticatedUser user, MultipartFile file) {
        return importService.importCapture(user, file);
    }

    public List<CaptureResponse> listCaptures(AuthenticatedUser user) {
        return queryService.listCaptures(user);
    }

    public CaptureResponse getCapture(AuthenticatedUser user, UUID captureId) {
        return queryService.getCapture(user, captureId);
    }

    public CapturePreviewResponse getPreview(AuthenticatedUser user, UUID captureId) {
        return previewService.getPreview(user, captureId);
    }
}
