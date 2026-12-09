package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CaptureResponse;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.OwnershipPolicy;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Lists and retrieves owner-visible capture metadata. */
@Service
@Profile("!init")
public class CaptureQueryService {
    private final CaptureRepository captureRepository;

    public CaptureQueryService(CaptureRepository captureRepository) {
        this.captureRepository = captureRepository;
    }

    public List<CaptureResponse> listCaptures(AuthenticatedUser user) {
        return captureRepository.findAllByOwnerIdAndDeletedAtIsNullOrderByCreatedAtDesc(user.getId())
                .stream().map(CaptureResponse::from).toList();
    }

    public CaptureResponse getCapture(AuthenticatedUser user, UUID captureId) {
        return CaptureResponse.from(findOwnedCapture(user, captureId));
    }

    /** Returns an owner-visible capture for internal capture services. */
    public Capture findOwnedCapture(AuthenticatedUser user, UUID captureId) {
        Capture capture = captureRepository.findById(captureId)
                .orElseThrow(() -> new CaptureImportException(CaptureImportException.Code.CAPTURE_NOT_FOUND));
        try {
            OwnershipPolicy.requireOwner(user, capture.getOwnerId());
        } catch (ResponseStatusException exception) {
            if (exception.getStatusCode().value() == HttpStatus.NOT_FOUND.value()) {
                throw new CaptureImportException(CaptureImportException.Code.CAPTURE_NOT_FOUND);
            }
            throw exception;
        }
        if (capture.getDeletedAt() != null) {
            throw new CaptureImportException(CaptureImportException.Code.CAPTURE_NOT_FOUND);
        }
        return capture;
    }
}
