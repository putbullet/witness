package com.witness.backend.capture.service;

import com.witness.backend.capture.CaptureLookup;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureRepository;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

@Service
@Profile("!init")
public class CaptureLookupService implements CaptureLookup {
    private final CaptureRepository repository;

    public CaptureLookupService(CaptureRepository repository) {
        this.repository = repository;
    }

    @Override
    public Optional<CaptureMetadata> find(UUID captureId) {
        return repository.findById(captureId).map(capture -> new CaptureMetadata(
                capture.getId(), capture.getOwnerId(), capture.getStatus() == CaptureStatus.AVAILABLE,
                capture.getDeletedAt() != null));
    }

    @Override
    public Optional<CaptureProcessingMetadata> findForProcessing(UUID captureId) {
        return repository.findById(captureId).map(capture -> new CaptureProcessingMetadata(
                capture.getId(), capture.getStatus() == CaptureStatus.AVAILABLE,
                capture.getDeletedAt() != null, capture.getStorageKey(),
                capture.getSizeBytes(), capture.getSha256()));
    }

    @Override
    public Map<UUID, String> findNamesForOwner(UUID ownerId, List<UUID> captureIds) {
        if (captureIds.isEmpty()) {
            return Map.of();
        }
        return repository.findAllByOwnerIdAndIdIn(ownerId, captureIds).stream()
                .collect(Collectors.toMap(Capture::getId, Capture::getOriginalFilename));
    }
}
