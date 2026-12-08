package com.witness.backend.capture.repository;

import java.util.List;
import java.util.UUID;
import com.witness.backend.capture.model.Capture;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for capture metadata owned by the capture module. */
public interface CaptureRepository extends JpaRepository<Capture, UUID> {

    /**
     * Lists available captures for an owner, newest first.
     *
     * @param ownerId identifier of the owning user
     * @return non-deleted captures ordered by creation time
     */
    List<Capture> findAllByOwnerIdAndDeletedAtIsNullOrderByCreatedAtDesc(UUID ownerId);
}
