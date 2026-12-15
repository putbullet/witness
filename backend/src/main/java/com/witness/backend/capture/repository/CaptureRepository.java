package com.witness.backend.capture.repository;

import java.util.List;
import java.util.UUID;
import com.witness.backend.capture.model.Capture;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for capture metadata owned by the capture module. */
public interface CaptureRepository extends JpaRepository<Capture, UUID> {

    List<Capture> findAllByOwnerIdAndIdIn(UUID ownerId, List<UUID> ids);

    /**
     * Lists non-deleted captures for an owner, newest first.
     *
     * <p>Pending captures are included so the owner can see import status; callers
     * that offer analysis must separately require {@code AVAILABLE}.
     *
     * @param ownerId identifier of the owning user
     * @return non-deleted captures ordered by creation time
     */
    List<Capture> findAllByOwnerIdAndDeletedAtIsNullOrderByCreatedAtDesc(UUID ownerId);
}
