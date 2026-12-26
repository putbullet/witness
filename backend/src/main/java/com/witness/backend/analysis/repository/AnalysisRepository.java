package com.witness.backend.analysis.repository;

import java.util.List;
import java.util.UUID;
import com.witness.backend.analysis.dto.AdminAnalysisHistoryResponse;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Slice;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import jakarta.persistence.LockModeType;
import java.util.Optional;

/** Persistence operations for analysis lifecycle records. */
public interface AnalysisRepository extends JpaRepository<Analysis, UUID> {

    Optional<Analysis> findByIdAndRequestedBy(UUID id, UUID requestedBy);

    @Query(value = """
            select a.* from analyses a
            join captures c on c.id = a.capture_id and c.owner_id = a.requested_by
            where a.requested_by = :owner and strpos(lower(c.original_filename), lower(:term)) > 0
            order by a.created_at desc, a.id desc
            """, nativeQuery = true)
    Slice<Analysis> searchHistory(UUID owner, String term, Pageable pageable);

    Slice<Analysis> findAllByRequestedByOrderByCreatedAtDescIdDesc(UUID requestedBy, Pageable pageable);

    Slice<AdminAnalysisHistoryResponse.AdminAnalysisJob> findAllByOrderByCreatedAtDescIdDesc(Pageable pageable);

    Optional<Analysis> findFirstByCaptureIdAndRequestedByAndStatusOrderByFinishedAtDescIdDesc(
            UUID captureId, UUID requestedBy, AnalysisStatus status);

    @Query(value = "SELECT id FROM analyses WHERE status = 'PENDING' ORDER BY created_at, id FOR UPDATE SKIP LOCKED LIMIT 1", nativeQuery = true)
    Optional<UUID> lockNextPendingId();

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select analysis from Analysis analysis where analysis.id = :id")
    Optional<Analysis> findLockedById(UUID id);

    @Query(value = "SELECT id FROM analyses WHERE status = 'RUNNING' AND deadline_at <= CURRENT_TIMESTAMP ORDER BY deadline_at, id FOR UPDATE SKIP LOCKED LIMIT 1", nativeQuery = true)
    Optional<UUID> lockNextExpiredId();

    /** Serializes admission and claims across backend instances for this database. */
    @Query(value = "SELECT 1 FROM (SELECT pg_advisory_xact_lock(918750013)) AS capacity_lock", nativeQuery = true)
    int lockCapacity();

    @Query(value = "SELECT count(*) FROM analyses WHERE status = 'PENDING'", nativeQuery = true)
    long countPending();

    @Query(value = "SELECT count(*) FROM analyses WHERE status = 'RUNNING'", nativeQuery = true)
    long countRunning();

    /**
     * Lists a user's analyses from newest to oldest.
     *
     * @param requestedBy user identifier
     * @return that user's analyses, newest first
     */
    List<Analysis> findAllByRequestedByOrderByCreatedAtDesc(UUID requestedBy);

    /**
     * Lists analyses for one capture from newest to oldest.
     *
     * @param captureId capture identifier
     * @return analyses of the capture, newest first
     */
    List<Analysis> findAllByCaptureIdOrderByCreatedAtDesc(UUID captureId);

    /**
     * Lists analyses in the requested lifecycle status from oldest to newest.
     *
     * @param status lifecycle status
     * @return analyses in that status, oldest first
     */
    List<Analysis> findAllByStatusOrderByCreatedAtAsc(AnalysisStatus status);
}
