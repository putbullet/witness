package com.witness.backend.audit.repository;

import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Slice;
import java.util.Optional;
import java.util.UUID;
import com.witness.backend.audit.model.AuditLog;
import org.springframework.data.repository.Repository;

/** Persistence operations for the audit history owned by the audit module. */
public interface AuditLogRepository extends Repository<AuditLog, Long> {

    @org.springframework.data.jpa.repository.Query("""
            select log from AuditLog log
            where log.resourceType = :type and log.action in :actions
              and log.occurredAt >= :start and log.occurredAt < :end
            order by log.occurredAt desc, log.id desc
            """)
    Slice<AuditLog> accountHistory(
            String type, List<String> actions, Instant start, Instant end, Pageable page);

    /**
     * Appends an audit entry without exposing repository delete operations.
     *
     * @param auditLog audit entry to append
     * @return the persisted audit entry
     */
    AuditLog save(AuditLog auditLog);

    /**
     * Looks up one entry without exposing mutation or delete operations.
     *
     * @param id database-generated audit identifier
     * @return the matching audit entry, if present
     */
    Optional<AuditLog> findById(Long id);

    /**
     * Lists an actor's audit history newest first.
     *
     * @param actorId actor identifier
     * @return audit records for that actor, newest first
     */
    List<AuditLog> findAllByActorIdOrderByOccurredAtDesc(UUID actorId);
}
