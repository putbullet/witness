package com.witness.backend.audit.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Records an important security or application operation for later review.
 *
 * <p>The audit module owns these append-only records. The actor UUID is nullable
 * for system work and becomes null if the associated account is later removed.
 * {@code resourceId} is intentionally generic and is not a foreign key. The
 * details JSON must never contain passwords, tokens, secrets, or packet payloads.
 *
 * @see AuditOutcome
 */
@Entity
@Table(name = "audit_logs")
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false, updatable = false)
    private Long id;

    @Column(name = "actor_id", nullable = true)
    private UUID actorId;

    @Column(name = "action", nullable = false, length = 80)
    private String action;

    @Column(name = "resource_type", nullable = true, length = 40)
    private String resourceType;

    @Column(name = "resource_id", nullable = true)
    private UUID resourceId;

    @Enumerated(EnumType.STRING)
    @Column(name = "outcome", nullable = false, length = 10)
    private AuditOutcome outcome;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "details", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> details;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    /** Required by JPA. Use the public constructor to append an audit record. */
    protected AuditLog() {
    }

    /**
     * Creates an audit record; its BIGINT identifier is allocated by PostgreSQL.
     *
     * @param actorId optional user responsible for the action
     * @param action stable action name
     * @param resourceType optional resource category
     * @param resourceId optional generic UUID for the affected resource
     * @param outcome result of the action
     * @param details safe JSON-compatible context with no credentials or payloads
     * @throws NullPointerException if a required value is {@code null}
     */
    public AuditLog(
            UUID actorId,
            String action,
            String resourceType,
            UUID resourceId,
            AuditOutcome outcome,
            Map<String, Object> details) {
        this.actorId = actorId;
        this.action = Objects.requireNonNull(action, "action");
        this.resourceType = resourceType;
        this.resourceId = resourceId;
        this.outcome = Objects.requireNonNull(outcome, "outcome");
        this.details = new LinkedHashMap<>(Objects.requireNonNull(details, "details"));
        this.occurredAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public UUID getActorId() {
        return actorId;
    }

    public String getAction() {
        return action;
    }

    public String getResourceType() {
        return resourceType;
    }

    public UUID getResourceId() {
        return resourceId;
    }

    public AuditOutcome getOutcome() {
        return outcome;
    }

    public Map<String, Object> getDetails() {
        return Collections.unmodifiableMap(details);
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }
}
