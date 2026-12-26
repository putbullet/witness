package com.witness.backend.audit;

import com.witness.backend.audit.model.AuditLog;
import com.witness.backend.audit.model.AuditOutcome;
import com.witness.backend.audit.repository.AuditLogRepository;
import java.util.Map;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@Profile("!init")
public class AccountAudit {
    public enum Action { CREATE, UPDATE, ACTIVATE, DEACTIVATE }

    private final AuditLogRepository logs;

    public AccountAudit(AuditLogRepository logs) {
        this.logs = logs;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void record(UUID actor, Action action, UUID target) {
        logs.save(new AuditLog(actor, action.name(), "USER", target, AuditOutcome.SUCCESS, Map.of()));
    }
}
