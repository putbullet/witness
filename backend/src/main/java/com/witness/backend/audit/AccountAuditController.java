package com.witness.backend.audit;

import com.witness.backend.audit.AccountAudit.Action;
import com.witness.backend.audit.model.AuditOutcome;
import com.witness.backend.audit.repository.AuditLogRepository;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@Profile("!init")
class AccountAuditController {
    private final AuditLogRepository logs;

    AccountAuditController(AuditLogRepository logs) {
        this.logs = logs;
    }

    record Event(Instant occurredAt, String action, AuditOutcome outcome, UUID actorId, UUID targetId) {}
    record History(List<Event> events, boolean hasNext) {}

    @GetMapping("/api/admin/audit")
    History history(@RequestParam(defaultValue = "0") int page,
                    @RequestParam(required = false) Action action,
                    @RequestParam(defaultValue = "0001-01-01") LocalDate from,
                    @RequestParam(defaultValue = "9999-12-31") LocalDate to) {
        if (page < 0 || page > Integer.MAX_VALUE / 10 || from.isAfter(to)
                || from.getYear() < 1 || to.getYear() > 9999) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        var actions = action == null ? Arrays.stream(Action.values()).map(Action::name).toList()
                : List.of(action.name());
        var entries = logs.accountHistory(
                "USER", actions, from.atStartOfDay().toInstant(ZoneOffset.UTC),
                to.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC), PageRequest.of(page, 10));
        return new History(entries.map(row -> new Event(row.getOccurredAt(), row.getAction(),
                row.getOutcome(), row.getActorId(), row.getResourceId())).getContent(), entries.hasNext());
    }
}
