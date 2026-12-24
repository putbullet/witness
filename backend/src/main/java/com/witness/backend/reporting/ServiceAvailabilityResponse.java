package com.witness.backend.reporting;

import java.time.Instant;
import java.util.List;

/** Safe, administrator-only view of the latest health probes. */
public record ServiceAvailabilityResponse(List<ServiceCheck> services) {
    public record ServiceCheck(String service, State state, Reason reason, Instant checkedAt) {}

    public enum State { UP, DOWN, UNKNOWN }

    public enum Reason { HEALTHY, UNHEALTHY, TIMEOUT, CHECK_FAILED }
}
