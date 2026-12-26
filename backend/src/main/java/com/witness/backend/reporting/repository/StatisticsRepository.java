package com.witness.backend.reporting.repository;

import com.witness.backend.reporting.dto.StatisticsResponse;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** Reads the global statistics snapshot using one aggregate query. */
@Repository
@Profile("!init")
public class StatisticsRepository {
    private final JdbcClient jdbc;

    public StatisticsRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public StatisticsResponse getStatistics() {
        return jdbc.sql("""
                SELECT * FROM (
                    SELECT count(*) FILTER (WHERE active) AS active,
                           count(*) FILTER (WHERE NOT active) AS inactive
                    FROM users
                ) accounts CROSS JOIN (
                    SELECT count(*) FILTER (WHERE status = 'PENDING_VALIDATION') AS waiting,
                           count(*) FILTER (WHERE status = 'VALIDATING') AS validating,
                           count(*) FILTER (WHERE status = 'AVAILABLE') AS available,
                           count(*) FILTER (WHERE status = 'REJECTED') AS rejected,
                           count(*) FILTER (WHERE status = 'VALIDATION_FAILED') AS validation_failed,
                           count(*) FILTER (WHERE status = 'DELETED') AS deleted
                    FROM captures
                ) files CROSS JOIN (
                    SELECT count(*) FILTER (WHERE status = 'PENDING') AS pending,
                           count(*) FILTER (WHERE status = 'RUNNING') AS running,
                           count(*) FILTER (WHERE status = 'COMPLETED') AS completed,
                           count(*) FILTER (WHERE status = 'FAILED') AS failed,
                           coalesce(sum(benign_flows) FILTER (WHERE status = 'COMPLETED'), 0) AS normal,
                           coalesce(sum(malicious_flows) FILTER (WHERE status = 'COMPLETED'), 0) AS suspicious
                    FROM analyses
                ) runs
                """).query(StatisticsResponse.class).single();
    }
}
