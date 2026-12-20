package com.witness.backend.explanation.repository;

import java.time.Instant;
import java.sql.Timestamp;
import java.util.Optional;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Reuses the existing prediction PK/FK: one complete snapshot per method, no historical updates. */
@Repository
@Profile("!init")
public class ExplanationSnapshotRepository {
    private final JdbcTemplate jdbc;
    public ExplanationSnapshotRepository(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    public Optional<String> find(long predictionId, String method) {
        var rows = jdbc.query("SELECT " + column(method) + "::text FROM shap_explanations WHERE prediction_id = ?",
                (rs, index) -> rs.getString(1), predictionId);
        return rows.isEmpty() ? Optional.empty() : Optional.ofNullable(rows.getFirst());
    }

    public void insert(long predictionId, String method, String payload, Instant computedAt) {
        String column = column(method);
        jdbc.update("INSERT INTO shap_explanations (prediction_id, is_complete, computed_at, " + column + ") "
                + "VALUES (?, FALSE, ?, CAST(? AS jsonb)) ON CONFLICT (prediction_id) DO UPDATE SET "
                + column + " = EXCLUDED." + column + " WHERE shap_explanations." + column + " IS NULL",
                predictionId, Timestamp.from(computedAt), payload);
    }

    private static String column(String method) {
        return switch (method) {
            case "SHAP" -> "shap_payload";
            case "LIME" -> "lime_payload";
            default -> throw new IllegalArgumentException("Unsupported method");
        };
    }
}
