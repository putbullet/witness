package com.witness.backend.explanation.repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Stores complete WIT-58 GlobalImportance snapshots in analysis_feature_importance. */
@Repository
@Profile("!init")
public class GlobalImportanceSnapshotRepository {
    private final JdbcTemplate jdbc;

    public GlobalImportanceSnapshotRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<String> find(UUID analysisId) {
        var rows = jdbc.query(
                "SELECT payload::text FROM analysis_feature_importance WHERE analysis_id = ?",
                (rs, index) -> rs.getString(1),
                analysisId);
        return rows.isEmpty() ? Optional.empty() : Optional.ofNullable(rows.getFirst());
    }

    public void upsert(UUID analysisId, String shapVersion, String outputSpace, String scope,
            long sampleSize, String samplingDetailsJson, String importanceMapJson,
            String payloadJson, Instant computedAt) {
        jdbc.update("""
                INSERT INTO analysis_feature_importance (
                    analysis_id, shap_version, output_space, scope, sample_size,
                    sampling_details, importance, payload, computed_at
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    CAST(? AS jsonb), CAST(? AS jsonb), CAST(? AS jsonb), ?
                )
                ON CONFLICT (analysis_id) DO UPDATE SET
                    shap_version = EXCLUDED.shap_version,
                    output_space = EXCLUDED.output_space,
                    scope = EXCLUDED.scope,
                    sample_size = EXCLUDED.sample_size,
                    sampling_details = EXCLUDED.sampling_details,
                    importance = EXCLUDED.importance,
                    payload = EXCLUDED.payload,
                    computed_at = EXCLUDED.computed_at
                """,
                analysisId, shapVersion, outputSpace, scope, sampleSize,
                samplingDetailsJson, importanceMapJson, payloadJson, Timestamp.from(computedAt));
    }
}
