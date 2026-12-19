package com.witness.backend.explanation.service;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;
import java.util.function.Supplier;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import static com.witness.backend.explanation.service.ExplanationFailure.Code.*;

/** Nonwaiting cross-instance admission; session locks, not rows or a persisted explanation queue. */
@Component
@Profile("!init")
public class ExplanationAdmission {
    private final DataSource dataSource;
    private final int engineKey;
    public ExplanationAdmission(DataSource dataSource,
            @Value("${witness.engine.base-url:http://localhost:8000}") String engineUrl) {
        this.dataSource = dataSource; this.engineKey = engineUrl.hashCode();
    }

    public <T> T run(UUID userId, Supplier<T> action) {
        // Hash collisions only deny capacity; they never authorize access or expose another user's result.
        int userKey = userId.hashCode();
        try (Connection connection = dataSource.getConnection()) {
            boolean user = false, engine = false;
            try {
                user = lock(connection, "pg_try_advisory_lock", 918750014, userKey);
                if (!user) throw new ExplanationFailure(EXPLANATION_BUSY);
                engine = lock(connection, "pg_try_advisory_lock", 918750015, engineKey);
                if (!engine) throw new ExplanationFailure(EXPLANATION_BUSY);
                return action.get();
            } finally {
                try {
                    if (engine && !lock(connection, "pg_advisory_unlock", 918750015, engineKey)) throw new SQLException();
                    if (user && !lock(connection, "pg_advisory_unlock", 918750014, userKey)) throw new SQLException();
                } catch (SQLException e) {
                    // Never return a pooled session holding an advisory lock.
                    connection.abort(Runnable::run);
                    throw new ExplanationFailure(ENGINE_UNAVAILABLE);
                }
            }
        } catch (SQLException e) { throw new ExplanationFailure(ENGINE_UNAVAILABLE); }
    }

    private static boolean lock(Connection connection, String function, int namespace, int key) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("SELECT " + function + "(?, ?)")) {
            statement.setInt(1, namespace); statement.setInt(2, key); statement.setQueryTimeout(1);
            try (var rows = statement.executeQuery()) { return rows.next() && rows.getBoolean(1); }
        }
    }
}
