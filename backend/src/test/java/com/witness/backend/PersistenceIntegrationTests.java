package com.witness.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisArtifact;
import com.witness.backend.analysis.repository.AnalysisArtifactRepository;
import com.witness.backend.analysis.model.AnalysisEvent;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.model.ArtifactKind;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.audit.model.AuditLog;
import com.witness.backend.audit.repository.AuditLogRepository;
import com.witness.backend.audit.model.AuditOutcome;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.explanation.model.AnalysisFeatureImportance;
import com.witness.backend.explanation.repository.AnalysisFeatureImportanceRepository;
import com.witness.backend.explanation.model.FeatureImportanceScope;
import com.witness.backend.explanation.model.ShapExplanation;
import com.witness.backend.explanation.repository.ShapExplanationRepository;
import com.witness.backend.explanation.model.ShapOutputSpace;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.net.InetAddress;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.flywaydb.core.api.MigrationVersion;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Verifies Flyway migrations, Hibernate mappings, and PostgreSQL constraints
 * against an isolated PostgreSQL 16 container.
 */
@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest
class PersistenceIntegrationTests {

    private static final String SHA256 = "a".repeat(64);

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_test")
            .withUsername("witness_test")
            .withPassword("witness_test");

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private CaptureRepository captureRepository;

    @Autowired
    private ModelVersionRepository modelVersionRepository;

    @Autowired
    private ModelEvaluationRepository modelEvaluationRepository;

    @Autowired
    private AnalysisRepository analysisRepository;

    @Autowired
    private AnalysisEventRepository analysisEventRepository;

    @Autowired
    private FlowPredictionRepository flowPredictionRepository;

    @Autowired
    private AnalysisArtifactRepository analysisArtifactRepository;

    @Autowired
    private ShapExplanationRepository shapExplanationRepository;

    @Autowired
    private AnalysisFeatureImportanceRepository analysisFeatureImportanceRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @DynamicPropertySource
    static void configurePostgres(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Test
    void appliesEveryMigrationAndCreatesAllPersistenceTablesAndMetricsView() {
        Set<String> businessTables = Set.of(
                "users",
                "captures",
                "model_versions",
                "model_evaluations",
                "analyses",
                "analysis_events",
                "flow_predictions",
                "shap_explanations",
                "analysis_feature_importance",
                "analysis_artifacts",
                "audit_logs");

        List<String> actualTables = jdbcTemplate.queryForList(
                "SELECT table_name FROM information_schema.tables "
                        + "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
                String.class);

        assertTrue(actualTables.containsAll(businessTables));
        assertEquals(12, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE success", Integer.class));
        assertEquals(1, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.views "
                        + "WHERE table_schema = current_schema() AND table_name = 'model_evaluation_metrics'",
                Integer.class));
    }

    @Test
    void persistsUuidAndIdentityKeysJsonbInetEnumsAndEvaluationMetrics() throws Exception {
        User user = userRepository.saveAndFlush(new User(
                " Analyst@Example.org ", "encoded-test-hash", "Amina", "Example", UserRole.USER));
        ModelVersion inactiveModel = activeModel("v-test-1");
        inactiveModel.deactivate();
        ModelVersion model = modelVersionRepository.saveAndFlush(inactiveModel);
        Capture capture = captureRepository.saveAndFlush(new Capture(
                user.getId(), "sample.pcapng", CaptureFormat.PCAPNG, "captures/sample.pcapng", 1024, SHA256));
        markAvailableForAnalysis(capture);
        Analysis analysis = analysisRepository.saveAndFlush(new Analysis(
                capture.getId(), user.getId(), model.getId(), Instant.now().plusSeconds(600)));
        AnalysisEvent event = analysisEventRepository.save(new AnalysisEvent(
                analysis.getId(), 0, AnalysisStatus.PENDING, Instant.now()));
        FlowPrediction prediction = flowPredictionRepository.saveAndFlush(new FlowPrediction(
                analysis.getId(),
                0,
                "flow-0",
                InetAddress.getByName("192.0.2.10"),
                InetAddress.getByName("2001:db8::10"),
                443,
                53000,
                (short) 6,
                Instant.now(),
                PredictionLabel.MALICIOUS,
                0.97));
        ShapExplanation explanation = shapExplanationRepository.saveAndFlush(new ShapExplanation(
                prediction.getId(),
                "0.54.1",
                ShapOutputSpace.RAW,
                PredictionLabel.MALICIOUS,
                -0.3,
                1.9,
                Map.of("bytes_per_second", 0.24, "duration", -0.05),
                true));
        AnalysisFeatureImportance importance = analysisFeatureImportanceRepository.saveAndFlush(
                new AnalysisFeatureImportance(
                        analysis.getId(),
                        "0.54.1",
                        ShapOutputSpace.RAW,
                        FeatureImportanceScope.ALL_FLOWS,
                        1,
                        Map.of("method", "all flows"),
                        Map.of("bytes_per_second", 0.24)));
        AnalysisArtifact artifact = analysisArtifactRepository.saveAndFlush(new AnalysisArtifact(
                analysis.getId(), ArtifactKind.PREDICTIONS, "analyses/results.json", 32, SHA256));
        ModelEvaluation evaluation = modelEvaluationRepository.saveAndFlush(new ModelEvaluation(
                model.getId(),
                "validation",
                "2026-01",
                "stratified holdout",
                Map.of("seed", 17),
                0.5,
                10,
                90,
                1,
                2,
                0.97,
                0.94));
        AuditLog auditLog = auditLogRepository.save(new AuditLog(
                user.getId(),
                "ANALYSIS_REQUESTED",
                "analysis",
                analysis.getId(),
                AuditOutcome.SUCCESS,
                Map.of("source", "integration-test")));

        assertEquals("analyst@example.org", user.getEmail());
        assertEquals(AnalysisStatus.PENDING, analysis.getStatus());
        assertEquals(0, event.getId().getStatusVersion());
        assertNotNull(prediction.getId());
        assertNotNull(auditLog.getId());
        assertEquals(
                model.getFeatureSchema(),
                modelVersionRepository.findById(model.getId()).orElseThrow().getFeatureSchema());
        assertEquals(PredictionLabel.MALICIOUS,
                flowPredictionRepository.findById(prediction.getId()).orElseThrow().getPredictedLabel());
        assertEquals("2001:db8:0:0:0:0:0:10",
                flowPredictionRepository.findById(prediction.getId()).orElseThrow().getDestinationIp().getHostAddress());
        ShapExplanation storedExplanation = shapExplanationRepository.findById(prediction.getId()).orElseThrow();
        assertEquals("0.54.1", storedExplanation.getShapVersion());
        assertTrue(storedExplanation.getContributions().containsKey("bytes_per_second"));
        assertEquals(1, analysisFeatureImportanceRepository.findById(analysis.getId()).orElseThrow().getSampleSize());
        assertEquals(artifact.getId(), analysisArtifactRepository.findById(artifact.getId()).orElseThrow().getId());
        assertEquals("integration-test",
                auditLogRepository.findById(auditLog.getId()).orElseThrow().getDetails().get("source"));

        Double accuracy = jdbcTemplate.queryForObject(
                "SELECT accuracy FROM model_evaluation_metrics WHERE id = ?", Double.class, evaluation.getId());
        assertNotNull(accuracy);
        assertEquals(100.0 / 103.0, accuracy, 0.0000001);

        ModelEvaluation zeroCounts = modelEvaluationRepository.saveAndFlush(new ModelEvaluation(
                model.getId(), "empty", "1", "empty split", Map.of(), 0.5, 0, 0, 0, 0, null, null));
        Map<String, Object> undefinedMetrics = jdbcTemplate.queryForMap(
                "SELECT accuracy, precision, recall, f1_score FROM model_evaluation_metrics WHERE id = ?",
                zeroCounts.getId());
        assertNull(undefinedMetrics.get("accuracy"));
        assertNull(undefinedMetrics.get("precision"));
        assertNull(undefinedMetrics.get("recall"));
        assertNull(undefinedMetrics.get("f1_score"));
        assertFalse(model.getFeatureSchema().isEmpty());
        assertEquals(1, analysisEventRepository
                .findAllByIdAnalysisIdOrderByIdStatusVersion(analysis.getId()).size());

        assertThrows(DataIntegrityViolationException.class,
                () -> flowPredictionRepository.deleteById(prediction.getId()));
        assertThrows(DataIntegrityViolationException.class,
                () -> captureRepository.deleteById(capture.getId()));
        assertThrows(DataIntegrityViolationException.class,
                () -> modelVersionRepository.deleteById(model.getId()));
        assertThrows(DataIntegrityViolationException.class,
                () -> analysisRepository.deleteById(analysis.getId()));
    }

    @Test
    void rejectsCaseInsensitiveDuplicatesInvalidOwnershipAndInvalidProbabilities() {
        User owner = userRepository.saveAndFlush(new User(
                "owner@example.org", "encoded-test-hash", "Owner", "One", UserRole.USER));
        User otherUser = userRepository.saveAndFlush(new User(
                "other@example.org", "encoded-test-hash", "Other", "Two", UserRole.USER));

        Instant now = Instant.now();
        assertThrows(DataIntegrityViolationException.class, () -> jdbcTemplate.update(
                "INSERT INTO users (id, email, password_hash, first_name, last_name, role, active, created_at, updated_at) "
                        + "VALUES (?, 'OWNER@EXAMPLE.ORG', 'encoded-test-hash', 'Duplicate', 'Email', 'USER', TRUE, ?, ?)",
                UUID.randomUUID(), Timestamp.from(now), Timestamp.from(now)));

        ModelVersion model = modelVersionRepository.saveAndFlush(activeModel("v-constraints-1"));
        Capture capture = captureRepository.saveAndFlush(new Capture(
                owner.getId(), "owner.pcap", CaptureFormat.PCAP, "captures/owner.pcap", 128, SHA256));
        markAvailableForAnalysis(capture);
        Analysis analysis = analysisRepository.saveAndFlush(
                new Analysis(capture.getId(), owner.getId(), model.getId(), null));

        assertThrows(DataIntegrityViolationException.class, () -> jdbcTemplate.update(
                "INSERT INTO analyses (id, capture_id, requested_by, model_version_id, status, status_version, created_at) "
                        + "VALUES (?, ?, ?, ?, 'PENDING', 0, ?)",
                UUID.randomUUID(), capture.getId(), otherUser.getId(), model.getId(), Timestamp.from(Instant.now())));

        assertThrows(DataIntegrityViolationException.class, () -> jdbcTemplate.update(
                "INSERT INTO analyses (id, capture_id, requested_by, model_version_id, status, status_version, "
                        + "created_at, total_flows, benign_flows, malicious_flows) "
                        + "VALUES (?, ?, ?, ?, 'COMPLETED', 0, ?, 7, 3, 3)",
                UUID.randomUUID(), capture.getId(), owner.getId(), model.getId(), Timestamp.from(Instant.now())));

        assertThrows(DataIntegrityViolationException.class, () -> jdbcTemplate.update(
                "INSERT INTO flow_predictions (analysis_id, flow_index, predicted_label, malicious_probability) "
                        + "VALUES (?, 0, 'MALICIOUS', 1.01)",
                analysis.getId()));

        assertThrows(DataIntegrityViolationException.class,
                () -> modelVersionRepository.saveAndFlush(activeModel("v-constraints-2")));
        assertThrows(DataIntegrityViolationException.class, () -> userRepository.deleteById(owner.getId()));

        AuditLog systemRelatedRecord = auditLogRepository.save(new AuditLog(
                otherUser.getId(), "TEST_ACTION", null, null, AuditOutcome.SUCCESS, Map.of()));
        userRepository.deleteById(otherUser.getId());
        assertNull(auditLogRepository.findById(systemRelatedRecord.getId()).orElseThrow().getActorId());
    }

    private static ModelVersion activeModel(String version) {
        return new ModelVersion(
                version,
                "CATBOOST",
                "models/" + version + ".cbm",
                SHA256,
                "CICFlowMeter",
                "0.5.0",
                Map.of("idleTimeoutSeconds", 60),
                Map.of("fields", List.of("duration", "bytes_per_second")),
                "1",
                SHA256,
                "training-data",
                "1",
                0.5,
                true);
    }

    @Test
    void pendingCaptureCannotBeSelectedForAnalysis() {
        User user = userRepository.saveAndFlush(new User(
                "pending-capture@example.org", "encoded-test-hash", "Pending", "Capture", UserRole.USER));
        ModelVersion inactiveModel = activeModel("v-pending-capture");
        inactiveModel.deactivate();
        ModelVersion model = modelVersionRepository.saveAndFlush(inactiveModel);
        Capture capture = captureRepository.saveAndFlush(new Capture(
                user.getId(), "pending.pcap", CaptureFormat.PCAP, "captures/pending.pcap", 64, SHA256));

        assertEquals(CaptureStatus.PENDING_VALIDATION, capture.getStatus());
        assertThrows(DataIntegrityViolationException.class, () -> analysisRepository.saveAndFlush(
                new Analysis(capture.getId(), user.getId(), model.getId(), null)));
    }

    @Test
    void concurrentStatusChangePreventsNewAnalysis() throws Exception {
        User user = userRepository.saveAndFlush(new User(
                "concurrent-capture@example.org", "encoded-test-hash", "Concurrent", "Capture", UserRole.USER));
        ModelVersion inactiveModel = activeModel("v-concurrent-capture");
        inactiveModel.deactivate();
        ModelVersion model = modelVersionRepository.saveAndFlush(inactiveModel);
        Capture capture = captureRepository.saveAndFlush(new Capture(
                user.getId(), "concurrent.pcap", CaptureFormat.PCAP, "captures/concurrent.pcap", 64, SHA256));
        markAvailableForAnalysis(capture);

        ExecutorService executor = Executors.newSingleThreadExecutor();
        AtomicInteger insertBackendPid = new AtomicInteger();
        try (Connection statusChange = dataSource.getConnection()) {
            statusChange.setAutoCommit(false);
            try (var update = statusChange.prepareStatement(
                    "UPDATE captures SET status = 'PENDING_VALIDATION' WHERE id = ?")) {
                update.setObject(1, capture.getId());
                update.executeUpdate();
            }

            Future<String> insertion = executor.submit(() -> {
                try (Connection connection = dataSource.getConnection()) {
                    try (var pidQuery = connection.prepareStatement("SELECT pg_backend_pid()");
                            var result = pidQuery.executeQuery()) {
                        result.next();
                        insertBackendPid.set(result.getInt(1));
                    }
                    try (var insert = connection.prepareStatement(
                            "INSERT INTO analyses (id, capture_id, requested_by, model_version_id, "
                                    + "status, status_version, created_at) VALUES (?, ?, ?, ?, 'PENDING', 0, ?)")) {
                        insert.setObject(1, UUID.randomUUID());
                        insert.setObject(2, capture.getId());
                        insert.setObject(3, user.getId());
                        insert.setObject(4, model.getId());
                        insert.setTimestamp(5, Timestamp.from(Instant.now()));
                        insert.executeUpdate();
                    }
                    return "INSERTED";
                } catch (SQLException failure) {
                    return failure.getSQLState();
                }
            });

            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            boolean waitingForCapture = false;
            while (System.nanoTime() < deadline && !waitingForCapture) {
                int pid = insertBackendPid.get();
                if (pid != 0) {
                    waitingForCapture = Boolean.TRUE.equals(jdbcTemplate.queryForObject(
                            "SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = ?",
                            Boolean.class, pid));
                }
                if (!waitingForCapture) {
                    Thread.sleep(20);
                }
            }
            assertTrue(waitingForCapture, "analysis insert should wait for the capture status update");
            statusChange.commit();
            assertEquals("23514", insertion.get(5, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void versionSevenMigrationPreservesExistingCaptureRecordsAndStatus() {
        String schema = "capture_upgrade_" + UUID.randomUUID().toString().replace("-", "");
        String baseJdbcUrl = POSTGRES.getJdbcUrl();
        String querySeparator = baseJdbcUrl.contains("?") ? "&" : "?";
        String jdbcUrl = baseJdbcUrl + querySeparator + "currentSchema=" + schema;
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                jdbcUrl, POSTGRES.getUsername(), POSTGRES.getPassword());

        Flyway.configure()
                .dataSource(dataSource)
                .schemas(schema)
                .defaultSchema(schema)
                .locations("classpath:db/migration")
                .target(MigrationVersion.fromVersion("6"))
                .load()
                .migrate();

        JdbcTemplate legacyDatabase = new JdbcTemplate(dataSource);
        UUID ownerId = UUID.randomUUID();
        UUID captureId = UUID.randomUUID();
        Timestamp createdAt = Timestamp.from(Instant.now());
        legacyDatabase.update(
                "INSERT INTO users (id, email, password_hash, first_name, last_name, role, active, created_at, updated_at) "
                        + "VALUES (?, ?, ?, ?, ?, 'USER', TRUE, ?, ?)",
                ownerId, "legacy-capture@example.org", "encoded-test-hash", "Legacy", "Owner", createdAt, createdAt);
        legacyDatabase.update(
                "INSERT INTO captures (id, owner_id, original_filename, file_format, storage_key, size_bytes, sha256, "
                        + "status, created_at) VALUES (?, ?, ?, 'PCAP', ?, 64, ?, 'AVAILABLE', ?)",
                captureId, ownerId, "legacy.pcap", "legacy/legacy.pcap", SHA256, createdAt);

        Flyway.configure()
                .dataSource(dataSource)
                .schemas(schema)
                .defaultSchema(schema)
                .locations("classpath:db/migration")
                .load()
                .migrate();

        assertEquals(1, legacyDatabase.queryForObject(
                "SELECT COUNT(*) FROM captures WHERE id = ? AND status = 'AVAILABLE'", Integer.class, captureId));
        assertEquals("7", legacyDatabase.queryForObject(
                "SELECT version FROM flyway_schema_history WHERE description = 'add pending validation capture status' "
                        + "AND success",
                String.class));
    }

    @Test
    void versionTenMigrationRefusesExistingDuplicateOpenAnalysesWithoutChangingThem() {
        String schema = "analysis_upgrade_" + UUID.randomUUID().toString().replace("-", "");
        String baseJdbcUrl = POSTGRES.getJdbcUrl();
        String jdbcUrl = baseJdbcUrl + (baseJdbcUrl.contains("?") ? "&" : "?") + "currentSchema=" + schema;
        DriverManagerDataSource upgradeDataSource = new DriverManagerDataSource(
                jdbcUrl, POSTGRES.getUsername(), POSTGRES.getPassword());

        Flyway.configure().dataSource(upgradeDataSource).schemas(schema).defaultSchema(schema)
                .locations("classpath:db/migration").target(MigrationVersion.fromVersion("9"))
                .load().migrate();

        JdbcTemplate upgrade = new JdbcTemplate(upgradeDataSource);
        UUID ownerId = UUID.randomUUID();
        UUID captureId = UUID.randomUUID();
        UUID modelId = UUID.randomUUID();
        Timestamp createdAt = Timestamp.from(Instant.now());
        upgrade.update("INSERT INTO users (id, email, password_hash, first_name, last_name, role, active, "
                        + "created_at, updated_at) VALUES (?, ?, 'hash', 'Test', 'Owner', 'USER', TRUE, ?, ?)",
                ownerId, UUID.randomUUID() + "@example.test", createdAt, createdAt);
        upgrade.update("INSERT INTO captures (id, owner_id, original_filename, file_format, storage_key, "
                        + "size_bytes, sha256, status, created_at) VALUES (?, ?, 'sample.pcap', 'PCAP', ?, 64, ?, "
                        + "'AVAILABLE', ?)", captureId, ownerId, UUID.randomUUID() + ".pcap", SHA256, createdAt);
        upgrade.update("INSERT INTO model_versions (id, version, algorithm, artifact_key, artifact_sha256, "
                        + "extractor_name, extractor_version, extractor_config, feature_schema, preprocessing_version, "
                        + "preprocessing_sha256, training_dataset, training_dataset_version, decision_threshold, "
                        + "active, created_at) VALUES (?, ?, 'CATBOOST', 'models/model.cbm', ?, 'CICFlowMeter', "
                        + "'0.5.0', '{}'::jsonb, '{}'::jsonb, '1', ?, 'dataset', '1', 0.5, TRUE, ?)",
                modelId, UUID.randomUUID().toString(), SHA256, SHA256, createdAt);
        for (int i = 0; i < 2; i++) {
            upgrade.update("INSERT INTO analyses (id, capture_id, requested_by, model_version_id, status, "
                            + "status_version, created_at) VALUES (?, ?, ?, ?, 'PENDING', 0, ?)",
                    UUID.randomUUID(), captureId, ownerId, modelId, createdAt);
        }

        assertThrows(FlywayException.class, () -> Flyway.configure()
                .dataSource(upgradeDataSource).schemas(schema).defaultSchema(schema)
                .locations("classpath:db/migration").load().migrate());
        assertEquals(2, upgrade.queryForObject(
                "SELECT COUNT(*) FROM analyses WHERE capture_id = ? AND status = 'PENDING'",
                Integer.class, captureId));
        assertEquals(0, upgrade.queryForObject(
                "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = ? AND indexname = 'uq_analyses_open_capture'",
                Integer.class, schema));
    }

    private void markAvailableForAnalysis(Capture capture) {
        jdbcTemplate.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
    }
}
