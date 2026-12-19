package com.witness.backend;

import static org.junit.jupiter.api.Assertions.*;

import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.service.AnalysisClaim;
import com.witness.backend.analysis.service.AnalysisLifecycleService;
import com.witness.backend.analysis.service.AnalysisSubmissionService;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.MethodOrderer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import com.witness.backend.analysis.service.AnalysisSubmissionException;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AnalysisWorkflowIntegrationTests {
    private static final String SHA = "a".repeat(64);

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_analysis_test")
            .withUsername("witness_test")
            .withPassword("witness_test");

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired AnalysisSubmissionService submissions;
    @Autowired AnalysisLifecycleService lifecycle;
    @Autowired AnalysisRepository analyses;
    @Autowired AnalysisEventRepository events;
    @Autowired UserRepository users;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository versions;
    @Autowired ModelEvaluationRepository evaluations;
    @Autowired JdbcTemplate jdbc;

    @Test
    @Order(1)
    void submissionClaimAndFailureKeepHistoryConsistent() {
        Fixture fixture = fixture();
        var response = submissions.submit(new AnalysisRequest(fixture.captureId()), fixture.user());
        var pending = analyses.findById(response.id()).orElseThrow();
        assertEquals(AnalysisStatus.PENDING, pending.getStatus());
        assertEquals(0, pending.getStatusVersion());
        assertEquals(1, events.findAllByIdAnalysisIdOrderByIdStatusVersion(response.id()).size());
        assertThrows(AnalysisSubmissionException.class,
                () -> submissions.submit(new AnalysisRequest(fixture.captureId()), fixture.user()));
        assertEquals(1, analyses.findAllByCaptureIdOrderByCreatedAtDesc(fixture.captureId()).size());

        AnalysisClaim claim = lifecycle.claimNext();
        assertEquals(response.id(), claim.id());
        assertEquals(AnalysisStatus.RUNNING, analyses.findById(response.id()).orElseThrow().getStatus());
        assertEquals(2, events.findAllByIdAnalysisIdOrderByIdStatusVersion(response.id()).size());
        lifecycle.fail(claim, "ENGINE_UNAVAILABLE");
        var failed = analyses.findById(response.id()).orElseThrow();
        assertEquals(AnalysisStatus.FAILED, failed.getStatus());
        assertEquals(2, failed.getStatusVersion());
        assertEquals(3, events.findAllByIdAnalysisIdOrderByIdStatusVersion(response.id()).size());
        assertThrows(IllegalStateException.class, () -> lifecycle.fail(claim, "LATE_WORKER"));
    }

    @Test
    @Order(2)
    void concurrentSubmissionsCreateOneOpenAnalysisAndOneInitialEvent() throws Exception {
        Fixture fixture = fixture();
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> submitOutcome(fixture));
            var second = pool.submit(() -> submitOutcome(fixture));
            assertTrue(first.get(15, TimeUnit.SECONDS) ^ second.get(15, TimeUnit.SECONDS));
        }
        var stored = analyses.findAllByCaptureIdOrderByCreatedAtDesc(fixture.captureId());
        assertEquals(1, stored.size());
        assertEquals(1, events.findAllByIdAnalysisIdOrderByIdStatusVersion(stored.getFirst().getId()).size());
    }

    @Test
    @Order(3)
    void concurrentClaimsRespectRunningLimitAndExpiredRunIsFailedOnce() throws Exception {
        Fixture fixture = fixture();
        submissions.submit(new AnalysisRequest(fixture.captureId()), fixture.user());
        AnalysisClaim first;
        AnalysisClaim second;
        try (var pool = Executors.newFixedThreadPool(2)) {
            var one = pool.submit(lifecycle::claimNext);
            var two = pool.submit(lifecycle::claimNext);
            first = one.get(15, TimeUnit.SECONDS);
            second = two.get(15, TimeUnit.SECONDS);
        }
        // The configured default permits one running analysis across both connections.
        assertTrue((first == null) != (second == null));
        AnalysisClaim running = first != null ? first : second;
        assertEquals(1, analyses.countRunning());
        assertNull(lifecycle.claimNext());
        jdbc.update("UPDATE analyses SET deadline_at = started_at WHERE id = ?", running.id());
        assertTrue(lifecycle.failNextExpired());
        assertEquals(AnalysisStatus.FAILED, analyses.findById(running.id()).orElseThrow().getStatus());
        assertEquals(3, events.findAllByIdAnalysisIdOrderByIdStatusVersion(running.id()).size());
        assertFalse(lifecycle.failNextExpired());
        AnalysisClaim next = lifecycle.claimNext();
        assertNotNull(next);
        assertNotEquals(running.id(), next.id());
        assertEquals(1, analyses.countRunning());
    }

    private boolean submitOutcome(Fixture fixture) {
        try {
            submissions.submit(new AnalysisRequest(fixture.captureId()), fixture.user());
            return true;
        } catch (AnalysisSubmissionException exception) {
            assertEquals(AnalysisSubmissionException.Code.DUPLICATE_ANALYSIS, exception.getCode());
            return false;
        }
    }

    private Fixture fixture() {
        User owner = users.saveAndFlush(new User(UUID.randomUUID() + "@example.test", "hash", "Test", "User", UserRole.USER));
        Capture capture = captures.saveAndFlush(new Capture(owner.getId(), "capture.pcap", CaptureFormat.PCAP,
                UUID.randomUUID() + ".pcap", 64, SHA));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        if (versions.findByActiveTrue().isEmpty()) {
            ModelVersion model = versions.saveAndFlush(new ModelVersion(UUID.randomUUID().toString(), "CATBOOST",
                    "models/model.cbm", SHA, "CICFlowMeter", "0.5.0", Map.of(), Map.of(), "1", SHA,
                    "dataset", "1", 0.5, true));
            evaluations.saveAndFlush(new ModelEvaluation(model.getId(), "validation", "1", "holdout",
                    Map.of(), 0.5, 1, 1, 0, 0, 1.0, 1.0));
        }
        return new Fixture(capture.getId(), new AuthenticatedUser(owner.getId(), owner.getEmail(), "hash", true, List.of()));
    }

    private record Fixture(UUID captureId, AuthenticatedUser user) {}
}
