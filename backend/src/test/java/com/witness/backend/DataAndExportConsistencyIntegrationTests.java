package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Independent WIT-63 verification across persisted records, platform aggregates,
 * filtered results, CSV exports, and derived SQL views using a controlled dataset.
 */
@Testcontainers
@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class DataAndExportConsistencyIntegrationTests {

    private static final String PASSWORD = "StrongPassword123!";
    private static final String SHA = "c".repeat(64);

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"));

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired MockMvc mvc;
    @Autowired PasswordEncoder encoder;
    @Autowired UserRepository users;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository versions;
    @Autowired ModelEvaluationRepository evaluations;
    @Autowired AnalysisRepository analyses;
    @Autowired FlowPredictionRepository predictions;
    @Autowired JdbcTemplate jdbc;

    private User admin;
    private User ownerA;
    private User ownerB;
    private ModelVersion model;
    private UUID completedAnalysisA;

    @BeforeEach
    void setupControlledDataset() throws Exception {
        predictions.deleteAll();
        analyses.deleteAll();
        captures.deleteAll();
        evaluations.deleteAll();
        versions.deleteAll();
        users.deleteAll();

        admin = users.saveAndFlush(new User("admin-wit63@witness.test", encoder.encode(PASSWORD), "Admin", "Audit", UserRole.ADMIN));
        ownerA = users.saveAndFlush(new User("alice-wit63@witness.test", encoder.encode(PASSWORD), "Alice", "User", UserRole.USER));
        ownerB = users.saveAndFlush(new User("bob-wit63@witness.test", encoder.encode(PASSWORD), "Bob", "User", UserRole.USER));
        User inactiveUser = users.saveAndFlush(new User("inactive-wit63@witness.test", encoder.encode(PASSWORD), "Inactive", "User", UserRole.USER));
        jdbc.update("UPDATE users SET active = false WHERE id = ?", inactiveUser.getId());

        model = versions.saveAndFlush(new ModelVersion(
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
                "CATBOOST",
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm",
                SHA,
                "cicflowmeter",
                "0.5.0",
                Map.of("profile", "witness_v1_2"),
                Map.of("fields", List.of("Flow Duration")),
                "median-imputer-v1",
                SHA,
                "Controlled Reference Dataset",
                "1.2.0",
                0.54,
                true));

        evaluations.saveAndFlush(new ModelEvaluation(
                model.getId(), "ref-dataset", "1.2.0", "holdout",
                Map.of("partition", "test"), 0.54,
                21314, 3096, 15, 4398, 0.92322, 0.99060));
        evaluations.saveAndFlush(new ModelEvaluation(
                model.getId(), "zero-denom-edge", "1.2.0", "edge",
                Map.of("partition", "empty"), 0.54,
                0, 0, 0, 0, null, null));

        // Capture states: 1 AVAILABLE (ownerA), 1 AVAILABLE (ownerB), 1 REJECTED (ownerA), 1 PENDING_VALIDATION (ownerB)
        Capture capA = captures.saveAndFlush(new Capture(ownerA.getId(), "corp-wan.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 256, SHA));
        Capture capB = captures.saveAndFlush(new Capture(ownerB.getId(), "lan-lab.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 256, SHA));
        Capture capRejected = captures.saveAndFlush(new Capture(ownerA.getId(), "bad.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        Capture capPending = captures.saveAndFlush(new Capture(ownerB.getId(), "wait.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id IN (?, ?)", capA.getId(), capB.getId());
        jdbc.update("""
                UPDATE captures
                SET status = 'REJECTED',
                    validation_completed_at = NOW(),
                    validation_error_code = 'INVALID_CAPTURE_HEADER',
                    validation_retryable = FALSE
                WHERE id = ?
                """, capRejected.getId());
        jdbc.update("UPDATE captures SET status = 'PENDING_VALIDATION' WHERE id = ?", capPending.getId());

        // Analysis 1 (ownerA): COMPLETED with 62 flows (37 BENIGN, 25 MALICIOUS) across 2 pages (50 + 12)
        Instant base = Instant.parse("2026-12-27T10:00:00Z");
        Analysis a1 = new Analysis(capA.getId(), ownerA.getId(), model.getId(), null);
        a1.start(base, base.plusSeconds(120));
        a1.complete(base.plusSeconds(5), 37, 25);
        a1 = analyses.saveAndFlush(a1);
        completedAnalysisA = a1.getId();

        InetAddress ipMatch = InetAddress.getByName("10.10.10.42");
        InetAddress ipOther = InetAddress.getByName("192.0.2.5");
        for (int i = 0; i < 62; i++) {
            boolean benign = i < 37;
            // Include NULL sourceIp/destinationIp on row 5 and formula prefix on row 0 to check filter/export edge cases
            InetAddress src = (i == 5) ? null : ((i % 10 == 0) ? ipMatch : ipOther);
            InetAddress dst = (i == 5) ? null : ipOther;
            String obsId = (i == 0) ? "=REF-0" : "flow-ref-" + i;
            predictions.save(new FlowPrediction(
                    completedAnalysisA,
                    i,
                    obsId,
                    src,
                    dst,
                    1000 + i,
                    443,
                    (short) 6,
                    base.plusSeconds(i),
                    benign ? PredictionLabel.BENIGN : PredictionLabel.MALICIOUS,
                    benign ? 0.12 : 0.91,
                    benign ? "BENIGN" : "ATTACK",
                    benign ? 0.88 : 0.91));
        }
        predictions.flush();

        // Analysis 2 (ownerB): COMPLETED with 3 BENIGN, 2 MALICIOUS
        Analysis a2 = new Analysis(capB.getId(), ownerB.getId(), model.getId(), null);
        a2.start(base.plusSeconds(10), base.plusSeconds(120));
        a2.complete(base.plusSeconds(12), 3, 2);
        a2 = analyses.saveAndFlush(a2);
        for (int i = 0; i < 5; i++) {
            boolean benign = i < 3;
            predictions.save(new FlowPrediction(
                    a2.getId(), i, "bob-" + i, ipOther, ipOther, 2000 + i, 80, (short) 6, base.plusSeconds(i),
                    benign ? PredictionLabel.BENIGN : PredictionLabel.MALICIOUS, benign ? 0.1 : 0.9));
        }
        predictions.flush();

        // Analysis 3 (ownerA): FAILED (must NOT contribute flows to /api/admin/statistics normal/suspicious sums)
        Analysis a3 = new Analysis(capA.getId(), ownerA.getId(), model.getId(), null);
        a3.start(base.plusSeconds(20), base.plusSeconds(120));
        a3.fail(base.plusSeconds(25), "ENGINE_TIMEOUT");
        analyses.saveAndFlush(a3);
    }

    @Test
    void filteredApiPagesAndCsvExportsMatchPersistedRecordsAndTotals() throws Exception {
        MockHttpSession sessionA = login(ownerA.getEmail());
        MockHttpSession sessionB = login(ownerB.getEmail());

        // Owner A sees full 62 flows across 2 pages; global counts stay constant while filtered count changes
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results")
                        .session(sessionA)
                        .param("page", "1")
                        .param("filter", "all"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalPages").value(2))
                .andExpect(jsonPath("$.totalFlows").value(62))
                .andExpect(jsonPath("$.benignFlows").value(37))
                .andExpect(jsonPath("$.maliciousFlows").value(25))
                .andExpect(jsonPath("$.totalElements").value(62))
                .andExpect(jsonPath("$.predictions.length()").value(12));

        // Filter normal + search by IP 10.10.10.42: rows 0, 10, 20, 30 -> 4 rows (rows 40, 50, 60 are malicious)
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results")
                        .session(sessionA)
                        .param("filter", "normal")
                        .param("q", "10.10.10.42"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalFlows").value(62))
                .andExpect(jsonPath("$.benignFlows").value(37))
                .andExpect(jsonPath("$.maliciousFlows").value(25))
                .andExpect(jsonPath("$.totalElements").value(4))
                .andExpect(jsonPath("$.predictions.length()").value(4));

        // Search on NULL-IP row observation ID ("flow-ref-5") still succeeds
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results")
                        .session(sessionA)
                        .param("filter", "normal")
                        .param("q", "flow-ref-5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.predictions[0].sourceIp").doesNotExist());

        // Filtered CSV export must match the exact 4 rows and sanitize leading '=' formula character
        MvcResult filteredCsvResult = mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results/export.csv")
                        .session(sessionA)
                        .param("filter", "normal")
                        .param("q", "10.10.10.42"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.containsString("text/csv")))
                .andReturn();
        String filteredCsv = filteredCsvResult.getResponse().getContentAsString(StandardCharsets.UTF_8);
        String[] csvLines = filteredCsv.split("\r\n", -1);
        assertThat(csvLines[0]).isEqualTo("observation_id,classification,predicted_class,score");
        assertThat(csvLines[1]).startsWith("\"'=REF-0\",Normal,");
        // Header + 4 data rows + trailing empty after CRLF = 6
        assertThat(csvLines).hasSize(6);

        // Unfiltered CSV export contains all 62 flows
        String fullCsv = mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results/export.csv")
                        .session(sessionA)
                        .param("filter", "all"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(fullCsv.split("\r\n", -1)).hasSize(64);

        // Ownership isolation: ownerB receives 404 for both results and export.csv
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results").session(sessionB))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results/export.csv").session(sessionB))
                .andExpect(status().isNotFound());
    }

    @Test
    void platformAndAccountStatisticsAndSqlViewRemainMutuallyConsistent() throws Exception {
        MockHttpSession adminSession = login(admin.getEmail());

        // Platform statistics include ADMIN + USER accounts (3 active, 1 inactive), all 4 captures, all 3 analyses,
        // and flow sums ONLY across COMPLETED analyses (37+3 = 40 normal, 25+2 = 27 suspicious)
        mvc.perform(get("/api/admin/statistics").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(3))
                .andExpect(jsonPath("$.inactive").value(1))
                .andExpect(jsonPath("$.available").value(2))
                .andExpect(jsonPath("$.rejected").value(1))
                .andExpect(jsonPath("$.waiting").value(1))
                .andExpect(jsonPath("$.completed").value(2))
                .andExpect(jsonPath("$.failed").value(1))
                .andExpect(jsonPath("$.normal").value(40))
                .andExpect(jsonPath("$.suspicious").value(27));

        // Account statistics intentionally scope to USER role only (total=3, active=2, inactive=1, snapshot="3-2")
        MvcResult accountStats = mvc.perform(get("/api/admin/statistics/accounts").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(3))
                .andExpect(jsonPath("$.active").value(2))
                .andExpect(jsonPath("$.inactive").value(1))
                .andExpect(jsonPath("$.snapshot").value("3-2"))
                .andReturn();
        String snapshot = JsonPath.read(accountStats.getResponse().getContentAsString(), "$.snapshot");

        String accountCsv = mvc.perform(get("/api/admin/statistics/accounts/export.csv")
                        .session(adminSession)
                        .param("snapshot", snapshot))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        String[] accountLines = accountCsv.split("\r\n", -1);
        assertThat(accountLines[0]).isEqualTo("period,generated_at_utc,total_users,active_users,inactive_users");
        assertThat(accountLines[1]).endsWith(",3,2,1");

        // Stale snapshot returns 409 Conflict
        mvc.perform(get("/api/admin/statistics/accounts/export.csv")
                        .session(adminSession)
                        .param("snapshot", "99-0"))
                .andExpect(status().isConflict());

        // V6 PostgreSQL view model_evaluation_metrics matches reference formulas and nulls zero-denominator rows
        Map<String, Object> refRow = jdbc.queryForMap(
                "SELECT accuracy, precision, recall, f1_score FROM model_evaluation_metrics WHERE dataset_name = 'ref-dataset'");
        assertThat(((Number) refRow.get("accuracy")).doubleValue()).isCloseTo((21314.0 + 3096.0) / 28823.0, within(1e-12));
        assertThat(((Number) refRow.get("precision")).doubleValue()).isCloseTo(21314.0 / (21314.0 + 15.0), within(1e-12));
        assertThat(((Number) refRow.get("recall")).doubleValue()).isCloseTo(21314.0 / (21314.0 + 4398.0), within(1e-12));

        Map<String, Object> zeroRow = jdbc.queryForMap(
                "SELECT accuracy, precision, recall, f1_score FROM model_evaluation_metrics WHERE dataset_name = 'zero-denom-edge'");
        assertThat(zeroRow.get("accuracy")).isNull();
        assertThat(zeroRow.get("precision")).isNull();
        assertThat(zeroRow.get("recall")).isNull();
        assertThat(zeroRow.get("f1_score")).isNull();
    }

    private MockHttpSession login(String email) throws Exception {
        MockHttpSession session = new MockHttpSession();
        MvcResult csrfRes = mvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk())
                .andReturn();
        String csrfBody = csrfRes.getResponse().getContentAsString();
        MvcResult result = mvc.perform(post("/api/auth/login")
                        .session(session)
                        .header(JsonPath.read(csrfBody, "$.headerName"), JsonPath.read(csrfBody, "$.token"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", email)
                        .param("password", PASSWORD))
                .andExpect(status().isNoContent())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }
}
