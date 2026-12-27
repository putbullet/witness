package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.dto.AnalysisResponse;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.analysis.service.AnalysisClaim;
import com.witness.backend.analysis.service.AnalysisEngineClient;
import com.witness.backend.analysis.service.AnalysisLifecycleService;
import com.witness.backend.analysis.service.AnalysisResultService;
import com.witness.backend.analysis.service.AnalysisSubmissionService;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.capture.repository.CaptureValidationRepository;
import com.witness.backend.capture.repository.ValidationClaim;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;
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
 * Independent WIT-63 verification across real capture validation, analysis lifecycle transitions,
 * persisted predictions, platform aggregates, filtered results, CSV exports, and derived SQL views.
 */
@Testcontainers
@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class DataAndExportConsistencyIntegrationTests {

    private static final String PASSWORD = "StrongPassword123!";
    private static final String SHA = "c".repeat(64);
    private static final String MODEL_VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0";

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
    @Autowired AuthenticatedUserResolver userResolver;
    @Autowired CaptureRepository captures;
    @Autowired CaptureValidationRepository captureValidation;
    @Autowired ModelVersionRepository versions;
    @Autowired ModelEvaluationRepository evaluations;
    @Autowired AnalysisRepository analyses;
    @Autowired FlowPredictionRepository predictions;
    @Autowired AnalysisSubmissionService submissions;
    @Autowired AnalysisLifecycleService lifecycle;
    @Autowired AnalysisResultService results;
    @Autowired JdbcTemplate jdbc;

    private User admin;
    private User ownerA;
    private User ownerB;
    private ModelVersion model;
    private UUID completedAnalysisA;

    @BeforeEach
    void setupControlledDataset() {
        predictions.deleteAll();
        jdbc.update("DELETE FROM analysis_events");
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
                MODEL_VERSION,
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

        // Capture states via authentic validation lifecycle:
        // capA -> AVAILABLE, capB -> AVAILABLE, capRejected -> REJECTED, capPending -> PENDING_VALIDATION
        Capture capA = captures.saveAndFlush(new Capture(ownerA.getId(), "corp-wan.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 256, SHA));
        ValidationClaim claimA = captureValidation.claimNext(3);
        assertThat(claimA).isNotNull();
        assertThat(claimA.id()).isEqualTo(capA.getId());
        assertThat(captureValidation.completeSuccess(claimA, "scapy-2.6", 128L)).isTrue();

        Capture capB = captures.saveAndFlush(new Capture(ownerB.getId(), "lan-lab.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 256, SHA));
        ValidationClaim claimB = captureValidation.claimNext(3);
        assertThat(claimB).isNotNull();
        assertThat(claimB.id()).isEqualTo(capB.getId());
        assertThat(captureValidation.completeSuccess(claimB, "scapy-2.6", 64L)).isTrue();

        Capture capRejected = captures.saveAndFlush(new Capture(ownerA.getId(), "bad.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        ValidationClaim claimRejected = captureValidation.claimNext(3);
        assertThat(claimRejected).isNotNull();
        assertThat(claimRejected.id()).isEqualTo(capRejected.getId());
        assertThat(captureValidation.completeFailure(
                claimRejected, CaptureStatus.REJECTED, "scapy-2.6", 0L, "INVALID_CAPTURE_HEADER", false)).isTrue();

        // Remains in PENDING_VALIDATION naturally
        captures.saveAndFlush(new Capture(ownerB.getId(), "wait.pcap", CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));

        AuthenticatedUser authA = userResolver.resolve(ownerA.getEmail()).orElseThrow();
        AuthenticatedUser authB = userResolver.resolve(ownerB.getEmail()).orElseThrow();

        // Analysis 1 (ownerA): submitted -> claimed -> completed with 62 flows (37 BENIGN, 25 MALICIOUS) across 2 pages (50 + 12)
        AnalysisResponse submittedA1 = submissions.submit(new AnalysisRequest(capA.getId()), authA);
        completedAnalysisA = submittedA1.id();
        AnalysisClaim analysisClaimA1 = lifecycle.claimNext();
        assertThat(analysisClaimA1).isNotNull();
        assertThat(analysisClaimA1.id()).isEqualTo(completedAnalysisA);

        List<AnalysisEngineClient.Prediction> flowsA1 = IntStream.range(0, 62).mapToObj(i -> {
            boolean benign = i < 37;
            String src = (i == 5) ? null : ((i % 10 == 0) ? "10.10.10.42" : "192.0.2.5");
            String dst = (i == 5) ? null : "192.0.2.5";
            String obsId = (i == 0) ? "=REF-0" : "flow-ref-" + i;
            return new AnalysisEngineClient.Prediction(
                    obsId,
                    (long) i,
                    benign ? "normal" : "suspicious",
                    benign ? "BENIGN" : "MALICIOUS",
                    benign ? "BENIGN" : "ATTACK",
                    benign ? 0.88 : 0.91,
                    benign ? 0.12 : 0.91,
                    src,
                    dst,
                    1000 + i,
                    443,
                    (short) 6,
                    Instant.parse("2026-12-27T10:00:00Z").plusSeconds(i).toString());
        }).toList();
        lifecycle.complete(analysisClaimA1, 37, 25, results,
                new AnalysisEngineClient.ClassificationResponse(MODEL_VERSION, 62, 37, 25, true, flowsA1));
        assertThat(analyses.findById(completedAnalysisA).orElseThrow().getStatus()).isEqualTo(AnalysisStatus.COMPLETED);

        // Analysis 2 (ownerB): submitted -> claimed -> completed with 5 flows (3 BENIGN, 2 MALICIOUS)
        AnalysisResponse submittedB = submissions.submit(new AnalysisRequest(capB.getId()), authB);
        AnalysisClaim analysisClaimB = lifecycle.claimNext();
        assertThat(analysisClaimB).isNotNull();
        assertThat(analysisClaimB.id()).isEqualTo(submittedB.id());

        List<AnalysisEngineClient.Prediction> flowsB = IntStream.range(0, 5).mapToObj(i -> {
            boolean benign = i < 3;
            return new AnalysisEngineClient.Prediction(
                    "bob-" + i,
                    (long) i,
                    benign ? "normal" : "suspicious",
                    benign ? "BENIGN" : "MALICIOUS",
                    benign ? "BENIGN" : "ATTACK",
                    0.9,
                    benign ? 0.1 : 0.9,
                    "192.0.2.5",
                    "192.0.2.5",
                    2000 + i,
                    80,
                    (short) 6,
                    Instant.parse("2026-12-27T10:00:10Z").plusSeconds(i).toString());
        }).toList();
        lifecycle.complete(analysisClaimB, 3, 2, results,
                new AnalysisEngineClient.ClassificationResponse(MODEL_VERSION, 5, 3, 2, true, flowsB));

        // Analysis 3 (ownerA): submitted -> claimed -> FAILED (must NOT contribute flows to /api/admin/statistics sums)
        AnalysisResponse submittedA3 = submissions.submit(new AnalysisRequest(capA.getId()), authA);
        AnalysisClaim analysisClaimA3 = lifecycle.claimNext();
        assertThat(analysisClaimA3).isNotNull();
        assertThat(analysisClaimA3.id()).isEqualTo(submittedA3.id());
        lifecycle.fail(analysisClaimA3, "ENGINE_TIMEOUT");
        assertThat(analyses.findById(submittedA3.id()).orElseThrow().getStatus()).isEqualTo(AnalysisStatus.FAILED);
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

        // Filter normal + search by IP 10.10.10.42 via X-Witness-Search header: rows 0, 10, 20, 30 -> 4 rows
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results")
                        .session(sessionA)
                        .param("filter", "normal")
                        .header("X-Witness-Search", "10.10.10.42"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Witness-Search-Applied", "true"))
                .andExpect(jsonPath("$.totalFlows").value(62))
                .andExpect(jsonPath("$.benignFlows").value(37))
                .andExpect(jsonPath("$.maliciousFlows").value(25))
                .andExpect(jsonPath("$.totalElements").value(4))
                .andExpect(jsonPath("$.predictions.length()").value(4));

        // Search on NULL-IP row observation ID ("flow-ref-5") still succeeds
        mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results")
                        .session(sessionA)
                        .param("filter", "normal")
                        .header("X-Witness-Search", "flow-ref-5"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Witness-Search-Applied", "true"))
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.predictions[0].sourceIp").doesNotExist());

        // Filtered CSV export must match the exact 4 rows and sanitize leading '=' formula character
        MvcResult filteredCsvResult = mvc.perform(get("/api/analyses/" + completedAnalysisA + "/results/export.csv")
                        .session(sessionA)
                        .param("filter", "normal")
                        .header("X-Witness-Search", "10.10.10.42"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Witness-Search-Applied", "true"))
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
        String headerName = JsonPath.read(csrfBody, "$.headerName");
        String token = JsonPath.read(csrfBody, "$.token");
        MvcResult result = mvc.perform(post("/api/auth/login")
                        .session(session)
                        .header(headerName, token)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", email)
                        .param("password", PASSWORD))
                .andExpect(status().isNoContent())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }
}
