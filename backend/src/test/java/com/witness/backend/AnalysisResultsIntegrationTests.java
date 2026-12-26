package com.witness.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.analysis.service.AnalysisClaim;
import com.witness.backend.analysis.service.AnalysisEngineClient;
import com.witness.backend.analysis.service.AnalysisExecutionService;
import com.witness.backend.analysis.service.AnalysisLifecycleService;
import com.witness.backend.analysis.service.AnalysisResultService;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.net.InetAddress;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.IntStream;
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

@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
@AutoConfigureMockMvc
class AnalysisResultsIntegrationTests {
    private static final String PASSWORD = "TestLogin123!";
    private static final String SHA = "a".repeat(64);

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_results_test")
            .withUsername("witness_test")
            .withPassword("witness_test");

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired MockMvc mvc;
    @Autowired PasswordEncoder encoder;
    @Autowired UserRepository users;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository versions;
    @Autowired AnalysisRepository analyses;
    @Autowired AnalysisEventRepository events;
    @Autowired FlowPredictionRepository predictions;
    @Autowired AnalysisResultService results;
    @Autowired AnalysisExecutionService execution;
    @Autowired AnalysisLifecycleService lifecycle;
    @Autowired JdbcTemplate jdbc;

    @Test
    void completedPredictionsAreDurableAndOwnerOnlyAfterReconnection() throws Exception {
        Fixture fixture = fixture();
        assertFalse(results.isReady());
        assertFalse(execution.isReady());
        MockHttpSession firstSession = login(fixture.owner());
        Csrf csrf = csrf(firstSession);
        lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version()));
        mvc.perform(post("/api/auth/logout").session(firstSession)
                        .header(csrf.header(), csrf.token()))
                .andExpect(status().isNoContent());

        MockHttpSession reconnected = login(fixture.owner());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(reconnected))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisId").value(fixture.analysis().getId().toString()))
                .andExpect(jsonPath("$.captureId").value(fixture.capture().getId().toString()))
                .andExpect(jsonPath("$.modelVersionId").value(fixture.model().getId().toString()))
                .andExpect(jsonPath("$.modelVersion").value(fixture.version()))
                .andExpect(jsonPath("$.totalFlows").value(2))
                .andExpect(jsonPath("$.benignFlows").value(1))
                .andExpect(jsonPath("$.maliciousFlows").value(1))
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.predictions.length()").value(2))
                .andExpect(jsonPath("$.predictions[0].observationId").value("obs-0"))
                .andExpect(jsonPath("$.predictions[0].canonicalLabel").value("BENIGN"))
                .andExpect(jsonPath("$.predictions[0].predictedClass").value("Benign"))
                .andExpect(jsonPath("$.predictions[0].confidence").value(0.9))
                .andExpect(jsonPath("$.predictions[1].observationId").value("obs-1"))
                .andExpect(jsonPath("$.predictions[1].maliciousProbability").value(0.93));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(reconnected).param("page", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.predictions.length()").value(0));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(reconnected).param("page", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_RESULTS_PAGE"));
        assertEquals(2, predictions.countByAnalysisId(fixture.analysis().getId()));
        assertEquals(AnalysisStatus.COMPLETED,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());

        User other = user(UserRole.USER);
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(login(other)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"))
                .andExpect(jsonPath("$.predictions").doesNotExist());
        mvc.perform(get("/api/analyses/{id}/results", UUID.randomUUID())
                        .session(login(other)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId()))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(login(user(UserRole.ADMIN))))
                .andExpect(status().isForbidden());
    }

    @Test
    void failedInsertCannotMarkAnalysisCompletedOrExposePartialResults() throws Exception {
        Fixture fixture = fixture();
        predictions.saveAndFlush(new FlowPrediction(fixture.analysis().getId(), 1, "existing",
                null, null, null, null, null, null, PredictionLabel.BENIGN, 0.1));
        assertThrows(RuntimeException.class,
                () -> lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version())));
        assertEquals(1, predictions.countByAnalysisId(fixture.analysis().getId()));
        assertEquals(AnalysisStatus.RUNNING,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());
        assertEquals(0, events.findAllByIdAnalysisIdOrderByIdStatusVersion(fixture.analysis().getId()).size());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(login(fixture.owner())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
        lifecycle.fail(fixture.claim(), "EXECUTION_FAILED");
        assertEquals(AnalysisStatus.FAILED,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());
    }

    @Test
    void rejectsMalformedOrIncompletePredictionsBeforeWriting() {
        Fixture fixture = fixture();
        var invalid = new AnalysisEngineClient.ClassificationResponse(fixture.version(), 2, 1, 1, true,
                List.of(prediction("obs-0", 0L, "normal", "BENIGN", 0.1),
                        prediction("obs-0", 1L, "suspicious", "MALICIOUS", 0.93)));
        assertThrows(RuntimeException.class,
                () -> lifecycle.complete(fixture.claim(), 1, 1, results, invalid));
        assertEquals(0, predictions.countByAnalysisId(fixture.analysis().getId()));
        assertEquals(AnalysisStatus.RUNNING,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());
    }

    @Test
    void completedStatusWithMissingRowsIsNotPresentedAsAResult() throws Exception {
        Fixture fixture = fixture();
        Analysis analysis = analyses.findById(fixture.analysis().getId()).orElseThrow();
        analysis.complete(Instant.now(), 1, 1);
        analyses.saveAndFlush(analysis);
        mvc.perform(get("/api/analyses/{id}/results", analysis.getId())
                        .session(login(fixture.owner())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
    }

    @Test
    void singleLabelSummariesAllowZeroInEitherCategory() throws Exception {
        for (PredictionLabel label : List.of(PredictionLabel.BENIGN, PredictionLabel.MALICIOUS)) {
            Fixture fixture = fixture();
            int benign = label == PredictionLabel.BENIGN ? 2 : 0;
            int malicious = 2 - benign;
            lifecycle.complete(fixture.claim(), benign, malicious, results,
                    response(fixture.version(), benign, malicious));
            mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                            .session(login(fixture.owner())))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalFlows").value(2))
                    .andExpect(jsonPath("$.benignFlows").value(benign))
                    .andExpect(jsonPath("$.maliciousFlows").value(malicious))
                    .andExpect(jsonPath("$.totalElements").value(2))
                    .andExpect(jsonPath("$.predictions[0].canonicalLabel").value(label.name()));
            assertEquals(benign, predictions.countByAnalysisIdAndPredictedLabel(
                    fixture.analysis().getId(), PredictionLabel.BENIGN));
            assertEquals(malicious, predictions.countByAnalysisIdAndPredictedLabel(
                    fixture.analysis().getId(), PredictionLabel.MALICIOUS));
        }
    }

    @Test
    void globalSummaryIsStableAcrossPagesAndRejectsWrongPersistedLabels() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 50, 1, results, response(fixture.version(), 50, 1));
        MockHttpSession session = login(fixture.owner());
        for (int page : List.of(0, 1)) {
            mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                            .session(session).param("page", Integer.toString(page)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalFlows").value(51))
                    .andExpect(jsonPath("$.benignFlows").value(50))
                    .andExpect(jsonPath("$.maliciousFlows").value(1))
                    .andExpect(jsonPath("$.totalElements").value(51))
                    .andExpect(jsonPath("$.predictions.length()").value(page == 0 ? 50 : 1));
        }
        jdbc.update("UPDATE flow_predictions SET predicted_label = 'BENIGN' WHERE analysis_id = ? AND flow_index = 50",
                fixture.analysis().getId());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId()).session(session))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
    }

    @Test
    void pendingRunningAndFailedAnalysesHaveNoFinalSummary() throws Exception {
        Fixture fixture = fixture();
        Capture pendingCapture = captures.saveAndFlush(new Capture(fixture.owner().getId(), "pending.pcap",
                CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", pendingCapture.getId());
        Analysis pending = analyses.saveAndFlush(new Analysis(pendingCapture.getId(),
                fixture.owner().getId(), fixture.model().getId(), null));
        MockHttpSession session = login(fixture.owner());
        for (Analysis analysis : List.of(pending, fixture.analysis())) {
            mvc.perform(get("/api/analyses/{id}/results", analysis.getId()).session(session))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
        }
        lifecycle.fail(fixture.claim(), "EXECUTION_FAILED");
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId()).session(session))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
    }

    @Test
    void inactiveOwnerCannotReadResultsFromExistingSession() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version()));
        MockHttpSession session = login(fixture.owner());
        MockHttpSession latestSession = login(fixture.owner());
        MockHttpSession exportSession = login(fixture.owner());
        User owner = users.findById(fixture.owner().getId()).orElseThrow();
        owner.deactivate();
        users.saveAndFlush(owner);
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId()).session(session))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/analyses/captures/{id}/latest-results", fixture.capture().getId())
                        .session(latestSession))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/analyses/{id}/results/export.csv", fixture.analysis().getId())
                        .session(exportSession))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void latestResultsIdentifyOlderCompletedAnalysisWhenNewRequestIsPending() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version()));
        Analysis newer = analyses.saveAndFlush(new Analysis(fixture.capture().getId(),
                fixture.owner().getId(), fixture.model().getId(), null));
        MockHttpSession session = login(fixture.owner());
        mvc.perform(get("/api/analyses/{id}/results", newer.getId()).session(session))
                .andExpect(status().isConflict());
        mvc.perform(get("/api/analyses/captures/{id}/latest-results", fixture.capture().getId())
                        .session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisId").value(fixture.analysis().getId().toString()))
                .andExpect(jsonPath("$.totalFlows").value(2));
    }

    @Test
    void searchFiltersBeforePagingAndExport() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 51, 1, results, response(fixture.version(), 51, 1));
        historyAnalysis(fixture, "SearchTest.pcap", AnalysisStatus.FAILED);
        var session = login(fixture.owner());
        var id = fixture.analysis().getId();
        mvc.perform(get("/api/analyses").session(session).header("X-Witness-Search", "searchTEST"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.analyses.length()").value(1));
        mvc.perform(get("/api/analyses").session(session).header("X-Witness-Search", "x".repeat(129)))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/analyses/{id}/results", id).session(session)
                        .param("filter", "normal").header("X-Witness-Search", "OBS-5"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.totalFlows").value(52))
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.predictions[1].observationId").value("obs-50"));
        String csv = mvc.perform(get("/api/analyses/{id}/results/export.csv", id).session(session)
                        .param("filter", "normal").header("X-Witness-Search", "OBS-5"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        org.assertj.core.api.Assertions.assertThat(csv).contains("obs-50").doesNotContain("obs-51", "obs-0");
    }

    @Test
    void filteredPagesAndCsvContainExactlyTheSameOwnedPredictions() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 51, 1, results, response(fixture.version(), 51, 1));
        MockHttpSession session = login(fixture.owner());
        UUID id = fixture.analysis().getId();

        MvcResult firstPage = mvc.perform(get("/api/analyses/{id}/results", id)
                        .session(session).param("filter", "normal"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.filter").value("normal"))
                .andExpect(jsonPath("$.totalFlows").value(52))
                .andExpect(jsonPath("$.totalElements").value(51))
                .andExpect(jsonPath("$.totalPages").value(2))
                .andExpect(jsonPath("$.predictions.length()").value(50))
                .andReturn();
        MvcResult secondPage = mvc.perform(get("/api/analyses/{id}/results", id).session(session)
                        .param("filter", "normal").param("page", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.predictions.length()").value(1))
                .andExpect(jsonPath("$.predictions[0].observationId").value("obs-50"))
                .andReturn();
        mvc.perform(get("/api/analyses/captures/{id}/latest-results", fixture.capture().getId())
                        .session(session).param("filter", "suspicious"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.predictions[0].observationId").value("obs-51"));

        MvcResult normalExport = mvc.perform(get("/api/analyses/{id}/results/export.csv", id)
                        .session(session).param("filter", "normal"))
                .andExpect(status().isOk())
                .andReturn();
        assertTrue(normalExport.getResponse().getContentType().startsWith("text/csv"));
        assertTrue(normalExport.getResponse().getHeader("Content-Disposition").contains(id.toString()));
        String normalCsv = normalExport.getResponse().getContentAsString();
        String[] normalLines = normalCsv.split("\r\n");
        assertEquals(52, normalLines.length);
        assertEquals("observation_id,classification,predicted_class,score", normalLines[0]);
        List<String> displayedIds = new ArrayList<>(JsonPath.read(
                firstPage.getResponse().getContentAsString(), "$.predictions[*].observationId"));
        displayedIds.addAll(JsonPath.read(
                secondPage.getResponse().getContentAsString(), "$.predictions[*].observationId"));
        for (int row = 0; row < displayedIds.size(); row++) {
            assertTrue(normalLines[row + 1].startsWith("\"" + displayedIds.get(row) + "\",Normal,"));
        }
        assertFalse(normalCsv.contains("obs-51"));

        String suspiciousCsv = mvc.perform(get("/api/analyses/{id}/results/export.csv", id)
                        .session(session).param("filter", "suspicious"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(2, suspiciousCsv.split("\r\n").length);
        assertTrue(suspiciousCsv.contains("\"obs-51\",Suspicious,"));
        assertFalse(suspiciousCsv.contains("obs-0"));
    }

    @Test
    void emptyFilterAndCsvEscapingPreserveSafeRowsAndOptionalScores() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 2, 0, results, response(fixture.version(), 2, 0));
        UUID id = fixture.analysis().getId();
        jdbc.update("UPDATE flow_predictions SET observation_id = ? WHERE analysis_id = ? AND flow_index = 0",
                "=1,\"quoted\"\nline", id);
        jdbc.update("UPDATE flow_predictions SET confidence = NULL WHERE analysis_id = ? AND flow_index = 1", id);
        MockHttpSession session = login(fixture.owner());

        mvc.perform(get("/api/analyses/{id}/results", id).session(session).param("filter", "suspicious"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0))
                .andExpect(jsonPath("$.predictions").isEmpty());
        String emptyCsv = mvc.perform(get("/api/analyses/{id}/results/export.csv", id)
                        .session(session).param("filter", "suspicious"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals("observation_id,classification,predicted_class,score\r\n", emptyCsv);

        String normalCsv = mvc.perform(get("/api/analyses/{id}/results/export.csv", id)
                        .session(session).param("filter", "normal"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(normalCsv.contains("\"'=1,\"\"quoted\"\"\nline\",Normal,"));
        assertTrue(normalCsv.contains("\"obs-1\",Normal,\"Benign\",\r\n"));
    }

    @Test
    void exportRejectsForeignMissingUnfinishedAndInvalidRequests() throws Exception {
        Fixture fixture = fixture();
        UUID id = fixture.analysis().getId();
        MockHttpSession owner = login(fixture.owner());
        mvc.perform(get("/api/analyses/{id}/results/export.csv", id).session(owner))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
        lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version()));
        mvc.perform(get("/api/analyses/{id}/results/export.csv", id).session(owner)
                        .param("filter", "unknown"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_RESULTS_FILTER"));
        mvc.perform(get("/api/analyses/{id}/results", id).session(owner)
                        .param("filter", "unknown"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_RESULTS_FILTER"));
        mvc.perform(get("/api/analyses/{id}/results/export.csv", id))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/analyses/{id}/results/export.csv", id)
                        .session(login(user(UserRole.ADMIN))))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/analyses/{id}/results/export.csv", id)
                        .session(login(user(UserRole.USER))))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"));
        mvc.perform(get("/api/analyses/{id}/results/export.csv", UUID.randomUUID()).session(owner))
                .andExpect(status().isNotFound());
        Analysis failed = historyAnalysis(fixture, "failed-export.pcap", AnalysisStatus.FAILED);
        mvc.perform(get("/api/analyses/{id}/results/export.csv", failed.getId()).session(owner))
                .andExpect(status().isConflict());
    }

    @Test
    void historyListsOnlyOwnedAnalysesWithCaptureNamesAndStatusesInRequestOrder() throws Exception {
        Fixture fixture = fixture();
        lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version()));
        Analysis failed = historyAnalysis(fixture, "failed.pcap", AnalysisStatus.FAILED);
        Analysis running = historyAnalysis(fixture, "running.pcap", AnalysisStatus.RUNNING);
        Analysis pending = historyAnalysis(fixture, "queued.pcap", AnalysisStatus.PENDING);
        Fixture other = fixture();
        MockHttpSession session = login(fixture.owner());

        mvc.perform(get("/api/analyses").session(session).param("requestedBy", other.owner().getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.hasNext").value(false))
                .andExpect(jsonPath("$.analyses.length()").value(4))
                .andExpect(jsonPath("$.analyses[0].id").value(pending.getId().toString()))
                .andExpect(jsonPath("$.analyses[0].captureId").value(pending.getCaptureId().toString()))
                .andExpect(jsonPath("$.analyses[0].captureName").value("queued.pcap"))
                .andExpect(jsonPath("$.analyses[0].createdAt").isNotEmpty())
                .andExpect(jsonPath("$.analyses[0].status").value("PENDING"))
                .andExpect(jsonPath("$.analyses[0].predictions").doesNotExist())
                .andExpect(jsonPath("$.analyses[1].id").value(running.getId().toString()))
                .andExpect(jsonPath("$.analyses[1].status").value("RUNNING"))
                .andExpect(jsonPath("$.analyses[2].id").value(failed.getId().toString()))
                .andExpect(jsonPath("$.analyses[2].status").value("FAILED"))
                .andExpect(jsonPath("$.analyses[3].id").value(fixture.analysis().getId().toString()))
                .andExpect(jsonPath("$.analyses[3].status").value("COMPLETED"));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId()).session(session))
                .andExpect(status().isOk());
        mvc.perform(get("/api/analyses/{id}/results", other.analysis().getId()).session(session))
                .andExpect(status().isNotFound());
    }

    @Test
    void historyIsEmptyForNewUsersAndRequiresAnActiveUserSession() throws Exception {
        mvc.perform(get("/api/analyses")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/analyses").session(login(user(UserRole.ADMIN))))
                .andExpect(status().isForbidden());
        User owner = user(UserRole.USER);
        MockHttpSession session = login(owner);
        mvc.perform(get("/api/analyses").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyses").isEmpty())
                .andExpect(jsonPath("$.hasNext").value(false));
        for (String invalid : List.of("-1", "2147483647", "invalid")) {
            mvc.perform(get("/api/analyses").session(session).param("page", invalid))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_ANALYSIS_REQUEST"));
        }
        owner.deactivate();
        users.saveAndFlush(owner);
        mvc.perform(get("/api/analyses").session(session)).andExpect(status().isUnauthorized());
    }

    @Test
    void adminHistorySpansOwnersWithoutGrantingAccessToTheirResultsOrCaptures() throws Exception {
        Fixture first = fixture();
        lifecycle.complete(first.claim(), 1, 1, results, response(first.version()));
        Fixture second = fixture();

        User admin = user(UserRole.ADMIN);
        MockHttpSession adminSession = login(admin);
        MockHttpSession userSession = login(first.owner());
        String path = "/api/admin/analyses";
        mvc.perform(get(path)).andExpect(status().isUnauthorized());
        mvc.perform(get(path).session(userSession)).andExpect(status().isForbidden());
        var platformHistory = mvc.perform(get(path).session(adminSession).param("requestedBy", first.owner().getId().toString()))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.analyses[0].id").value(second.analysis().getId().toString()))
                .andExpect(jsonPath("$.analyses[0].createdAt").isNotEmpty())
                .andExpect(jsonPath("$.analyses[0].status").value("RUNNING"))
                .andExpect(jsonPath("$.analyses[1].id").value(first.analysis().getId().toString()))
                .andExpect(jsonPath("$.analyses[1].status").value("COMPLETED"))
                .andReturn().getResponse().getContentAsString();
        List<Map<String, Object>> jobs = JsonPath.read(platformHistory, "$.analyses[*]");
        for (var job : jobs) {
            assertEquals(Set.of("id", "createdAt", "status"), job.keySet());
        }
        mvc.perform(get("/api/analyses").session(userSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyses.length()").value(1))
                .andExpect(jsonPath("$.analyses[0].id").value(first.analysis().getId().toString()));
        for (String route : List.of("/api/analyses", "/api/captures/" + first.capture().getId(),
                "/api/analyses/" + first.analysis().getId() + "/results",
                "/api/analyses/" + first.analysis().getId() + "/results/export.csv",
                "/api/analyses/" + first.analysis().getId() + "/explanations")) {
            mvc.perform(get(route).session(adminSession)).andExpect(status().isForbidden());
        }
        for (String invalid : List.of("-1", "2147483647", "invalid")) {
            mvc.perform(get(path).session(adminSession).param("page", invalid)).andExpect(status().isBadRequest());
        }
        mvc.perform(get(path).session(adminSession).param("page", "1000"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasNext").value(false))
                .andExpect(jsonPath("$.analyses").isEmpty());
        admin.deactivate();
        users.saveAndFlush(admin);
        mvc.perform(get(path).session(adminSession)).andExpect(status().isUnauthorized());
    }

    @Test
    void historyPagesKeepNewestRequestsFirstWithNoDuplicateRows() throws Exception {
        Fixture fixture = fixture();
        var older = IntStream.range(0, 25).mapToObj(index -> {
            Analysis previous = new Analysis(fixture.capture().getId(), fixture.owner().getId(),
                    fixture.model().getId(), null);
            Instant now = Instant.now();
            previous.start(now, now.plusSeconds(60));
            previous.fail(now, "ENGINE_UNAVAILABLE");
            return previous;
        }).toList();
        analyses.saveAllAndFlush(older);
        Instant firstRequest = fixture.analysis().getCreatedAt().minusSeconds(60);
        for (int index = 0; index < older.size(); index++) {
            jdbc.update("UPDATE analyses SET created_at = ? WHERE id = ?",
                    Timestamp.from(firstRequest.plusSeconds(index)), older.get(index).getId());
        }
        MockHttpSession session = login(fixture.owner());
        mvc.perform(get("/api/analyses").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyses.length()").value(25))
                .andExpect(jsonPath("$.analyses[0].id").value(fixture.analysis().getId().toString()))
                .andExpect(jsonPath("$.analyses[24].id").value(older.get(1).getId().toString()))
                .andExpect(jsonPath("$.hasNext").value(true));
        mvc.perform(get("/api/analyses").param("page", "1").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyses.length()").value(1))
                .andExpect(jsonPath("$.analyses[0].id").value(older.getFirst().getId().toString()))
                .andExpect(jsonPath("$.hasNext").value(false));

        MockHttpSession admin = login(user(UserRole.ADMIN));
        MvcResult firstPage = mvc.perform(get("/api/admin/analyses").session(admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyses.length()").value(25))
                .andExpect(jsonPath("$.hasNext").value(true)).andReturn();
        MvcResult secondPage = mvc.perform(get("/api/admin/analyses").session(admin).param("page", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyses[0].id").isNotEmpty()).andReturn();
        List<String> firstIds = JsonPath.read(firstPage.getResponse().getContentAsString(), "$.analyses[*].id");
        List<String> secondIds = JsonPath.read(secondPage.getResponse().getContentAsString(), "$.analyses[*].id");
        assertTrue(secondIds.stream().noneMatch(firstIds::contains));
    }

    private Analysis historyAnalysis(Fixture fixture, String name, AnalysisStatus status) {
        Capture capture = captures.saveAndFlush(new Capture(fixture.owner().getId(), name,
                CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        Analysis analysis = new Analysis(capture.getId(), fixture.owner().getId(), fixture.model().getId(), null);
        if (status != AnalysisStatus.PENDING) {
            Instant now = Instant.now();
            analysis.start(now, now.plusSeconds(60));
            if (status == AnalysisStatus.FAILED) {
                analysis.fail(now, "ENGINE_UNAVAILABLE");
            }
        }
        return analyses.saveAndFlush(analysis);
    }

    private static AnalysisEngineClient.ClassificationResponse response(String version, int benign, int malicious) {
        var rows = IntStream.range(0, benign + malicious).mapToObj(index -> {
            boolean normal = index < benign;
            return prediction("obs-" + index, (long) index,
                    normal ? "normal" : "suspicious", normal ? "BENIGN" : "MALICIOUS",
                    normal ? 0.1 : 0.93);
        }).toList();
        return new AnalysisEngineClient.ClassificationResponse(version, rows.size(), benign, malicious, true, rows);
    }

    private Fixture fixture() {
        User owner = user(UserRole.USER);
        Capture capture = captures.saveAndFlush(new Capture(owner.getId(), "capture.pcap",
                CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        String version = "v-" + UUID.randomUUID();
        ModelVersion model = versions.saveAndFlush(new ModelVersion(version, "CATBOOST",
                "models/model.cbm", SHA, "CICFlowMeter", "0.5.0", Map.of(), Map.of(),
                "1", SHA, "dataset", "1", 0.5, false));
        Analysis analysis = new Analysis(capture.getId(), owner.getId(), model.getId(), null);
        Instant started = Instant.now();
        analysis.start(started, started.plusSeconds(120));
        analyses.saveAndFlush(analysis);
        AnalysisClaim claim = new AnalysisClaim(analysis.getId(), capture.getId(), model.getId(),
                analysis.getStatusVersion(), analysis.getDeadlineAt());
        return new Fixture(owner, capture, model, analysis, claim, version);
    }

    private User user(UserRole role) {
        return users.saveAndFlush(new User(UUID.randomUUID() + "@example.test", encoder.encode(PASSWORD),
                "Test", "User", role));
    }

    private static AnalysisEngineClient.ClassificationResponse response(String version) {
        return new AnalysisEngineClient.ClassificationResponse(version, 2, 1, 1, true,
                List.of(prediction("obs-0", 0L, "normal", "BENIGN", 0.1),
                        prediction("obs-1", 1L, "suspicious", "MALICIOUS", 0.93)));
    }

    private static AnalysisEngineClient.Prediction prediction(String id, Long index,
            String classification, String label, double probability) {
        return new AnalysisEngineClient.Prediction(id, index, classification, label,
                "BENIGN".equals(label) ? "Benign" : "Attack", 0.9, probability,
                "192.0.2.10", "2001:db8::10", 443, 53000, (short) 6, "2026-12-13T12:00:00Z");
    }

    private MockHttpSession login(User user) throws Exception {
        MockHttpSession session = new MockHttpSession();
        Csrf csrf = csrf(session);
        MvcResult result = mvc.perform(post("/api/auth/login").session(session)
                        .header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", user.getEmail()).param("password", PASSWORD))
                .andExpect(status().isNoContent()).andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private Csrf csrf(MockHttpSession session) throws Exception {
        MvcResult result = mvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk()).andReturn();
        String body = result.getResponse().getContentAsString();
        return new Csrf(JsonPath.read(body, "$.headerName"), JsonPath.read(body, "$.token"));
    }

    private record Fixture(User owner, Capture capture, ModelVersion model, Analysis analysis,
            AnalysisClaim claim, String version) {}
    private record Csrf(String header, String token) {}
}
