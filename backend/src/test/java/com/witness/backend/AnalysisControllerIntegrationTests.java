package com.witness.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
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
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AnalysisControllerIntegrationTests {
    private static final String PASSWORD = "TestLogin123!";
    private static final String SHA = "a".repeat(64);

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_analysis_api_test")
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
    @Autowired ModelEvaluationRepository evaluations;
    @Autowired AnalysisRepository analyses;
    @Autowired FlowPredictionRepository predictions;
    @Autowired AnalysisEventRepository events;
    @Autowired JdbcTemplate jdbc;

    @Test
    @Order(0)
    void statisticsAreGlobalAndAdminOnly() throws Exception {
        String path = "/api/admin/statistics";
        mvc.perform(get(path)).andExpect(status().isUnauthorized());
        MockHttpSession admin = login(user(UserRole.ADMIN));
        mvc.perform(get(path).session(admin)).andExpect(status().isOk())
                .andExpect(jsonPath("$.normal").value(0))
                .andExpect(jsonPath("$.validationFailed").value(0));

        Fixture owner = fixture(true);
        mvc.perform(get(path).session(login(owner.user()))).andExpect(status().isForbidden());
        Fixture other = fixture(false);
        other.user().deactivate();
        users.saveAndFlush(other.user());
        UUID model = versions.findByActiveTrue().orElseThrow().getId();
        Analysis run = new Analysis(owner.capture().getId(), owner.user().getId(), model, null);
        Instant now = Instant.now();
        run.start(now, now.plusSeconds(60));
        run.complete(now, 9, 2);
        analyses.saveAndFlush(run);
        analyses.saveAndFlush(new Analysis(owner.capture().getId(), owner.user().getId(), model, null));

        mvc.perform(get(path).session(admin)).andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(2))
                .andExpect(jsonPath("$.inactive").value(1))
                .andExpect(jsonPath("$.available").value(1))
                .andExpect(jsonPath("$.waiting").value(1))
                .andExpect(jsonPath("$.pending").value(1))
                .andExpect(jsonPath("$.completed").value(1))
                .andExpect(jsonPath("$.normal").value(9))
                .andExpect(jsonPath("$.suspicious").value(2));
    }

    @Test
    @Order(1)
    void acceptsAndPersistsPendingWithoutExecutingEngine() throws Exception {
        Fixture fixture = fixture(true);
        MockHttpSession session = login(fixture.user());
        Csrf csrf = csrf(session);
        MvcResult result = mvc.perform(post("/api/analyses").session(session)
                        .header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(fixture.capture().getId())))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.captureId").value(fixture.capture().getId().toString()))
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.createdAt").isNotEmpty())
                .andReturn();
        UUID id = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.id"));
        var analysis = analyses.findById(id).orElseThrow();
        assertEquals(AnalysisStatus.PENDING, analysis.getStatus());
        assertEquals(0, analysis.getStatusVersion());
        assertEquals(1, events.findAllByIdAnalysisIdOrderByIdStatusVersion(id).size());
        assertEquals(AnalysisStatus.PENDING,
                events.findAllByIdAnalysisIdOrderByIdStatusVersion(id).getFirst().getStatus());
        assertTrue(analysis.getStartedAt() == null);
        mvc.perform(post("/api/analyses").session(session)
                        .header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("DUPLICATE_ANALYSIS"));
    }

    @Test
    @Order(2)
    void validatesRequestAndDoesNotRevealAnotherUsersCapture() throws Exception {
        Fixture owner = fixture(true);
        Fixture other = fixture(true);
        MockHttpSession session = login(owner.user());
        Csrf csrf = csrf(session);
        for (String invalid : new String[] {"{}", "{\"captureId\":\"invalid\"}", "{"}) {
            mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                            .contentType(MediaType.APPLICATION_JSON).content(invalid))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_ANALYSIS_REQUEST"));
        }
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(UUID.randomUUID())))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_FOUND"));
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(other.capture().getId())))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_FOUND"));
    }

    @Test
    @Order(3)
    void enforcesAuthenticationRoleActivationAndCsrf() throws Exception {
        Fixture fixture = fixture(true);
        MockHttpSession session = login(fixture.user());
        Csrf csrf = csrf(session);
        mvc.perform(post("/api/analyses").session(session)
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), "wrong")
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isForbidden());
        MockHttpSession anonymous = new MockHttpSession();
        Csrf anonymousCsrf = csrf(anonymous);
        mvc.perform(post("/api/analyses").session(anonymous)
                        .header(anonymousCsrf.header(), anonymousCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isUnauthorized());
        User admin = user(UserRole.ADMIN);
        MockHttpSession adminSession = login(admin);
        Csrf adminCsrf = csrf(adminSession);
        mvc.perform(post("/api/analyses").session(adminSession)
                        .header(adminCsrf.header(), adminCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isForbidden());
        User account = users.findById(fixture.user().getId()).orElseThrow();
        account.deactivate();
        users.saveAndFlush(account);
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @Order(4)
    void rejectsUnavailableCapture() throws Exception {
        Fixture fixture = fixture(false);
        MockHttpSession session = login(fixture.user());
        Csrf csrf = csrf(session);
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_AVAILABLE"));
    }

    @Test
    @Order(5)
    void rollsBackAnalysisWhenInitialEventInsertFails() throws Exception {
        Fixture fixture = fixture(true);
        jdbc.execute("CREATE FUNCTION reject_analysis_initial_event() RETURNS trigger LANGUAGE plpgsql AS $$ "
                + "BEGIN IF NEW.status_version = 0 THEN RAISE EXCEPTION 'test event failure' "
                + "USING ERRCODE = '23514', CONSTRAINT = 'test_event_rejected'; END IF; "
                + "RETURN NEW; END; $$");
        jdbc.execute("CREATE TRIGGER test_reject_analysis_initial_event BEFORE INSERT ON analysis_events "
                + "FOR EACH ROW EXECUTE FUNCTION reject_analysis_initial_event()");
        MockHttpSession session = login(fixture.user());
        Csrf csrf = csrf(session);
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value("ANALYSIS_UNAVAILABLE"));
        assertTrue(analyses.findAllByCaptureIdOrderByCreatedAtDesc(fixture.capture().getId()).isEmpty());
    }

    @Test
    @Order(6)
    void rejectsSubmissionWithoutActiveEvaluatedModel() throws Exception {
        Fixture fixture = fixture(true);
        ModelVersion model = versions.findByActiveTrue().orElseThrow();
        model.deactivate();
        versions.saveAndFlush(model);
        MockHttpSession session = login(fixture.user());
        Csrf csrf = csrf(session);
        mvc.perform(post("/api/analyses").session(session).header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(body(fixture.capture().getId())))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("MODEL_UNAVAILABLE"));
    }

    @Test
    @Order(7)
    void exposesOnlyTheOwnersCompletedPredictionsAndPreservesZeroAndMissingScores() throws Exception {
        Fixture owner = fixture(true);
        MockHttpSession ownerSession = login(owner.user());
        MockHttpSession otherSession = login(user(UserRole.USER));
        Analysis analysis = analyses.saveAndFlush(new Analysis(owner.capture().getId(), owner.user().getId(),
                versions.findByActiveTrue().orElseThrow().getId(), null));
        String results = "/api/analyses/" + analysis.getId() + "/results";
        String latest = "/api/analyses/captures/" + owner.capture().getId() + "/latest-results";

        mvc.perform(get(results).session(ownerSession)).andExpect(status().isConflict());
        Instant now = Instant.now();
        analysis.start(now, now.plusSeconds(60));
        analysis.complete(now, 1, 1);
        analyses.saveAndFlush(analysis);
        mvc.perform(get(results).session(ownerSession)).andExpect(status().isConflict());

        predictions.saveAllAndFlush(List.of(
                new FlowPrediction(analysis.getId(), 1, null, null, null, null, null, null,
                        PredictionLabel.MALICIOUS, 0.8, "DoS", null),
                new FlowPrediction(analysis.getId(), 0, null, null, null, null, null, null,
                        PredictionLabel.BENIGN, 0.0, "BENIGN", 0.0)));
        mvc.perform(get(results).session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.predictions[0].flowIndex").value(0))
                .andExpect(jsonPath("$.predictions[0].predictedClass").value("BENIGN"))
                .andExpect(jsonPath("$.predictions[0].confidence").value(0.0))
                .andExpect(jsonPath("$.predictions[1].flowIndex").value(1))
                .andExpect(jsonPath("$.predictions[1].predictedClass").value("DoS"))
                .andExpect(jsonPath("$.predictions[1].confidence").value(nullValue()));
        mvc.perform(get(latest).session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisId").value(analysis.getId().toString()));
        mvc.perform(get(results).session(otherSession))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"));
        mvc.perform(get(latest).session(otherSession))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"));
        mvc.perform(get(results)).andExpect(status().isUnauthorized());
    }

    private Fixture fixture(boolean available) {
        User user = user(UserRole.USER);
        Capture capture = captures.saveAndFlush(new Capture(user.getId(), "capture.pcap", CaptureFormat.PCAP,
                UUID.randomUUID() + ".pcap", 64, SHA));
        if (available) {
            jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        }
        if (versions.findByActiveTrue().isEmpty()) {
            ModelVersion model = versions.saveAndFlush(new ModelVersion(UUID.randomUUID().toString(), "CATBOOST",
                    "models/model.cbm", SHA, "CICFlowMeter", "0.5.0", Map.of(), Map.of(), "1", SHA,
                    "dataset", "1", 0.5, true));
            evaluations.saveAndFlush(new ModelEvaluation(model.getId(), "validation", "1", "holdout",
                    Map.of(), 0.5, 1, 1, 0, 0, 1.0, 1.0));
        }
        return new Fixture(user, capture);
    }

    private User user(UserRole role) {
        return users.saveAndFlush(new User(UUID.randomUUID() + "@example.test", encoder.encode(PASSWORD),
                "Test", "User", role));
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
        String response = result.getResponse().getContentAsString();
        return new Csrf(JsonPath.read(response, "$.headerName"), JsonPath.read(response, "$.token"));
    }

    private static String body(UUID captureId) {
        return "{\"captureId\":\"" + captureId + "\"}";
    }

    private record Fixture(User user, Capture capture) {}
    private record Csrf(String header, String token) {}
}
