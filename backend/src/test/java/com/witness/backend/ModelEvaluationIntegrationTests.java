package com.witness.backend;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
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
class ModelEvaluationIntegrationTests {
    private static final String PASSWORD = "TestLogin123!";
    private static final String ARTIFACT_SHA = "12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221";
    private static final String PREP_SHA = "29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a";

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_eval_api_test")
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
    @Autowired ModelVersionRepository versions;
    @Autowired ModelEvaluationRepository evaluations;

    private UUID activeModelId;

    @BeforeEach
    void setup() {
        evaluations.deleteAll();
        versions.deleteAll();
        users.deleteAll();

        users.saveAndFlush(new User("admin-eval@witness.test", encoder.encode(PASSWORD), "Admin", "Eval", UserRole.ADMIN));
        users.saveAndFlush(new User("user-eval@witness.test", encoder.encode(PASSWORD), "User", "Eval", UserRole.USER));

        ModelVersion active = versions.saveAndFlush(new ModelVersion(
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
                "CATBOOST",
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm",
                ARTIFACT_SHA,
                "cicflowmeter",
                "0.5.0",
                Map.of("target_mode", "binary", "calibration_method", "none"),
                Map.of("fields", List.of("Flow Duration"), "benign_labels", List.of("BENIGN")),
                "median-imputer-v1",
                PREP_SHA,
                "WITNESS Multi-Source Disjoint PCAP Corpus",
                "1.2.0",
                0.54,
                true));
        activeModelId = active.getId();

        evaluations.saveAndFlush(new ModelEvaluation(
                activeModelId,
                "WITNESS Multi-Source Disjoint PCAP Corpus",
                "1.2.0",
                "group_shuffle_split(group_id)",
                Map.of("partition", "test", "random_seed", 30, "test_rows", 28823, "calibration_method", "none"),
                0.54,
                21314L,
                3096L,
                15L,
                4398L,
                0.9232242212379663,
                0.9905989444512383));
    }

    private MockHttpSession login(String email) throws Exception {
        MvcResult csrf = mvc.perform(get("/api/auth/csrf")).andExpect(status().isOk()).andReturn();
        MockHttpSession session = (MockHttpSession) csrf.getRequest().getSession(false);
        String body = csrf.getResponse().getContentAsString();
        String headerName = JsonPath.read(body, "$.headerName");
        String token = JsonPath.read(body, "$.token");
        mvc.perform(post("/api/auth/login")
                        .session(session)
                        .header(headerName, token)
                        .param("email", email)
                        .param("password", PASSWORD))
                .andExpect(status().isNoContent());
        return session;
    }

    @Test
    void enforcesAdminAccessAndReturnsVerifiedEvaluationMetricsAndConfusionMatrix() throws Exception {
        mvc.perform(get("/api/admin/models/evaluations"))
                .andExpect(status().isUnauthorized());

        mvc.perform(get("/api/admin/models/evaluations").session(login("user-eval@witness.test")))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/admin/models/evaluations").session(login("admin-eval@witness.test")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasRegisteredModels").value(true))
                .andExpect(jsonPath("$.selectedVersion.id").value(activeModelId.toString()))
                .andExpect(jsonPath("$.selectedVersion.version").value("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"))
                .andExpect(jsonPath("$.evaluations[0].totalEvaluated").value(28823))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.positiveClass").value("ATTACK"))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.labels[0]").value("ATTACK"))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.labels[1]").value("BENIGN"))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.truePositive").value(21314))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.falseNegative").value(4398))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.falsePositive").value(15))
                .andExpect(jsonPath("$.evaluations[0].confusionMatrix.trueNegative").value(3096))
                .andExpect(jsonPath("$.evaluations[0].metrics.accuracy").value(0.8468931061999098))
                .andExpect(jsonPath("$.evaluations[0].metrics.macroF1").value(0.745031874599025))
                .andExpect(jsonPath("$.evaluations[0].metrics.rocAuc").value(0.9232242212379663));

        MockHttpSession adminSession = login("admin-eval@witness.test");
        mvc.perform(get("/api/admin/models/evaluations?modelVersionId=" + UUID.randomUUID()).session(adminSession))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("MODEL_VERSION_NOT_FOUND"));

        mvc.perform(get("/api/admin/models/evaluations?modelVersionId=not-a-uuid").session(adminSession))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_MODEL_VERSION_ID"));
    }
}
