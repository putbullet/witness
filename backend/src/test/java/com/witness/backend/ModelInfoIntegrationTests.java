package com.witness.backend;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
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

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class ModelInfoIntegrationTests {

    private static final String PASSWORD = "StrongPassword123!";
    private static final String SHA_A = "12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221";
    private static final String SHA_B = "29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a";

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"));

    @DynamicPropertySource
    static void registerProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("witness.engine.base-url", () -> "http://127.0.0.1:1");
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserRepository users;
    @Autowired
    ModelVersionRepository versions;
    @Autowired
    ModelEvaluationRepository evaluations;
    @Autowired
    PasswordEncoder encoder;

    @BeforeEach
    void setup() {
        evaluations.deleteAll();
        versions.deleteAll();
        users.deleteAll();

        users.saveAndFlush(new User("admin-info@witness.test", encoder.encode(PASSWORD), "Admin", "Info", UserRole.ADMIN));
        users.saveAndFlush(new User("user-info@witness.test", encoder.encode(PASSWORD), "User", "Info", UserRole.USER));

        versions.saveAndFlush(new ModelVersion(
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
                "CATBOOST",
                "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm",
                SHA_A,
                "cicflowmeter",
                "0.5.0",
                Map.of("profile", "witness_v1_2"),
                Map.of("fields", List.of("Flow Duration", "Total Fwd Packet")),
                "median-imputer-v1",
                SHA_B,
                "WITNESS Multi-Source Disjoint PCAP Corpus",
                "1.2.0",
                0.54,
                true));
    }

    @Test
    void enforcesAdminAuthorizationAndReturnsRegisteredModelMetadata() throws Exception {
        mvc.perform(get("/api/admin/models/current")).andExpect(status().isUnauthorized());

        MockHttpSession userSession = login("user-info@witness.test");
        mvc.perform(get("/api/admin/models/current").session(userSession))
                .andExpect(status().isForbidden());

        MockHttpSession adminSession = login("admin-info@witness.test");
        mvc.perform(get("/api/admin/models/current").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.consistencyStatus").value("ENGINE_UNAVAILABLE"))
                .andExpect(jsonPath("$.activeModel.version").value("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"))
                .andExpect(jsonPath("$.activeModel.algorithm").value("CATBOOST"))
                .andExpect(jsonPath("$.activeModel.featureCount").value(2))
                .andExpect(jsonPath("$.activeModel.decisionThreshold").value(0.54))
                .andExpect(jsonPath("$.engineStatus.reachable").value(false))
                .andExpect(jsonPath("$.registeredVersions.length()").value(1));
    }

    private MockHttpSession login(String email) throws Exception {
        MockHttpSession session = new MockHttpSession();
        MvcResult csrfResult = mvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk())
                .andReturn();
        String csrfBody = csrfResult.getResponse().getContentAsString();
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
