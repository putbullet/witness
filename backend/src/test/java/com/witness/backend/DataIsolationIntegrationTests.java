package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.OwnershipPolicy;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Verifies that each user can only reach their own data (US03 / WIT-3).
 */
@Testcontainers
@SpringBootTest(classes = BackendApplication.class)
@AutoConfigureMockMvc
@Import(DataIsolationIntegrationTests.CaptureProbeConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class DataIsolationIntegrationTests {

    private static final String TEST_PASSWORD = "TestLogin123!";
    private static final String USER_A_EMAIL = "user.a@witness.test";
    private static final String USER_B_EMAIL = "user.b@witness.test";
    private static final String ADMIN_EMAIL = "admin@witness.test";

    @Container
    private static final PostgreSQLContainer POSTGRES =
            new PostgreSQLContainer(
                    DockerImageName.parse("postgres:16.16-bookworm"))
                    .withDatabaseName("witness_isolation_test")
                    .withUsername("witness_test")
                    .withPassword("witness_test");

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private CaptureRepository captureRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private Capture captureOfA;
    private Capture captureOfB;

    @BeforeEach
    void createAccountsAndCaptures() {
        captureRepository.deleteAll();
        userRepository.deleteAll();

        User userA = createAccount(USER_A_EMAIL, UserRole.USER);
        User userB = createAccount(USER_B_EMAIL, UserRole.USER);
        createAccount(ADMIN_EMAIL, UserRole.ADMIN);

        captureOfA = captureRepository.saveAndFlush(newCapture(userA.getId()));
        captureOfB = captureRepository.saveAndFlush(newCapture(userB.getId()));
    }

    @Test
    void userCanReadOwnCapture() throws Exception {
        MockHttpSession session = loginAs(USER_A_EMAIL);

        mockMvc.perform(get("/api/test/captures/" + captureOfA.getId())
                        .session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(captureOfA.getOriginalFilename()));
    }

    @Test
    void userCannotReadAnotherUsersCapture() throws Exception {
        MockHttpSession sessionOfB = loginAs(USER_B_EMAIL);

        mockMvc.perform(get("/api/test/captures/" + captureOfA.getId())
                        .session(sessionOfB))
                .andExpect(status().isNotFound());
    }

    @Test
    void changingTheIdentifierInTheRequestDoesNotGrantAccess() throws Exception {
        MockHttpSession sessionOfA = loginAs(USER_A_EMAIL);

        // A is allowed their own id...
        mockMvc.perform(get("/api/test/captures/" + captureOfA.getId())
                        .session(sessionOfA))
                .andExpect(status().isOk());

        // ...but swapping in B's id is refused.
        mockMvc.perform(get("/api/test/captures/" + captureOfB.getId())
                        .session(sessionOfA))
                .andExpect(status().isNotFound());
    }

    @Test
    void refusalDoesNotRevealWhetherTheResourceExists() throws Exception {
        MockHttpSession sessionOfB = loginAs(USER_B_EMAIL);

        mockMvc.perform(get("/api/test/captures/" + captureOfA.getId())
                        .session(sessionOfB))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/test/captures/" + UUID.randomUUID())
                        .session(sessionOfB))
                .andExpect(status().isNotFound());
    }

    @Test
    void anonymousCannotReadCapture() throws Exception {
        mockMvc.perform(get("/api/test/captures/" + captureOfA.getId()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void adminHasNoImplicitAccessToUserCapture() throws Exception {
        // Current rule: ADMIN is limited to explicitly authorized operations.
        // Change this test if the team decides ADMIN may read user captures.
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);

        mockMvc.perform(get("/api/test/captures/" + captureOfA.getId())
                        .session(adminSession))
                .andExpect(status().isNotFound());
    }

    // ---- helpers ----

    private User createAccount(String email, UserRole role) {
        return userRepository.saveAndFlush(new User(
                email,
                passwordEncoder.encode(TEST_PASSWORD),
                "Test",
                "Account",
                role));
    }

    private Capture newCapture(UUID ownerId) {
        return new Capture(
                ownerId,
                "capture-" + ownerId + ".pcap",
                CaptureFormat.PCAP,
                "test/" + UUID.randomUUID() + ".pcap",
                1024L,
                "a".repeat(64));
    }

    private MockHttpSession loginAs(String email) throws Exception {
        MockHttpSession session = new MockHttpSession();

        MvcResult csrfResult = mockMvc.perform(
                        get("/api/auth/csrf").session(session))
                .andExpect(status().isOk())
                .andReturn();
        String body = csrfResult.getResponse().getContentAsString();
        String headerName = JsonPath.read(body, "$.headerName");
        String token = JsonPath.read(body, "$.token");

        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .session(session)
                        .header(headerName, token)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", email)
                        .param("password", TEST_PASSWORD))
                .andExpect(status().isNoContent())
                .andReturn();

        MockHttpSession authenticated =
                (MockHttpSession) result.getRequest().getSession(false);
        assertThat(authenticated).isNotNull();
        return authenticated;
    }

    /** Test-only endpoint that returns a capture only to its owner. */
    @RestController
    static class CaptureProbeController {

        private final CaptureRepository captureRepository;

        CaptureProbeController(CaptureRepository captureRepository) {
            this.captureRepository = captureRepository;
        }

        @GetMapping("/api/test/captures/{id}")
        String read(
                @PathVariable UUID id,
                @AuthenticationPrincipal AuthenticatedUser user) {

            Capture capture = captureRepository.findById(id)
                    .orElseThrow(() -> new ResponseStatusException(
                            HttpStatus.NOT_FOUND, "Ressource introuvable."));

            OwnershipPolicy.requireOwner(user, capture.getOwnerId());
            return capture.getOriginalFilename();
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class CaptureProbeConfiguration {

        @Bean
        CaptureProbeController captureProbeController(
                CaptureRepository captureRepository) {
            return new CaptureProbeController(captureRepository);
        }
    }
}