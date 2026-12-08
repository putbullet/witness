package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.identity.model.UserRole;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.servlet.function.RequestPredicates;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Verifies authentication, sessions, roles and CSRF with isolated PostgreSQL.
 */
@Testcontainers
@SpringBootTest(classes = BackendApplication.class)
@AutoConfigureMockMvc
@Import(AuthenticationIntegrationTests.AdminProbeConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class AuthenticationIntegrationTests {

    private static final String TEST_PASSWORD = "TestLogin123!";
    private static final String USER_EMAIL = "user@witness.test";
    private static final String ADMIN_EMAIL = "admin@witness.test";
    private static final String DISABLED_EMAIL = "disabled@witness.test";

    @Container
    private static final PostgreSQLContainer POSTGRES =
            new PostgreSQLContainer(
                    DockerImageName.parse("postgres:16.16-bookworm"))
                    .withDatabaseName("witness_auth_test")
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
    private PasswordEncoder passwordEncoder;

    private User user;
    private User admin;

    @BeforeEach
    void createTestAccounts() {
        userRepository.deleteAll();

        user = createAccount(USER_EMAIL, UserRole.USER, true);
        admin = createAccount(ADMIN_EMAIL, UserRole.ADMIN, true);
        createAccount(DISABLED_EMAIL, UserRole.USER, false);
    }

    @Test
    void healthRemainsPublic() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void anonymousCannotReadProfile() throws Exception {
        mockMvc.perform(get("/api/auth/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void userCanLoginAndReadOwnProfile() throws Exception {
        MockHttpSession session = loginAs("  USER@WITNESS.TEST  ");

        assertCurrentAccount(session, user);

        mockMvc.perform(get("/api/admin/auth-test").session(session))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCanLoginAndReadOwnProfile() throws Exception {
        MockHttpSession session = loginAs(ADMIN_EMAIL);

        assertCurrentAccount(session, admin);

        mockMvc.perform(get("/api/admin/auth-test").session(session))
                .andExpect(status().isOk())
                .andExpect(content().string("ok"));
    }

    @Test
    void incorrectPasswordIsRejected() throws Exception {
        assertRejectedLogin(USER_EMAIL, "incorrect");
    }

    @Test
    void unknownAccountIsRejected() throws Exception {
        assertRejectedLogin("unknown@witness.test", TEST_PASSWORD);
    }

    @Test
    void disabledAccountIsRejected() throws Exception {
        assertRejectedLogin(DISABLED_EMAIL, TEST_PASSWORD);
    }

    @Test
    void missingFieldsAreRejected() throws Exception {
        assertRejectedLogin("", TEST_PASSWORD);
        assertRejectedLogin(USER_EMAIL, "");
    }

    @Test
    void invalidEmailIsRejected() throws Exception {
        assertRejectedLogin("invalid-email", TEST_PASSWORD);
    }

    @Test
    void adminCanCreateAndAuthenticateUserWithoutExposingCredentials()
            throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        String password = "NewUserPass123!";
        String requestBody = """
                {
                  "email": "  Created.User@Witness.Test  ",
                  "firstName": "  Created  ",
                  "lastName": "  User  ",
                  "password": "%s"
                }
                """.formatted(password);

        MvcResult result = attemptCreateUser(adminSession, requestBody)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").isNotEmpty())
                .andExpect(jsonPath("$.email")
                        .value("created.user@witness.test"))
                .andExpect(jsonPath("$.firstName").value("Created"))
                .andExpect(jsonPath("$.lastName").value("User"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist())
                .andReturn();

        assertThat(result.getResponse().getContentAsString())
                .doesNotContain(password, "passwordHash", "{bcrypt}");

        User created = userRepository
                .findByEmailIgnoreCase("created.user@witness.test")
                .orElseThrow();
        assertThat(created.getRole()).isEqualTo(UserRole.USER);
        assertThat(created.isActive()).isTrue();
        assertThat(created.passwordHash()).isNotEqualTo(password);
        assertThat(passwordEncoder.matches(password, created.passwordHash()))
                .isTrue();

        MockHttpSession newUserSession = new MockHttpSession();
        attemptLogin(newUserSession, created.getEmail(), password)
                .andExpect(status().isNoContent());
    }

    @Test
    void anonymousAndUserCannotCreateAccounts() throws Exception {
        String requestBody = validCreateUserRequest(
                "unauthorized@witness.test", "NewUserPass123!");
        MockHttpSession anonymousSession = new MockHttpSession();

        attemptCreateUser(anonymousSession, requestBody)
                .andExpect(status().isUnauthorized());

        MockHttpSession userSession = loginAs(USER_EMAIL);
        attemptCreateUser(userSession, requestBody)
                .andExpect(status().isForbidden());

        assertThat(userRepository.count()).isEqualTo(3L);
    }

    @Test
    void invalidCreateUserFieldsAreReturnedWithoutSubmittedValues()
            throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        String requestBody = """
                {
                  "email": "invalid-email",
                  "firstName": " ",
                  "lastName": "",
                  "password": "short"
                }
                """;

        MvcResult result = attemptCreateUser(adminSession, requestBody)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.email").isNotEmpty())
                .andExpect(jsonPath("$.fieldErrors.firstName").isNotEmpty())
                .andExpect(jsonPath("$.fieldErrors.lastName").isNotEmpty())
                .andExpect(jsonPath("$.fieldErrors.password").isNotEmpty())
                .andReturn();

        assertThat(result.getResponse().getContentAsString())
                .doesNotContain("short");
        assertThat(userRepository.count()).isEqualTo(3L);
    }

    @Test
    void duplicateEmailIsRejectedCaseInsensitively() throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);

        attemptCreateUser(
                adminSession,
                validCreateUserRequest("USER@WITNESS.TEST", "NewUserPass123!"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message")
                        .value("Cette adresse email est déjà utilisée."));

        assertThat(userRepository.count()).isEqualTo(3L);
    }

    @Test
    void missingCsrfTokenIsRejected() throws Exception {
        MockHttpSession session = new MockHttpSession();

        mockMvc.perform(post("/api/auth/login")
                        .session(session)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", USER_EMAIL)
                        .param("password", TEST_PASSWORD))
                .andExpect(status().isForbidden());

        assertNotAuthenticated(session);
    }

    @Test
    void invalidCsrfTokenIsRejected() throws Exception {
        MockHttpSession session = new MockHttpSession();
        CsrfData csrf = fetchCsrf(session);

        mockMvc.perform(post("/api/auth/login")
                        .session(session)
                        .header(csrf.headerName(), "invalid-csrf-token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", USER_EMAIL)
                        .param("password", TEST_PASSWORD))
                .andExpect(status().isForbidden());

        assertNotAuthenticated(session);
    }

    private User createAccount(
            String email, UserRole role, boolean active) {

        User account = new User(
                email,
                passwordEncoder.encode(TEST_PASSWORD),
                "Test",
                "Account",
                role
        );

        if (!active) {
            account.deactivate();
        }

        return userRepository.saveAndFlush(account);
    }

    private CsrfData fetchCsrf(MockHttpSession session) throws Exception {
        MvcResult result = mockMvc.perform(
                        get("/api/auth/csrf").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.headerName").value("X-CSRF-TOKEN"))
                .andReturn();

        String body = result.getResponse().getContentAsString();
        String headerName = JsonPath.read(body, "$.headerName");
        String token = JsonPath.read(body, "$.token");

        return new CsrfData(headerName, token);
    }

    private ResultActions attemptLogin(
            MockHttpSession session,
            String email,
            String password) throws Exception {

        CsrfData csrf = fetchCsrf(session);

        return mockMvc.perform(post("/api/auth/login")
                .session(session)
                .header(csrf.headerName(), csrf.token())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", email)
                .param("password", password));
    }

    private ResultActions attemptCreateUser(
            MockHttpSession session, String requestBody) throws Exception {

        CsrfData csrf = fetchCsrf(session);

        return mockMvc.perform(post("/api/admin/users")
                .session(session)
                .header(csrf.headerName(), csrf.token())
                .contentType(MediaType.APPLICATION_JSON)
                .content(requestBody));
    }

    private String validCreateUserRequest(String email, String password) {
        return """
                {
                  "email": "%s",
                  "firstName": "New",
                  "lastName": "User",
                  "password": "%s"
                }
                """.formatted(email, password);
    }

    private MockHttpSession loginAs(String email) throws Exception {
        MockHttpSession session = new MockHttpSession();

        MvcResult result = attemptLogin(session, email, TEST_PASSWORD)
                .andExpect(status().isNoContent())
                .andReturn();

        MockHttpSession authenticatedSession =
                (MockHttpSession) result.getRequest().getSession(false);

        assertThat(authenticatedSession).isNotNull();
        return authenticatedSession;
    }

    private void assertCurrentAccount(
            MockHttpSession session, User account) throws Exception {

        MvcResult result = mockMvc.perform(
                        get("/api/auth/me").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id")
                        .value(account.getId().toString()))
                .andExpect(jsonPath("$.email").value(account.getEmail()))
                .andExpect(jsonPath("$.firstName")
                        .value(account.getFirstName()))
                .andExpect(jsonPath("$.lastName")
                        .value(account.getLastName()))
                .andExpect(jsonPath("$.role")
                        .value(account.getRole().name()))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist())
                .andReturn();

        assertThat(result.getResponse().getContentAsString())
                .doesNotContain(TEST_PASSWORD, "{bcrypt}");
    }

    private void assertRejectedLogin(
            String email, String password) throws Exception {

        MockHttpSession session = new MockHttpSession();

        attemptLogin(session, email, password)
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(""));

        assertNotAuthenticated(session);
    }

    private void assertNotAuthenticated(
            MockHttpSession session) throws Exception {

        assertThat(session.getAttribute(
                HttpSessionSecurityContextRepository
                        .SPRING_SECURITY_CONTEXT_KEY))
                .isNull();

        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isUnauthorized());
    }

    private record CsrfData(String headerName, String token) {
    }

    /**
     * Supplies a test-only route for checking ADMIN authorization.
     */
    @TestConfiguration(proxyBeanMethods = false)
    static class AdminProbeConfiguration {

        @Bean
        RouterFunction<ServerResponse> adminProbe() {
            return RouterFunctions.route(
                    RequestPredicates.GET("/api/admin/auth-test"),
                    request -> ServerResponse.ok().body("ok")
            );
        }
    }
}
