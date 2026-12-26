package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.reporting.ServiceAvailabilityResponse;
import com.witness.backend.reporting.ServiceAvailabilityService;
import static org.mockito.Mockito.when;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.context.SecurityContext;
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
@SpringBootTest(
        classes = BackendApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT
)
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

    @LocalServerPort
    private int port;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @MockitoBean
    private ServiceAvailabilityService serviceAvailability;

    private User user;
    private User admin;

    @BeforeEach
    void createTestAccounts() {
        userRepository.deleteAll();
        userRepository.flush();

        user = createAccount(USER_EMAIL, UserRole.USER, true);
        admin = createAccount(ADMIN_EMAIL, UserRole.ADMIN, true);
        createAccount(DISABLED_EMAIL, UserRole.USER, false);
    }

    @Test
    void deleteRequiresAdminCsrfAndManagedAccount() throws Exception {
        var path = "/api/admin/users/" + user.getId();
        var anonymous = new MockHttpSession();
        var token = fetchCsrf(anonymous);
        mockMvc.perform(delete(path).session(anonymous).header(token.headerName(), token.token()))
                .andExpect(status().isUnauthorized());
        var ordinary = loginAs(USER_EMAIL);
        token = fetchCsrf(ordinary);
        mockMvc.perform(delete(path).session(ordinary).header(token.headerName(), token.token()))
                .andExpect(status().isForbidden());
        var manager = loginAs(ADMIN_EMAIL);
        mockMvc.perform(delete(path).session(manager)).andExpect(status().isForbidden());
        token = fetchCsrf(manager);
        mockMvc.perform(delete("/api/admin/users/" + admin.getId()).session(manager)
                        .header(token.headerName(), token.token())).andExpect(status().isNotFound());
        assertThat(userRepository.existsById(user.getId())).isTrue();
        assertThat(userRepository.existsById(admin.getId())).isTrue();
    }

    @Test
    void deleteInvalidatesExistingSessionAndRejectsMissingAccount() throws Exception {
        var oldSession = loginAs(USER_EMAIL);
        var manager = loginAs(ADMIN_EMAIL);
        var token = fetchCsrf(manager);
        var path = "/api/admin/users/" + user.getId();
        mockMvc.perform(delete(path).session(manager).header(token.headerName(), token.token()))
                .andExpect(status().isNoContent());
        assertThat(userRepository.existsById(user.getId())).isFalse();
        mockMvc.perform(get("/api/auth/me").session(oldSession)).andExpect(status().isUnauthorized());
        assertThat(oldSession.isInvalid()).isTrue();
        mockMvc.perform(delete(path).session(manager).header(token.headerName(), token.token()))
                .andExpect(status().isNotFound());
    }

    @Test
    @org.springframework.transaction.annotation.Transactional
    void deletePreservesCaptureAndAccount(@Autowired org.springframework.jdbc.core.JdbcTemplate jdbc) throws Exception {
        var manager = loginAs(ADMIN_EMAIL);
        var token = fetchCsrf(manager);
        jdbc.update("""
                insert into captures (id, owner_id, original_filename, file_format, storage_key,
                    size_bytes, sha256, status, created_at)
                values (?, ?, 'test.pcap', 'PCAP', 'test.pcap', 24, repeat('a',64), 'PENDING_VALIDATION', now())
                """, java.util.UUID.randomUUID(), user.getId());
        mockMvc.perform(delete("/api/admin/users/" + user.getId()).session(manager)
                        .header(token.headerName(), token.token()))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("Deactivate")));
        assertThat(jdbc.queryForObject("select count(*) from captures where owner_id = ?", Integer.class,
                user.getId())).isEqualTo(1);
        assertThat(userRepository.existsById(user.getId())).isTrue();
    }

    @Test
    @org.springframework.transaction.annotation.Transactional
    void deletePreservesAuditActor(@Autowired org.springframework.jdbc.core.JdbcTemplate jdbc) throws Exception {
        var manager = loginAs(ADMIN_EMAIL);
        var token = fetchCsrf(manager);
        jdbc.update("""
                insert into audit_logs(actor_id, action, outcome, details, occurred_at)
                values (?, 'TEST', 'SUCCESS', '{}', now())
                """, user.getId());
        mockMvc.perform(delete("/api/admin/users/" + user.getId()).session(manager)
                        .header(token.headerName(), token.token())).andExpect(status().isConflict());
        assertThat(jdbc.queryForObject("select count(*) from audit_logs where actor_id = ?", Integer.class,
                user.getId())).isEqualTo(1);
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
    void onlyAdminCanReadAllowlistedServiceAvailability() throws Exception {
        mockMvc.perform(get("/api/admin/services/health"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/admin/services/health").session(loginAs(USER_EMAIL)))
                .andExpect(status().isForbidden());

        when(serviceAvailability.snapshot()).thenReturn(new ServiceAvailabilityResponse(java.util.List.of(
                new ServiceAvailabilityResponse.ServiceCheck("application",
                        ServiceAvailabilityResponse.State.UP, ServiceAvailabilityResponse.Reason.HEALTHY,
                        java.time.Instant.parse("2026-12-24T12:00:00Z")),
                new ServiceAvailabilityResponse.ServiceCheck("engine",
                        ServiceAvailabilityResponse.State.UNKNOWN, ServiceAvailabilityResponse.Reason.TIMEOUT,
                        java.time.Instant.parse("2026-12-24T12:00:02Z")))));
        mockMvc.perform(get("/api/admin/services/health").session(loginAs(ADMIN_EMAIL)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.services[0].service").value("application"))
                .andExpect(jsonPath("$.services[0].state").value("UP"))
                .andExpect(jsonPath("$.services[1].reason").value("TIMEOUT"))
                .andExpect(jsonPath("$.services[1].checkedAt").exists())
                .andExpect(jsonPath("$.internalUrl").doesNotExist());

        MockHttpSession staleSession = loginAs(ADMIN_EMAIL);
        admin.deactivate();
        userRepository.saveAndFlush(admin);
        mockMvc.perform(get("/api/admin/services/health").session(staleSession))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void userCanUpdateOnlyOwnProfileAndMustSignInAgain() throws Exception {
        MockHttpSession session = loginAs(USER_EMAIL);
        CsrfData csrf = fetchCsrf(session);
        mockMvc.perform(put("/api/auth/me")
                        .session(session)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"  NEW@WITNESS.TEST  ","firstName":"  Mina  ","lastName":"  Ali  ",
                                 "role":"ADMIN","passwordHash":"injected","id":"%s"}
                                """.formatted(admin.getId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(user.getId().toString()))
                .andExpect(jsonPath("$.email").value("new@witness.test"))
                .andExpect(jsonPath("$.firstName").value("Mina"))
                .andExpect(jsonPath("$.lastName").value("Ali"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        assertThat(session.isInvalid()).isTrue();
        User updated = userRepository.findById(user.getId()).orElseThrow();
        assertThat(updated.getEmail()).isEqualTo("new@witness.test");
        assertThat(updated.getRole()).isEqualTo(UserRole.USER);
        assertThat(userRepository.findById(admin.getId()).orElseThrow().getEmail()).isEqualTo(ADMIN_EMAIL);
        assertCurrentAccount(loginAs("new@witness.test"), updated);
        assertRejectedLogin(USER_EMAIL, TEST_PASSWORD);
    }

    @Test
    void adminCanUpdateOwnProfile() throws Exception {
        MockHttpSession session = loginAs(ADMIN_EMAIL);
        CsrfData csrf = fetchCsrf(session);
        mockMvc.perform(put("/api/auth/me").session(session)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"admin-new@witness.test","firstName":"Ada","lastName":"Admin"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ADMIN"));
        assertThat(session.isInvalid()).isTrue();
        assertCurrentAccount(loginAs("admin-new@witness.test"), userRepository.findById(admin.getId()).orElseThrow());
    }

    @Test
    void ownProfileUpdateRequiresAuthenticationCsrfAndValidUniqueFields() throws Exception {
        String valid = """
                {"email":"another@witness.test","firstName":"Test","lastName":"Account"}
                """;
        MockHttpSession anonymous = new MockHttpSession();
        CsrfData anonymousCsrf = fetchCsrf(anonymous);
        mockMvc.perform(put("/api/auth/me").session(anonymous)
                        .header(anonymousCsrf.headerName(), anonymousCsrf.token())
                        .contentType(MediaType.APPLICATION_JSON).content(valid))
                .andExpect(status().isUnauthorized());

        MockHttpSession session = loginAs(USER_EMAIL);
        mockMvc.perform(put("/api/auth/me").session(session)
                        .contentType(MediaType.APPLICATION_JSON).content(valid))
                .andExpect(status().isForbidden());
        CsrfData csrf = fetchCsrf(session);
        mockMvc.perform(put("/api/auth/me").session(session)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"invalid","firstName":" ","lastName":""}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.firstName").exists());
        mockMvc.perform(put("/api/auth/me").session(session)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"ADMIN@WITNESS.TEST","firstName":"Test","lastName":"Account"}
                                """))
                .andExpect(status().isConflict());
        assertThat(session.isInvalid()).isFalse();
        assertThat(userRepository.findById(user.getId()).orElseThrow().getEmail()).isEqualTo(USER_EMAIL);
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
                        .value("This email address is already in use."));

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

    @Test
    void logoutInvalidatesSessionAndClearsSecurityContext() throws Exception {
        MockHttpSession session = loginAs(USER_EMAIL);
        SecurityContext securityContext = (SecurityContext) session.getAttribute(
                HttpSessionSecurityContextRepository
                        .SPRING_SECURITY_CONTEXT_KEY);
        assertThat(securityContext).isNotNull();

        CsrfData csrf = fetchCsrf(session);

        MvcResult result = mockMvc.perform(post("/api/auth/logout")
                        .session(session)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent())
                .andReturn();

        assertThat(session.isInvalid()).isTrue();
        assertThat(securityContext.getAuthentication()).isNull();
        assertThat(result.getResponse().getHeader("Set-Cookie"))
                .contains("JSESSIONID=", "Path=/", "Max-Age=0");
    }

    @Test
    void logoutRejectsMissingAndInvalidCsrfTokens() throws Exception {
        MockHttpSession session = loginAs(USER_EMAIL);
        CsrfData csrf = fetchCsrf(session);

        mockMvc.perform(post("/api/auth/logout").session(session))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/auth/logout")
                        .session(session)
                        .header(csrf.headerName(), "invalid-csrf-token"))
                .andExpect(status().isForbidden());

        assertCurrentAccount(session, user);
    }

    @Test
    void userCanLogoutAndPreviousSessionIdentifierIsRejected()
            throws Exception {

        assertHttpLogoutInvalidatesSession(USER_EMAIL);
    }

    @Test
    void adminCanLogoutAndPreviousSessionIdentifierIsRejected()
            throws Exception {

        assertHttpLogoutInvalidatesSession(ADMIN_EMAIL);
    }

    @Test
    void unauthenticatedAndRepeatedLogoutReturnNoContent() throws Exception {
        BrowserSession browser = newBrowserSession();

        assertThat(postHttpLogout(browser).statusCode()).isEqualTo(204);
        assertThat(postHttpLogout(browser).statusCode()).isEqualTo(204);
    }

    @Test
    void userCanLoginAgainAfterLogout() throws Exception {
        BrowserSession browser = newBrowserSession();
        loginOverHttp(browser, USER_EMAIL);

        assertThat(postHttpLogout(browser).statusCode()).isEqualTo(204);
        loginOverHttp(browser, USER_EMAIL);

        assertThat(send(browser.client(), "GET", "/api/auth/me", null)
                .statusCode()).isEqualTo(200);
    }

    @Test
    void adminExportsTheDashboardCountsAndRejectsAStaleSnapshot() throws Exception {
        String path = "/api/admin/statistics/accounts";
        MockHttpSession session = loginAs(ADMIN_EMAIL);
        String dashboard = mockMvc.perform(get(path).session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.period").value("All time"))
                .andExpect(jsonPath("$.total").value(2))
                .andExpect(jsonPath("$.active").value(1))
                .andExpect(jsonPath("$.inactive").value(1))
                .andReturn().getResponse().getContentAsString();
        String snapshot = JsonPath.read(dashboard, "$.snapshot");

        var response = mockMvc.perform(get(path + "/export.csv").session(session).param("snapshot", snapshot))
                .andExpect(status().isOk())
                .andExpect(content().contentType("text/csv;charset=UTF-8"))
                .andReturn().getResponse();
        assertThat(response.getHeader("Content-Disposition")).contains("attachment", "witness-account-statistics.csv");
        String[] lines = response.getContentAsString().split("\r\n");
        assertThat(lines).hasSize(2);
        assertThat(lines[0]).isEqualTo("period,generated_at_utc,total_users,active_users,inactive_users");
        String[] columns = lines[1].split(",");
        assertThat(columns).hasSize(5);
        assertThat(columns[0]).isEqualTo("\"All time\"");
        assertThat(java.time.Instant.parse(columns[1].replace("\"", ""))).isNotNull();
        assertThat(columns).endsWith("2", "1", "1");

        userRepository.deleteAll(userRepository.findAllByRoleOrderByCreatedAtDesc(UserRole.USER));
        mockMvc.perform(get(path + "/export.csv").session(session).param("snapshot", snapshot))
                .andExpect(status().isConflict());
        mockMvc.perform(get(path + "/export.csv").session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.endsWith(",0,0,0\r\n")));
    }

    @Test
    void accountStatisticsAndCsvRequireAdminEvenWhenCalledDirectly() throws Exception {
        MockHttpSession session = loginAs(USER_EMAIL);
        for (String path : new String[] {"/api/admin/statistics/accounts", "/api/admin/statistics/accounts/export.csv"}) {
            mockMvc.perform(get(path)).andExpect(status().isUnauthorized());
            mockMvc.perform(get(path).session(session)).andExpect(status().isForbidden());
        }
    }

    @Test
    void adminCanListUserAccounts() throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);

        mockMvc.perform(get("/api/admin/users").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].role").value("USER"))
                .andExpect(jsonPath("$[0].active").exists());
    }

    @Test
    void anonymousAndUserCannotListAccounts() throws Exception {
        mockMvc.perform(get("/api/admin/users"))
                .andExpect(status().isUnauthorized());

        MockHttpSession userSession = loginAs(USER_EMAIL);

        mockMvc.perform(get("/api/admin/users").session(userSession))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCanUpdateUserProfile() throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);

        String requestBody = """
                {
                  "email": "  updated@witness.test  ",
                  "firstName": "  Updated  ",
                  "lastName": "  Account  "
                }
                """;

        CsrfData csrf = fetchCsrf(adminSession);

        mockMvc.perform(put("/api/admin/users/" + user.getId())
                        .session(adminSession)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email")
                        .value("updated@witness.test"))
                .andExpect(jsonPath("$.firstName").value("Updated"))
                .andExpect(jsonPath("$.lastName").value("Account"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.active").value(true));

        User updated = userRepository.findById(user.getId()).orElseThrow();

        assertThat(updated.getEmail()).isEqualTo("updated@witness.test");
        assertThat(updated.getFirstName()).isEqualTo("Updated");
        assertThat(updated.getLastName()).isEqualTo("Account");
    }


    @Test
    void duplicateEmailUpdateIsRejectedWithoutChangingAccount()
            throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);

        String requestBody = """
                {
                  "email": "ADMIN@WITNESS.TEST",
                  "firstName": "Changed",
                  "lastName": "Account"
                }
                """;

        CsrfData csrf = fetchCsrf(adminSession);

        mockMvc.perform(put("/api/admin/users/" + user.getId())
                        .session(adminSession)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isConflict());

        User unchanged = userRepository.findById(user.getId())
                .orElseThrow();

        assertThat(unchanged.getEmail()).isEqualTo(USER_EMAIL);
        assertThat(unchanged.getFirstName()).isEqualTo("Test");
        assertThat(unchanged.getLastName()).isEqualTo("Account");
    }

    @Test
    void invalidUpdateIsRejectedWithoutChangingAccount() throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);

        String requestBody = """
                {
                  "email": "invalid-email",
                  "firstName": " ",
                  "lastName": ""
                }
                """;

        CsrfData csrf = fetchCsrf(adminSession);

        mockMvc.perform(put("/api/admin/users/" + user.getId())
                        .session(adminSession)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.firstName").exists())
                .andExpect(jsonPath("$.fieldErrors.lastName").exists());

        User unchanged = userRepository.findById(user.getId())
                .orElseThrow();

        assertThat(unchanged.getEmail()).isEqualTo(USER_EMAIL);
        assertThat(unchanged.getFirstName()).isEqualTo("Test");
        assertThat(unchanged.getLastName()).isEqualTo("Account");
    }

    @Test
    void userCannotUpdateAnotherAccount() throws Exception {
        MockHttpSession userSession = loginAs(USER_EMAIL);
        CsrfData csrf = fetchCsrf(userSession);

        String requestBody = """
                {
                  "email": "changed@witness.test",
                  "firstName": "Changed",
                  "lastName": "Account"
                }
                """;

        mockMvc.perform(put("/api/admin/users/" + user.getId())
                        .session(userSession)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());

        assertThat(userRepository.findById(user.getId()).orElseThrow()
                .getEmail()).isEqualTo(USER_EMAIL);
    }


    @Test
    void adminCanDeactivateUserAccount() throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        CsrfData csrf = fetchCsrf(adminSession);

        mockMvc.perform(patch(
                        "/api/admin/users/" + user.getId() + "/deactivate")
                        .session(adminSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false))
                .andExpect(jsonPath("$.email").value(USER_EMAIL));

        User deactivated = userRepository.findById(user.getId())
                .orElseThrow();

        assertThat(deactivated.isActive()).isFalse();
    }


    @Test
    void deactivatedUserCannotReuseExistingSession() throws Exception {
        MockHttpSession userSession = loginAs(USER_EMAIL);

        // Confirm that the user's session initially works.
        mockMvc.perform(get("/api/auth/me").session(userSession))
                .andExpect(status().isOk());

        // An administrator deactivates the account.
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        CsrfData csrf = fetchCsrf(adminSession);

        mockMvc.perform(patch(
                        "/api/admin/users/" + user.getId() + "/deactivate")
                        .session(adminSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));

        // The previously authenticated user's next request must fail.
        mockMvc.perform(get("/api/auth/me").session(userSession))
                .andExpect(status().isUnauthorized());

        assertThat(userSession.isInvalid()).isTrue();
    }


    @Test
    void anonymousAndUserCannotDeactivateAccounts() throws Exception {
        MockHttpSession anonymousSession = new MockHttpSession();
        CsrfData anonymousCsrf = fetchCsrf(anonymousSession);

        mockMvc.perform(patch(
                        "/api/admin/users/" + user.getId() + "/deactivate")
                        .session(anonymousSession)
                        .header(anonymousCsrf.headerName(), anonymousCsrf.token()))
                .andExpect(status().isUnauthorized());

        MockHttpSession userSession = loginAs(USER_EMAIL);
        CsrfData csrf = fetchCsrf(userSession);

        mockMvc.perform(patch(
                        "/api/admin/users/" + user.getId() + "/deactivate")
                        .session(userSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isForbidden());

        assertThat(userRepository.findById(user.getId()).orElseThrow()
                .isActive()).isTrue();
    }

    @Test
    void adminCannotDeactivateAnotherAdmin() throws Exception {
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        CsrfData csrf = fetchCsrf(adminSession);

        mockMvc.perform(patch(
                        "/api/admin/users/" + admin.getId() + "/deactivate")
                        .session(adminSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNotFound());

        assertThat(userRepository.findById(admin.getId()).orElseThrow()
                .isActive()).isTrue();
    }

    @Test
    void adminCanReactivateUserButOldSessionStaysInvalid() throws Exception {
        MockHttpSession oldUserSession = loginAs(USER_EMAIL);
        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        CsrfData csrf = fetchCsrf(adminSession);
        String path = "/api/admin/users/" + user.getId();

        mockMvc.perform(patch(path + "/deactivate").session(adminSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.active").value(false));
        attemptLogin(new MockHttpSession(), USER_EMAIL, TEST_PASSWORD)
                .andExpect(status().isUnauthorized());

        mockMvc.perform(patch(path + "/activate").session(adminSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.active").value(true));
        var firstActivation = userRepository.findById(user.getId()).orElseThrow().getUpdatedAt();
        mockMvc.perform(patch(path + "/activate").session(adminSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.active").value(true));
        assertThat(userRepository.findById(user.getId()).orElseThrow().getUpdatedAt())
                .isEqualTo(firstActivation);

        mockMvc.perform(get("/api/auth/me").session(oldUserSession))
                .andExpect(status().isUnauthorized());
        assertThat(oldUserSession.isInvalid()).isTrue();
        assertThat(userRepository.findById(user.getId()).orElseThrow().isActive()).isTrue();
        assertCurrentAccount(loginAs(USER_EMAIL), user);
    }

    @Test
    void activationRequiresAdminAndCsrfAndOnlyManagesUsers() throws Exception {
        String path = "/api/admin/users/" + user.getId() + "/activate";
        MockHttpSession anonymousSession = new MockHttpSession();
        CsrfData anonymousCsrf = fetchCsrf(anonymousSession);
        mockMvc.perform(patch(path).session(anonymousSession)
                        .header(anonymousCsrf.headerName(), anonymousCsrf.token()))
                .andExpect(status().isUnauthorized());

        MockHttpSession userSession = loginAs(USER_EMAIL);
        CsrfData userCsrf = fetchCsrf(userSession);
        mockMvc.perform(patch(path).session(userSession)
                        .header(userCsrf.headerName(), userCsrf.token()))
                .andExpect(status().isForbidden());

        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        CsrfData adminCsrf = fetchCsrf(adminSession);
        mockMvc.perform(patch(path).session(adminSession)).andExpect(status().isForbidden());
        mockMvc.perform(patch("/api/admin/users/" + admin.getId() + "/activate")
                        .session(adminSession).header(adminCsrf.headerName(), adminCsrf.token()))
                .andExpect(status().isNotFound());
        mockMvc.perform(patch("/api/admin/users/" + java.util.UUID.randomUUID() + "/activate")
                        .session(adminSession).header(adminCsrf.headerName(), adminCsrf.token()))
                .andExpect(status().isNotFound());
        assertThat(userRepository.findById(user.getId()).orElseThrow().isActive()).isTrue();
    }


    @Test
    void anonymousCannotUpdateUserAccount() throws Exception {
        MockHttpSession anonymousSession = new MockHttpSession();
        CsrfData csrf = fetchCsrf(anonymousSession);

        String requestBody = """
                {
                  "email": "changed@witness.test",
                  "firstName": "Changed",
                  "lastName": "Account"
                }
                """;

        mockMvc.perform(put("/api/admin/users/" + user.getId())
                        .session(anonymousSession)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isUnauthorized());

        User unchanged = userRepository.findById(user.getId())
                .orElseThrow();

        assertThat(unchanged.getEmail()).isEqualTo(USER_EMAIL);
        assertThat(unchanged.getFirstName()).isEqualTo("Test");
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

    private void assertHttpLogoutInvalidatesSession(String email)
            throws Exception {

        BrowserSession browser = newBrowserSession();
        loginOverHttp(browser, email);

        assertThat(send(browser.client(), "GET", "/api/auth/me", null)
                .statusCode()).isEqualTo(200);

        String previousSessionId = browser.cookieManager()
                .getCookieStore()
                .getCookies()
                .stream()
                .filter(cookie -> cookie.getName().equals("JSESSIONID"))
                .map(HttpCookie::getValue)
                .findFirst()
                .orElseThrow();

        HttpResponse<String> logoutResponse = postHttpLogout(browser);

        assertThat(logoutResponse.statusCode()).isEqualTo(204);
        assertThat(logoutResponse.body()).isEmpty();
        assertThat(logoutResponse.headers().allValues("Set-Cookie"))
                .anySatisfy(cookie -> assertThat(cookie)
                        .contains("JSESSIONID=", "Path=/", "Expires="));
        assertThat(browser.cookieManager().getCookieStore().getCookies())
                .noneMatch(cookie -> cookie.getName().equals("JSESSIONID"));
        assertThat(send(browser.client(), "GET", "/api/auth/me", null)
                .statusCode()).isEqualTo(401);

        HttpResponse<String> staleSessionResponse = send(
                HttpClient.newHttpClient(),
                "GET",
                "/api/auth/me",
                "JSESSIONID=" + previousSessionId
        );
        assertThat(staleSessionResponse.statusCode()).isEqualTo(401);
    }

    private BrowserSession newBrowserSession() {
        CookieManager cookieManager = new CookieManager(
                null, CookiePolicy.ACCEPT_ALL);
        HttpClient client = HttpClient.newBuilder()
                .cookieHandler(cookieManager)
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        return new BrowserSession(client, cookieManager);
    }

    private void loginOverHttp(BrowserSession browser, String email)
            throws Exception {

        CsrfData csrf = fetchCsrf(browser.client());
        String body = "email=" + URLEncoder.encode(
                email, StandardCharsets.UTF_8)
                + "&password=" + URLEncoder.encode(
                TEST_PASSWORD, StandardCharsets.UTF_8);
        HttpRequest request = HttpRequest.newBuilder(endpoint("/api/auth/login"))
                .header(csrf.headerName(), csrf.token())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        assertThat(browser.client().send(
                request, HttpResponse.BodyHandlers.ofString()).statusCode())
                .isEqualTo(204);
    }

    private HttpResponse<String> postHttpLogout(BrowserSession browser)
            throws Exception {

        CsrfData csrf = fetchCsrf(browser.client());
        HttpRequest request = HttpRequest.newBuilder(
                        endpoint("/api/auth/logout"))
                .header(csrf.headerName(), csrf.token())
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();
        return browser.client().send(
                request, HttpResponse.BodyHandlers.ofString());
    }

    private CsrfData fetchCsrf(HttpClient client) throws Exception {
        HttpResponse<String> response = send(
                client, "GET", "/api/auth/csrf", null);
        assertThat(response.statusCode()).isEqualTo(200);
        return new CsrfData(
                JsonPath.read(response.body(), "$.headerName"),
                JsonPath.read(response.body(), "$.token")
        );
    }

    private HttpResponse<String> send(
            HttpClient client, String method, String path, String cookie)
            throws Exception {

        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint(path))
                .timeout(Duration.ofSeconds(10));
        if (cookie != null) {
            request.header("Cookie", cookie);
        }
        if (method.equals("GET")) {
            request.GET();
        } else {
            throw new IllegalArgumentException("Unsupported test method.");
        }
        return client.send(
                request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private URI endpoint(String path) {
        return URI.create("http://localhost:" + port + path);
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

    private record BrowserSession(
            HttpClient client, CookieManager cookieManager) {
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
