package com.witness.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import com.jayway.jsonpath.JsonPath;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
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

@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(properties = {
        "springdoc.api-docs.enabled=true",
        "springdoc.swagger-ui.enabled=true",
        "witness.analysis.enabled=false",
        "witness.validation.enabled=false"
})
@AutoConfigureMockMvc
class ApiDocumentationIntegrationTests {
    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_openapi_test")
            .withUsername("witness_test")
            .withPassword("witness_test");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder encoder;
    @Autowired ObjectMapper mapper;

    @Test
    void exposesAllImplementedApiRoutesOnlyToAuthenticatedUsers() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isUnauthorized());
        mvc.perform(get("/v3/api-docs.yaml")).andExpect(status().isUnauthorized());
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isUnauthorized());

        MockHttpSession session = login();
        JsonNode spec = mapper.readTree(mvc.perform(get("/v3/api-docs").session(session))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertTrue(spec.path("openapi").asText().startsWith("3."));
        assertTrue(spec.path("info").path("title").asText().equals("WITNESS API"));
        assertRelativeServerUrl(spec);
        String[] paths = {"/api/auth/csrf", "/api/auth/login", "/api/auth/logout", "/api/auth/me",
                "/api/admin/users", "/api/admin/services/health",
                "/api/admin/models/evaluations", "/api/admin/models/current",
                "/api/admin/users/{id}",
                "/api/admin/statistics", "/api/admin/statistics/accounts", "/api/admin/statistics/accounts/export.csv",
                "/api/admin/audit", "/api/admin/analyses",
                "/api/admin/users/{id}/deactivate", "/api/admin/users/{id}/activate", "/api/captures",
                "/api/captures/{id}", "/api/captures/{id}/preview", "/api/analyses",
                "/api/analyses/{analysisId}/explanations",
                "/api/analyses/{analysisId}/explanations/global",
                "/api/analyses/{analysisId}/results",
                "/api/analyses/{analysisId}/results/export.csv",
                "/api/analyses/captures/{captureId}/latest-results"};
        for (String path : paths) {
            assertTrue(spec.path("paths").has(path), path);
        }
        assertEquals(paths.length, spec.path("paths").size());
        assertFalse(spec.path("paths").has("/internal/predictions/classify"));
        assertTrue(spec.path("paths").path("/api/analyses").path("post")
                .path("responses").has("202"));
        JsonNode explanation = spec.path("paths").path("/api/analyses/{analysisId}/explanations").path("post");
        JsonNode contract = mapper.readTree(Files.readAllBytes(
                Path.of("../docs/api/xai/v1/public.openapi.json")));
        JsonNode contractOperation = contract.path("paths")
                .path("/api/analyses/{analysisId}/explanations").path("post");
        assertEquals(contractOperation.path("operationId").asText(), explanation.path("operationId").asText());
        String requestRef = explanation.path("requestBody").path("content")
                .path("application/json").path("schema").path("$ref").asText();
        assertTrue(requestRef.startsWith("#/components/schemas/"), requestRef);
        JsonNode requestSchema = spec.path("components").path("schemas")
                .path(requestRef.substring("#/components/schemas/".length()));
        assertTrue(requestSchema.path("properties").has("observationId"));
        assertTrue(requestSchema.path("properties").has("method"));
        assertEquals(2, requestSchema.path("properties").size());
        for (String code : new String[]{"200", "400", "401", "403", "404", "409", "413", "429", "502", "503", "504"}) {
            assertTrue(contractOperation.path("responses").has(code), "contract " + code);
            assertTrue(explanation.path("responses").has(code), "runtime " + code);
        }
        assertTrue(spec.path("paths").path("/api/analyses").path("post")
                .path("parameters").toString().contains("X-CSRF-TOKEN"));
        assertFalse(spec.path("paths").path("/api/analyses").path("post")
                .path("parameters").toString().contains("AuthenticatedUser"));
        assertTrue(spec.path("paths").path("/api/auth/login").path("post")
                .path("requestBody").path("content").has("application/x-www-form-urlencoded"));
        assertTrue(spec.path("components").path("securitySchemes").has("sessionCookie"));
        assertTrue(spec.path("components").path("schemas").path("CreateUserRequest")
                .path("properties").path("password").path("writeOnly").asBoolean());
        assertTrue(spec.path("components").path("schemas").path("AnalysisResponse")
                .path("required").toString().contains("createdAt"));
        assertTrue(spec.path("components").path("schemas").path("AnalysisResultsResponse")
                .path("required").toString().contains("predictions"));
        assertTrue(spec.path("components").path("schemas").path("AnalysisResultsResponse")
                .path("required").toString().contains("filter"));
        for (String field : new String[] {"totalFlows", "benignFlows", "maliciousFlows", "totalElements"}) {
            assertTrue(spec.path("components").path("schemas").path("AnalysisResultsResponse")
                    .path("properties").has(field), field);
        }
        for (String path : new String[] {"/api/analyses/{analysisId}/results",
                "/api/analyses/{analysisId}/results/export.csv",
                "/api/analyses/captures/{captureId}/latest-results"}) {
            for (String code : new String[] {"200", "400", "401", "403", "404", "409"}) {
                assertTrue(spec.path("paths").path(path).path("get").path("responses").has(code),
                        path + " " + code);
            }
        }
        assertEquals("#/components/schemas/AnalysisErrorResponse",
                spec.path("paths").path("/api/analyses").path("post").path("responses")
                        .path("409").path("content").path("application/json")
                        .path("schema").path("$ref").asText());
        assertFalse(spec.toString().contains("passwordHash"));
        assertFalse(spec.toString().contains("WITNESS_ENGINE_INTERNAL_TOKEN"));
        assertFalse(spec.path("components").path("schemas").has("User"));

        byte[] yaml = mvc.perform(get("/v3/api-docs.yaml").session(session))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        String export = System.getProperty("witness.openapi.export");
        if (export != null) {
            Files.write(Path.of(export), yaml);
        }
        JsonNode userSpec = mapper.readTree(mvc.perform(get("/v3/api-docs/user").session(session))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertTrue(userSpec.path("paths").has("/api/captures"));
        assertRelativeServerUrl(userSpec);
        JsonNode administrationSpec = mapper.readTree(mvc.perform(get("/v3/api-docs/administration").session(session))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertRelativeServerUrl(administrationSpec);
        JsonNode administrationPaths = administrationSpec.path("paths");
        JsonNode adminHistoryResponses = administrationPaths.path("/api/admin/analyses").path("get").path("responses");
        for (String code : new String[] {"200", "400", "401", "403"}) {
            assertTrue(adminHistoryResponses.has(code), code);
        }
        JsonNode administrationSchemas = administrationSpec.path("components").path("schemas");
        assertEquals("#/components/schemas/AdminAnalysisJob", administrationSchemas.path("AdminAnalysisHistoryResponse")
                .path("properties").path("analyses").path("items").path("$ref").asText());
        JsonNode adminJob = administrationSchemas.path("AdminAnalysisJob").path("properties");
        assertEquals(3, adminJob.size());
        for (String property : new String[] {"id", "createdAt", "status"}) {
            assertTrue(adminJob.has(property), property);
        }
        assertTrue(administrationPaths.path("/api/admin/statistics/accounts").has("get"));
        JsonNode exportResponses = administrationPaths.path("/api/admin/statistics/accounts/export.csv")
                .path("get").path("responses");
        assertTrue(exportResponses.path("200").path("content").has("text/csv"));
        for (String code : new String[] {"401", "403", "409"}) {
            assertTrue(exportResponses.has(code), code);
        }
        mvc.perform(get("/swagger-ui/index.html").session(session))
                .andExpect(status().isOk());
        mvc.perform(get("/swagger-ui/swagger-ui.css").session(session))
                .andExpect(status().isOk());
        mvc.perform(get("/swagger-ui/swagger-ui-bundle.js").session(session))
                .andExpect(status().isOk());
        mvc.perform(get("/v3/api-docs/swagger-config").session(session))
                .andExpect(status().isOk());
    }

    @Test
    void documentationDoesNotBypassCsrfOrBusinessAuthorization() throws Exception {
        MockHttpSession session = login();
        mvc.perform(post("/api/analyses").session(session).contentType(MediaType.APPLICATION_JSON)
                .content("{\"captureId\":\"550e8400-e29b-41d4-a716-446655440000\"}"))
                .andExpect(status().isForbidden());
        String token = JsonPath.read(mvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString(), "$.token");
        mvc.perform(post("/api/analyses").session(session).header("X-CSRF-TOKEN", token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"captureId\":\"550e8400-e29b-41d4-a716-446655440000\"}"))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/admin/users").session(session)).andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/audit").session(session)).andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/statistics").session(session)).andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/models/evaluations").session(session)).andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/models/current").session(session)).andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/statistics")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/admin/audit")).andExpect(status().isUnauthorized());
    }

    private MockHttpSession login() throws Exception {
        String email = "docs-" + java.util.UUID.randomUUID() + "@witness.test";
        users.saveAndFlush(new User(email, encoder.encode("TestLogin123!"),
                "Docs", "User", UserRole.USER));
        MockHttpSession session = new MockHttpSession();
        String token = JsonPath.read(mvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString(), "$.token");
        MvcResult result = mvc.perform(post("/api/auth/login").session(session)
                .header("X-CSRF-TOKEN", token)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", email).param("password", "TestLogin123!"))
                .andExpect(status().isNoContent()).andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private static void assertRelativeServerUrl(JsonNode spec) {
        assertEquals(1, spec.path("servers").size());
        assertEquals("/", spec.path("servers").path(0).path("url").asText());
        assertEquals("http://localhost:3000/api/captures",
                URI.create("http://localhost:3000/swagger-ui/index.html")
                        .resolve(spec.path("servers").path(0).path("url").asText() + "api/captures")
                        .toString());
    }
}
