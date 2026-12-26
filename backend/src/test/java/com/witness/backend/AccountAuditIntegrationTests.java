package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.witness.backend.identity.AuthenticatedUserResolver;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import java.time.LocalDate;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
@AutoConfigureMockMvc
@Testcontainers
class AccountAuditIntegrationTests {
    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16.16-bookworm");

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired AuthenticatedUserResolver resolver;
    @Autowired JdbcTemplate jdbc;

    @Test
    void accountHistory() throws Exception {
        String path = "/api/admin/audit";
        String accounts = "/api/admin/users";
        User admin = users.saveAndFlush(new User("admin@example.test", "unused", "Test", "Admin", UserRole.ADMIN));
        var actor = resolver.resolve(admin.getEmail()).orElseThrow();
        var today = LocalDate.now(ZoneOffset.UTC);
        mvc.perform(get(path).with(user(actor))).andExpect(status().isOk()).andExpect(jsonPath("$.events").isEmpty());
        mvc.perform(post(accounts).with(user(actor)).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email":"person@example.test","firstName":"Test","lastName":"User","password":"ExampleOnly1!"}
                        """)).andExpect(status().isCreated());
        var target = resolver.resolve("person@example.test").orElseThrow();
        String url = accounts + "/" + target.getId();
        String update = """
                {"email":"person@example.test","firstName":"Edited","lastName":"User"}
                """;
        mvc.perform(put(url).with(user(actor)).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content(update)).andExpect(status().isOk());
        for (String op : new String[]{"deactivate", "deactivate", "activate"}) {
            mvc.perform(patch(url + "/" + op).with(user(actor)).with(csrf())).andExpect(status().isOk());
        }
        mvc.perform(get(path).with(user(actor))).andExpect(status().isOk())
                .andExpect(jsonPath("$.events.length()").value(4))
                .andExpect(jsonPath("$.events[0].action").value("ACTIVATE"))
                .andExpect(jsonPath("$.events[1].action").value("DEACTIVATE"))
                .andExpect(jsonPath("$.events[2].action").value("UPDATE"))
                .andExpect(jsonPath("$.events[3].action").value("CREATE"))
                .andExpect(jsonPath("$.events[0].length()").value(5))
                .andExpect(jsonPath("$.events[0].outcome").value("SUCCESS"))
                .andExpect(jsonPath("$.events[0].actorId").value(admin.getId().toString()))
                .andExpect(jsonPath("$.events[0].targetId").value(target.getId().toString()))
                .andExpect(jsonPath("$.events[0].occurredAt").isString());
        assertThat(jdbc.queryForObject("select count(*) from audit_logs where details <> '{}'::jsonb", Integer.class)).isZero();
        mvc.perform(get(path).with(user(actor)).param("action","CREATE").param("from",today.toString())
                .param("to",today.toString())).andExpect(jsonPath("$.events.length()").value(1));
        mvc.perform(get(path).with(user(actor)).param("to",today.minusDays(1).toString()))
                .andExpect(jsonPath("$.events").isEmpty());
        mvc.perform(get(path).with(user(actor)).param("from","2026-02-01").param("to","2026-01-01"))
                .andExpect(status().isBadRequest());
        mvc.perform(get(path).with(user(actor)).param("action","UNKNOWN")).andExpect(status().isBadRequest());
        for (int i = 0; i < 7; i++) {
            mvc.perform(put(url).with(user(actor)).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                    .content(update.replace("Edited", "Edit" + i))).andExpect(status().isOk());
        }
        mvc.perform(get(path).with(user(actor))).andExpect(jsonPath("$.events.length()").value(10))
                .andExpect(jsonPath("$.hasNext").value(true));
        mvc.perform(get(path).param("page","1").with(user(actor))).andExpect(jsonPath("$.events.length()").value(1))
                .andExpect(jsonPath("$.hasNext").value(false));
        var ordinary = resolver.resolve(target.getUsername()).orElseThrow();
        admin.deactivate();
        users.saveAndFlush(admin);
        for (String endpoint : new String[]{path, "/api/admin/statistics"}) {
            mvc.perform(get(endpoint)).andExpect(status().isUnauthorized());
            mvc.perform(get(endpoint).with(user(ordinary))).andExpect(status().isForbidden());
            mvc.perform(get(endpoint).with(user(actor))).andExpect(status().isUnauthorized());
        }
    }
}
