package com.witness.backend.shared.security.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.media.Content;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.media.ObjectSchema;
import io.swagger.v3.oas.models.media.StringSchema;
import io.swagger.v3.oas.models.parameters.Parameter;
import io.swagger.v3.oas.models.parameters.RequestBody;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.responses.ApiResponses;
import io.swagger.v3.oas.models.servers.Server;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import java.util.List;
import org.springdoc.core.customizers.GlobalOpenApiCustomizer;
import org.springdoc.core.models.GroupedOpenApi;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Applies shared session and proxy-relative server metadata to every API document. */
@Configuration(proxyBeanMethods = false)
public class ApiDocumentationConfiguration {

    @Bean
    OpenAPI witnessApi() {
        return new OpenAPI()
                .info(new Info().title("WITNESS API")
                        .description("Network Intrusion Detection System API")
                        .version("1.0.0"))
                .components(new Components().addSecuritySchemes("sessionCookie",
                        new SecurityScheme().type(SecurityScheme.Type.APIKEY)
                                .in(SecurityScheme.In.COOKIE).name("JSESSIONID")
                                .description("Browser session established by POST /api/auth/login.")))
                .addSecurityItem(new SecurityRequirement().addList("sessionCookie"));
    }

    @Bean
    GroupedOpenApi userApi() {
        return GroupedOpenApi.builder().group("user")
                .pathsToMatch("/api/auth/**", "/api/captures/**", "/api/analyses/**")
                .build();
    }

    @Bean
    GroupedOpenApi administrationApi() {
        return GroupedOpenApi.builder().group("administration")
                .pathsToMatch("/api/admin/**").build();
    }

    @Bean
    GlobalOpenApiCustomizer globalApiDocumentation() {
        return api -> {
            api.setServers(List.of(new Server().url("/")));
            if (api.getPaths() == null) {
                return;
            }
            if (api.getPaths().containsKey("/api/auth/me")) {
                api.getPaths().addPathItem("/api/auth/login", new PathItem().post(loginOperation()));
                api.getPaths().addPathItem("/api/auth/logout", new PathItem().post(logoutOperation()));
                api.getPaths().get("/api/auth/csrf").getGet().setSecurity(List.of());
            }
            api.getPaths().forEach((path, item) -> item.readOperationsMap().forEach((method, operation) -> {
                if (method == PathItem.HttpMethod.POST || method == PathItem.HttpMethod.PUT
                        || method == PathItem.HttpMethod.PATCH || method == PathItem.HttpMethod.DELETE) {
                    operation.addParametersItem(new Parameter().name("X-CSRF-TOKEN").in("header")
                            .required(true).schema(new StringSchema())
                            .description("Copy token from GET /api/auth/csrf for this browser session."));
                }
            }));
        };
    }

    private static Operation loginOperation() {
        ObjectSchema form = new ObjectSchema();
        form.addProperty("email", new StringSchema().format("email").example("user@example.org"));
        form.addProperty("password", new StringSchema().format("password"));
        form.addRequiredItem("email");
        form.addRequiredItem("password");
        return new Operation().operationId("login").tags(List.of("Authentication"))
                .summary("Start a browser session")
                .description("Spring Security form login. Get a CSRF token first; submit email and password as form fields.")
                .security(List.of())
                .requestBody(new RequestBody().required(true).content(new Content()
                        .addMediaType("application/x-www-form-urlencoded", new MediaType().schema(form))))
                .responses(new ApiResponses()
                        .addApiResponse("204", new ApiResponse().description("Session established; JSESSIONID cookie set."))
                        .addApiResponse("401", new ApiResponse().description("Invalid credentials or inactive account; no body."))
                        .addApiResponse("403", new ApiResponse().description("Invalid or missing CSRF token; no body.")));
    }

    private static Operation logoutOperation() {
        return new Operation().operationId("logout").tags(List.of("Authentication"))
                .summary("End the current browser session")
                .description("Spring Security invalidates the session. An anonymous request with a valid CSRF token also returns 204.")
                .security(List.of())
                .responses(new ApiResponses()
                        .addApiResponse("204", new ApiResponse().description("Session invalidated; no body."))
                        .addApiResponse("403", new ApiResponse().description("Invalid or missing CSRF token; no body.")));
    }
}
