package com.witness.backend.shared.security.config;

import com.witness.backend.shared.security.AccountStatusFilter;
import com.witness.backend.shared.security.CaptureSecurityErrorWriter;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;

/**
 * Configures authentication and access rules for the backend.
 */
@Configuration(proxyBeanMethods = false)
public class SecurityConfiguration {

    @Bean
    @Profile("!init")
    public SecurityFilterChain applicationSecurityFilterChain(
            HttpSecurity http,
            AccountStatusFilter accountStatusFilter) throws Exception {

        http
                .addFilterBefore(accountStatusFilter, AuthorizationFilter.class)
                .csrf(Customizer.withDefaults())
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(
                                "/actuator/health",
                                "/actuator/health/**"
                        ).permitAll()
                        .requestMatchers(
                                HttpMethod.GET, "/api/auth/csrf"
                        ).permitAll()
                        .requestMatchers("/v3/api-docs", "/v3/api-docs/**",
                                "/swagger-ui.html", "/swagger-ui/**",
                                "/webjars/swagger-ui/**").hasAnyRole("ADMIN", "USER")
                        .requestMatchers("/api/captures", "/api/captures/**").hasRole("USER")
                        .requestMatchers("/api/analyses", "/api/analyses/**").hasRole("USER")
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().hasAnyRole("ADMIN", "USER")
                )
                .formLogin(form -> form
                        .loginPage("/login")
                        .loginProcessingUrl("/api/auth/login")
                        .usernameParameter("email")
                        .passwordParameter("password")
                        .successHandler((request, response, authentication) ->
                                response.setStatus(
                                        HttpServletResponse.SC_NO_CONTENT))
                        .failureHandler((request, response, exception) ->
                                response.setStatus(
                                        HttpServletResponse.SC_UNAUTHORIZED))
                        .permitAll()
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                )
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, exception) -> {
                            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                            CaptureSecurityErrorWriter.writeIfCaptureRequest(
                                    request,
                                    response,
                                    "AUTHENTICATION_REQUIRED",
                                    "Authentication is required.");
                            CaptureSecurityErrorWriter.writeIfAnalysisRequest(
                                    request, response, "AUTHENTICATION_REQUIRED", "Authentication is required.");
                        })
                        .accessDeniedHandler((request, response, exception) -> {
                            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                            CaptureSecurityErrorWriter.writeIfCaptureRequest(
                                    request,
                                    response,
                                    "ACCESS_DENIED",
                                    "Access to this capture resource is denied.");
                            CaptureSecurityErrorWriter.writeIfAnalysisRequest(
                                    request, response, "ACCESS_DENIED", "Access to this resource is denied.");
                        })
                )
                .requestCache(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(logout -> logout
                        .logoutUrl("/api/auth/logout")
                        .logoutSuccessHandler((request, response, authentication) ->
                                response.setStatus(
                                        HttpServletResponse.SC_NO_CONTENT))
                        .invalidateHttpSession(true)
                        .clearAuthentication(true)
                        .deleteCookies("JSESSIONID")
                        .permitAll()
                );

        return http.build();
    }

    /**
     * Restricts the database-free initialization profile to health checks.
     */
    @Bean
    @Profile("init")
    public SecurityFilterChain initializationSecurityFilterChain(
            HttpSecurity http) throws Exception {

        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(
                                "/actuator/health",
                                "/actuator/health/**"
                        ).permitAll()
                        .anyRequest().denyAll()
                )
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);

        return http.build();
    }

    @Bean
    @Profile("!init")
    public FilterRegistrationBean<AccountStatusFilter> accountStatusFilterRegistration(
            AccountStatusFilter filter) {

        FilterRegistrationBean<AccountStatusFilter> registration =
                new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
