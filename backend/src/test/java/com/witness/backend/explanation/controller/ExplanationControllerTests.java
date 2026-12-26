package com.witness.backend.explanation.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.repository.AnalysisArtifactRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.analysis.service.DatabasePredictionExplanationSource;
import com.witness.backend.explanation.service.ExplanationAdmission;
import com.witness.backend.explanation.service.ExplanationEngineClient;
import com.witness.backend.explanation.service.ExplanationGateway;
import com.witness.backend.explanation.service.ExplanationInputResolver;
import com.witness.backend.explanation.service.ExplanationJson;
import com.witness.backend.explanation.service.ExplanationPersistence;
import com.witness.backend.explanation.service.ExplanationResponseValidator;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.servlet.*;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.test.util.ReflectionTestUtils;

class ExplanationControllerTests {
    @Test void userCannotRequestAnExplanationForAnotherUsersAnalysisOrObservation() throws Exception {
        var json = new ExplanationJson();
        UUID userAId = UUID.randomUUID();
        UUID userBId = UUID.randomUUID();
        UUID userBAnalysisId = UUID.randomUUID();
        String userBObservationId = "user-b-observation";
        var userA = new AuthenticatedUser(userAId, "user-a@example.test", "unused", true,
                AuthorityUtils.createAuthorityList("ROLE_USER"), Instant.now());

        AnalysisRepository analyses = mock(AnalysisRepository.class);
        FlowPredictionRepository predictions = mock(FlowPredictionRepository.class);
        AnalysisArtifactRepository artifacts = mock(AnalysisArtifactRepository.class);
        AuthenticatedUserResolver users = mock(AuthenticatedUserResolver.class);
        ExplanationInputResolver inputs = mock(ExplanationInputResolver.class);
        ExplanationAdmission admission = mock(ExplanationAdmission.class);
        ExplanationEngineClient engine = mock(ExplanationEngineClient.class);
        ExplanationResponseValidator validator = mock(ExplanationResponseValidator.class);
        ExplanationPersistence persistence = mock(ExplanationPersistence.class);
        when(users.resolve(userA.getUsername())).thenReturn(Optional.of(userA));
        when(analyses.findByIdAndRequestedBy(userBAnalysisId, userBId))
                .thenReturn(Optional.of(mock(Analysis.class)));
        when(analyses.findByIdAndRequestedBy(userBAnalysisId, userAId)).thenReturn(Optional.empty());
        when(persistence.find(any(), anyString()))
                .thenReturn(Optional.of(json.parse("{\"cached\":\"private-user-b-explanation\"}"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8))));

        var source = new DatabasePredictionExplanationSource(analyses, predictions, artifacts);
        var gateway = new ExplanationGateway(source, users, inputs, admission, engine, validator, persistence);
        try (var factory = jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            var controller = new ExplanationController(gateway, json, factory.getValidator());
            try {
                byte[] body = ("{\"observationId\":\"" + userBObservationId
                        + "\",\"method\":\"SHAP\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8);
                var request = new NonblockingRequest(body);
                request.setAsyncSupported(true);
                request.setMethod("POST");
                request.setRequestURI("/api/analyses/" + userBAnalysisId + "/explanations");
                request.setContentType("application/json");
                request.setContent(body);
                var session = new MockHttpSession();
                session.setAttribute("SPRING_SECURITY_CONTEXT", new SecurityContextImpl(
                        new UsernamePasswordAuthenticationToken(userA, null, userA.getAuthorities())));
                request.setSession(session);
                var response = new ReadyResponse();

                controller.explain(userBAnalysisId.toString(), request, response, userA);

                assertTrue(response.written.await(2, TimeUnit.SECONDS));
                assertEquals(404, response.getStatus());
                assertEquals("no-store", response.getHeader("Cache-Control"));
                var denial = json.parse(response.body());
                assertEquals("ANALYSIS_NOT_FOUND", denial.path("code").asText());
                assertFalse(denial.toString().contains("private-user-b-explanation"));
                verify(analyses).findByIdAndRequestedBy(userBAnalysisId, userAId);
                verifyNoInteractions(predictions, artifacts, inputs, admission, engine, validator, persistence);
            } finally {
                controller.close();
            }
        } finally {
            gateway.close();
        }
    }

    @Test void nonreadingResponsePeerDoesNotBlockTheDeadlineOrRetainCapacity() throws Exception {
        verifyNonreadingPeer(false);
    }

    @Test void storedRetrievalAlsoBoundsNonreadingPeersAndReleasesCapacity() throws Exception {
        verifyNonreadingPeer(true);
    }

    private void verifyNonreadingPeer(boolean storedOnly) throws Exception {
        ExplanationJson json = new ExplanationJson();
        ExplanationGateway gateway = mock(ExplanationGateway.class);
        var user = new AuthenticatedUser(UUID.randomUUID(), "synthetic@example.test", "unused", true,
                AuthorityUtils.createAuthorityList("ROLE_USER"), Instant.now());
        when(gateway.explain(any(), anyString(), anyString(), any(), anyLong())).thenReturn(
                json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/shap-success.json"))));
        when(gateway.retrieve(any(), anyString(), anyString(), any())).thenReturn(
                json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/shap-success.json"))));
        try (var factory = jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            var controller = new ExplanationController(gateway, json, factory.getValidator());
            try {
                byte[] body = "{\"observationId\":\"flow-000000\",\"method\":\"SHAP\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                var request = new NonblockingRequest(body); request.setAsyncSupported(true); request.setContentType("application/json"); request.setContent(body);
                var session = new MockHttpSession(); session.setAttribute("SPRING_SECURITY_CONTEXT", new SecurityContextImpl(
                        new UsernamePasswordAuthenticationToken(user, null, user.getAuthorities()))); request.setSession(session);
                var blocked = new NonreadingResponse();
                if (storedOnly) {
                    request.setParameter("observationId", "flow-000000"); request.setParameter("method", "SHAP");
                    controller.retrieve("11111111-1111-4111-8111-111111111111", "flow-000000", "SHAP", request, blocked, user);
                } else controller.explain("11111111-1111-4111-8111-111111111111", request, blocked, user);
                var context = (MockAsyncContext)request.getAsyncContext();
                assertNotNull(blocked.output.listener); assertEquals(0, blocked.output.written);
                var slot = (java.util.concurrent.Semaphore)ReflectionTestUtils.getField(controller, "bodySlot");
                assertEquals(0, slot.availablePermits());
                long start = System.nanoTime();
                for (AsyncListener listener : context.getListeners()) listener.onTimeout(new AsyncEvent(context));
                assertTrue(java.time.Duration.ofNanos(System.nanoTime()-start).toMillis() < 500);
                assertEquals(1, slot.availablePermits()); assertFalse(request.isAsyncStarted());
                // A late readiness event must not write into an already completed/recycled response.
                blocked.output.listener.onWritePossible(); assertEquals(0, blocked.output.written);
            } finally { controller.close(); }
        }
    }

    static final class NonblockingRequest extends MockHttpServletRequest {
        private final ServletInputStream input;
        NonblockingRequest(byte[] body) {
            var bytes = new ByteArrayInputStream(body);
            input = new ServletInputStream() {
                @Override public int read() { return bytes.read(); }
                @Override public boolean isReady() { return true; }
                @Override public boolean isFinished() { return bytes.available() == 0; }
                @Override public void setReadListener(ReadListener listener) {
                    try { listener.onDataAvailable(); listener.onAllDataRead(); }
                    catch (IOException e) { listener.onError(e); }
                }
            };
        }
        @Override public ServletInputStream getInputStream() { return input; }
    }
    static final class ReadyResponse extends MockHttpServletResponse {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final CountDownLatch written = new CountDownLatch(1);
        final ServletOutputStream output = new ServletOutputStream() {
            @Override public boolean isReady() { return true; }
            @Override public void setWriteListener(WriteListener listener) {
                try { listener.onWritePossible(); }
                catch (IOException e) { fail(e); }
                finally { written.countDown(); }
            }
            @Override public void write(int value) { bytes.write(value); }
        };
        @Override public ServletOutputStream getOutputStream() { return output; }
        byte[] body() { return bytes.toByteArray(); }
    }
    static final class NonreadingResponse extends MockHttpServletResponse {
        final NonreadingOutput output = new NonreadingOutput();
        @Override public ServletOutputStream getOutputStream() { return output; }
    }
    static final class NonreadingOutput extends ServletOutputStream {
        WriteListener listener;
        int written;
        @Override public boolean isReady() { return false; }
        @Override public void write(int value) { written++; fail("Must not write to an unready servlet stream"); }
        @Override public void setWriteListener(WriteListener listener) { this.listener = listener; }
    }
}
