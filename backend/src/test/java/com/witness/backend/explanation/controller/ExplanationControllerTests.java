package com.witness.backend.explanation.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.witness.backend.explanation.service.ExplanationGateway;
import com.witness.backend.explanation.service.ExplanationJson;
import com.witness.backend.identity.AuthenticatedUser;
import jakarta.servlet.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.test.util.ReflectionTestUtils;

class ExplanationControllerTests {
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
