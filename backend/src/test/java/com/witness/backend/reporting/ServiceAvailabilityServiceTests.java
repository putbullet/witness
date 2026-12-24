package com.witness.backend.reporting;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

import com.witness.backend.reporting.ServiceAvailabilityResponse.Reason;
import com.witness.backend.reporting.ServiceAvailabilityResponse.State;
import java.net.SocketTimeoutException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.actuate.endpoint.IndicatedHealthDescriptor;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.health.contributor.Status;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

class ServiceAvailabilityServiceTests {
    private final HealthEndpoint application = mock(HealthEndpoint.class);
    private final IndicatedHealthDescriptor descriptor = mock(IndicatedHealthDescriptor.class);
    private final RestClient.Builder clientBuilder = RestClient.builder().baseUrl("http://engine.internal:8000");
    private final MockRestServiceServer engine = MockRestServiceServer.bindTo(clientBuilder).build();
    private final MutableClock clock = new MutableClock();
    private final ServiceAvailabilityService service =
            new ServiceAvailabilityService(application, clientBuilder.build(), clock);

    @Test
    void mapsActualHealthyAndUnhealthyStatesWithoutPrivateProbeDetails() {
        when(application.health()).thenReturn(descriptor);
        when(descriptor.getStatus()).thenReturn(Status.UP);
        engine.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE));

        ServiceAvailabilityResponse result = service.snapshot();
        assertThat(result.services()).hasSize(2);
        assertThat(result.services().get(0).state()).isEqualTo(State.UP);
        assertThat(result.services().get(1).state()).isEqualTo(State.DOWN);
        assertThat(result.services().get(1).reason()).isEqualTo(Reason.UNHEALTHY);
        assertThat(result.services().get(1).checkedAt()).isEqualTo(clock.instant());
        assertThat(result.toString()).doesNotContain("engine.internal");
        engine.verify();
    }

    @Test
    void timeoutIsUnknownAndDoesNotExposeInternalFailure() {
        when(application.health()).thenReturn(descriptor);
        when(descriptor.getStatus()).thenReturn(Status.DOWN);
        engine.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withException(new SocketTimeoutException("private address")));

        ServiceAvailabilityResponse result = service.snapshot();
        assertThat(result.services().get(0).state()).isEqualTo(State.DOWN);
        assertThat(result.services().get(1).state()).isEqualTo(State.UNKNOWN);
        assertThat(result.services().get(1).reason()).isEqualTo(Reason.TIMEOUT);
        assertThat(result.toString()).doesNotContain("private address");
        engine.verify();
    }

    @Test
    void recentCheckIsCachedButExpiresAfterTenSeconds() {
        when(application.health()).thenReturn(descriptor);
        when(descriptor.getStatus()).thenReturn(Status.UP);
        engine.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.OK));
        engine.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.OK));
        assertThat(service.snapshot()).isSameAs(service.snapshot());
        clock.advanceSeconds(11);
        assertThat(service.snapshot().services().get(1).checkedAt()).isEqualTo(clock.instant());
        engine.verify();
    }

    @Test
    void unexpectedEngineResponseIsUnknown() {
        when(application.health()).thenReturn(descriptor);
        when(descriptor.getStatus()).thenReturn(Status.UP);
        engine.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.INTERNAL_SERVER_ERROR));
        assertThat(service.snapshot().services().get(1).state()).isEqualTo(State.UNKNOWN);
        assertThat(service.snapshot().services().get(1).reason()).isEqualTo(Reason.CHECK_FAILED);
        engine.verify();
    }

    @Test
    void slowApplicationHealthCheckIsReportedAsTimeout() {
        doAnswer(invocation -> {
            Thread.sleep(5000);
            return descriptor;
        }).when(application).health();
        engine.expect(requestTo("http://engine.internal:8000/health"))
                .andRespond(withStatus(HttpStatus.OK));

        ServiceAvailabilityResponse result = service.snapshot();
        assertThat(result.services().get(0).state()).isEqualTo(State.UNKNOWN);
        assertThat(result.services().get(0).reason()).isEqualTo(Reason.TIMEOUT);
        assertThat(result.services().get(1).state()).isEqualTo(State.UP);
        engine.verify();
    }

    private static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-24T12:00:00Z");

        void advanceSeconds(long seconds) { now = now.plusSeconds(seconds); }
        @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
