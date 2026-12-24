package com.witness.backend.reporting;

import com.witness.backend.reporting.ServiceAvailabilityResponse.Reason;
import com.witness.backend.reporting.ServiceAvailabilityResponse.ServiceCheck;
import com.witness.backend.reporting.ServiceAvailabilityResponse.State;
import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.health.contributor.Status;
import org.springframework.context.annotation.Profile;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Performs bounded engine probes and never returns internal probe payloads or URLs. */
@Service
@Profile("!init")
public class ServiceAvailabilityService {
    private static final Duration CACHE_TTL = Duration.ofSeconds(10);
    private final HealthEndpoint applicationHealth;
    private final RestClient engineClient;
    private final Clock clock;
    private final Semaphore applicationProbePermit = new Semaphore(1);
    private ServiceAvailabilityResponse cached;
    private Instant expiresAt = Instant.MIN;

    @Autowired
    public ServiceAvailabilityService(HealthEndpoint applicationHealth,
            @Value("${witness.engine.base-url:http://localhost:8000}") String engineBaseUrl) {
        this(applicationHealth, engineClient(engineBaseUrl), Clock.systemUTC());
    }

    ServiceAvailabilityService(HealthEndpoint applicationHealth, RestClient engineClient, Clock clock) {
        this.applicationHealth = applicationHealth;
        this.engineClient = engineClient;
        this.clock = clock;
    }

    private static RestClient engineClient(String baseUrl) {
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(2));
        requestFactory.setReadTimeout(Duration.ofSeconds(2));
        return RestClient.builder().baseUrl(baseUrl).requestFactory(requestFactory).build();
    }

    /** Reuses a recent check so multiple administrators do not multiply health requests. */
    public synchronized ServiceAvailabilityResponse snapshot() {
        if (cached != null && clock.instant().isBefore(expiresAt)) {
            return cached;
        }
        ServiceCheck application = checkApplication();
        ServiceCheck engine = checkEngine();
        cached = new ServiceAvailabilityResponse(List.of(application, engine));
        expiresAt = clock.instant().plus(CACHE_TTL);
        return cached;
    }

    private ServiceCheck checkApplication() {
        if (!applicationProbePermit.tryAcquire()) {
            return result("application", State.UNKNOWN, Reason.TIMEOUT);
        }
        CompletableFuture<Status> outcome = new CompletableFuture<>();
        Thread probe = Thread.ofVirtual().name("witness-application-health-probe").start(() -> {
            try {
                outcome.complete(applicationHealth.health().getStatus());
            } catch (Exception exception) {
                outcome.completeExceptionally(exception);
            } finally {
                applicationProbePermit.release();
            }
        });
        try {
            Status status = outcome.get(2, TimeUnit.SECONDS);
            if (Status.UP.equals(status)) return result("application", State.UP, Reason.HEALTHY);
            if (Status.DOWN.equals(status) || Status.OUT_OF_SERVICE.equals(status)) {
                return result("application", State.DOWN, Reason.UNHEALTHY);
            }
        } catch (TimeoutException exception) {
            probe.interrupt();
            return result("application", State.UNKNOWN, Reason.TIMEOUT);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            probe.interrupt();
        } catch (ExecutionException exception) {
            // Health contributor details stay private.
        }
        return result("application", State.UNKNOWN, Reason.CHECK_FAILED);
    }

    private ServiceCheck checkEngine() {
        try {
            int status = engineClient.get().uri("/health")
                    .exchange((request, response) -> response.getStatusCode().value());
            if (status == 200) return result("engine", State.UP, Reason.HEALTHY);
            if (status == 503) return result("engine", State.DOWN, Reason.UNHEALTHY);
        } catch (RestClientException exception) {
            for (Throwable cause = exception; cause != null; cause = cause.getCause()) {
                if (cause instanceof SocketTimeoutException || cause instanceof HttpTimeoutException) {
                    return result("engine", State.UNKNOWN, Reason.TIMEOUT);
                }
            }
        }
        return result("engine", State.UNKNOWN, Reason.CHECK_FAILED);
    }

    private ServiceCheck result(String service, State state, Reason reason) {
        return new ServiceCheck(service, state, reason, clock.instant());
    }
}
