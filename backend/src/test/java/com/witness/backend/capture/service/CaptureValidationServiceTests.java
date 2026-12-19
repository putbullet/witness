package com.witness.backend.capture.service;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;

import com.witness.backend.capture.dto.CaptureValidationResponse;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureValidationRepository;
import com.witness.backend.capture.repository.ValidationClaim;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class CaptureValidationServiceTests {
    private final CaptureValidationRepository repository = mock(CaptureValidationRepository.class);
    private final CaptureEngineClient engine = mock(CaptureEngineClient.class);
    private final CaptureValidationService service = new CaptureValidationService(repository, engine);

    @Test
    void schedulesExponentialBackoffForFirstTwoRetryableAttempts() {
        for (int attempt = 1; attempt <= 2; attempt++) {
            ValidationClaim claim = claim(attempt);
            when(repository.claimNext(3)).thenReturn(claim);
            when(engine.validate(any())).thenReturn(CaptureValidationResponse.infrastructureFailure("ENGINE_UNAVAILABLE"));
            assertTrue(service.processOne());
            verify(repository).scheduleRetry(claim, 1 << (attempt - 1), null, "ENGINE_UNAVAILABLE");
        }
    }

    @Test
    void exhaustsRetryableFailureOnThirdAttempt() {
        ValidationClaim claim = claim(3);
        when(repository.claimNext(3)).thenReturn(claim);
        when(engine.validate(any())).thenReturn(CaptureValidationResponse.infrastructureFailure("ENGINE_UNAVAILABLE"));
        assertTrue(service.processOne());
        verify(repository).completeFailure(claim, CaptureStatus.VALIDATION_FAILED,
                null, null, "ENGINE_UNAVAILABLE", true);
    }

    @Test
    void rejectsCapturesThatExceedThePacketLimitWithoutRetrying() {
        ValidationClaim claim = claim(1);
        when(repository.claimNext(3)).thenReturn(claim);
        when(engine.validate(any())).thenReturn(new CaptureValidationResponse(
                false, "scapy-test", null, "PACKET_LIMIT_EXCEEDED", false));

        assertTrue(service.processOne());
        verify(repository).completeFailure(claim, CaptureStatus.REJECTED,
                "scapy-test", null, "PACKET_LIMIT_EXCEEDED", false);
    }

    private static ValidationClaim claim(int attempt) {
        return new ValidationClaim(UUID.randomUUID(), UUID.randomUUID() + ".pcap", 64, "a".repeat(64), attempt);
    }
}
