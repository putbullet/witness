package com.witness.backend.capture.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Triggers periodic validation while the worker is enabled. */
@Component
@Profile("!init")
public class CaptureValidationWorker {

    private final CaptureValidationService validationService;
    private final boolean enabled;

    public CaptureValidationWorker(CaptureValidationService validationService,
            @Value("${witness.validation.enabled:true}") boolean enabled) {
        this.validationService = validationService;
        this.enabled = enabled;
    }

    @Scheduled(fixedDelayString = "${witness.validation.poll-interval-ms:1000}")
    public void poll() {
        if (enabled) {
            validationService.processOne();
        }
    }
}
