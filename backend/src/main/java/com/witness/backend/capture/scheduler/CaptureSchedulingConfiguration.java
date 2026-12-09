package com.witness.backend.capture.scheduler;

import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.scheduling.annotation.EnableScheduling;

/** Enables periodic capture validation in the normal application profile. */
@Configuration
@Profile("!init")
@EnableScheduling
class CaptureSchedulingConfiguration {
}
