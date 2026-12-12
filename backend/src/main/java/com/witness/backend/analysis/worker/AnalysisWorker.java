package com.witness.backend.analysis.worker;

import com.witness.backend.analysis.service.AnalysisExecutionService;
import com.witness.backend.analysis.service.AnalysisLifecycleService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class AnalysisWorker {
    private final AnalysisExecutionService execution;
    private final AnalysisLifecycleService lifecycle;
    private final boolean enabled;

    public AnalysisWorker(AnalysisExecutionService execution, AnalysisLifecycleService lifecycle,
            @Value("${witness.analysis.enabled:true}") boolean enabled) {
        this.execution = execution;
        this.lifecycle = lifecycle;
        this.enabled = enabled;
    }

    @Scheduled(fixedDelayString = "${witness.analysis.poll-interval-ms:1000}")
    public void poll() {
        if (enabled) {
            lifecycle.failNextExpired();
            if (execution.isReady()) {
                execution.processOne();
            }
        }
    }
}
