package com.witness.backend.analysis.service;

import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisEvent;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AnalysisLifecycleService {
    private final Duration executionLimit;
    private final int maxRunning;
    private final AnalysisRepository analyses;
    private final AnalysisEventRepository events;

    public AnalysisLifecycleService(AnalysisRepository analyses, AnalysisEventRepository events,
            @Value("${witness.analysis.deadline-seconds:1200}") long deadlineSeconds,
            @Value("${witness.analysis.max-running:1}") int maxRunning) {
        this.analyses = analyses;
        this.events = events;
        if (deadlineSeconds < 1 || maxRunning < 1) {
            throw new IllegalArgumentException("Analysis deadline and running limit must be positive");
        }
        this.executionLimit = Duration.ofSeconds(deadlineSeconds);
        this.maxRunning = maxRunning;
    }

    @Transactional
    public AnalysisClaim claimNext() {
        analyses.lockCapacity();
        if (analyses.countRunning() >= maxRunning) {
            return null;
        }
        UUID id = analyses.lockNextPendingId().orElse(null);
        if (id == null) {
            return null;
        }
        Analysis analysis = analyses.findById(id).orElseThrow();
        Instant now = Instant.now();
        analysis.start(now, now.plus(executionLimit));
        record(analysis, now);
        return new AnalysisClaim(id, analysis.getCaptureId(), analysis.getModelVersionId(),
                analysis.getStatusVersion(), analysis.getDeadlineAt());
    }

    @Transactional
    public void complete(AnalysisClaim claim, long benign, long malicious,
            AnalysisResultService results, AnalysisEngineClient.ClassificationResponse response) {
        Analysis analysis = lockedRunning(claim);
        results.persist(claim, response);
        Instant now = Instant.now();
        analysis.complete(now, benign, malicious);
        record(analysis, now);
    }

    @Transactional
    public void fail(AnalysisClaim claim, String code) {
        Analysis analysis = lockedRunning(claim);
        Instant now = Instant.now();
        analysis.fail(now, code);
        record(analysis, now);
    }

    @Transactional
    public boolean failNextExpired() {
        UUID id = analyses.lockNextExpiredId().orElse(null);
        if (id == null) {
            return false;
        }
        Analysis analysis = analyses.findById(id).orElseThrow();
        Instant now = Instant.now();
        analysis.fail(now, "EXECUTION_INTERRUPTED");
        record(analysis, now);
        return true;
    }

    private Analysis lockedRunning(AnalysisClaim claim) {
        Analysis analysis = analyses.findLockedById(claim.id()).orElseThrow();
        if (analysis.getStatus() != AnalysisStatus.RUNNING
                || analysis.getStatusVersion() != claim.statusVersion()
                || !analysis.getDeadlineAt().isAfter(Instant.now())) {
            throw new IllegalStateException("Analysis claim is stale");
        }
        return analysis;
    }

    private void record(Analysis analysis, Instant at) {
        events.save(new AnalysisEvent(analysis.getId(), analysis.getStatusVersion(), analysis.getStatus(), at));
    }
}
