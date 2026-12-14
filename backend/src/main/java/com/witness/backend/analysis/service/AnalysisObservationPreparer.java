package com.witness.backend.analysis.service;

/** Supplies trusted observations for a claimed capture when extraction is available. */
public interface AnalysisObservationPreparer {
    boolean isReady();

    AnalysisResultService.PreparedBatch prepare(AnalysisClaim claim);
}
