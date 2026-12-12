package com.witness.backend.analysis.service;

import java.util.List;
import java.util.Map;

/** WIT-14 integration: prepare trusted observations and persist validated predictions. */
public interface AnalysisResultService {
    PreparedBatch prepare(AnalysisClaim claim);

    /** Joins the caller's completion transaction; throws if persistence is incomplete. */
    void persist(AnalysisClaim claim, AnalysisEngineClient.ClassificationResponse response);

    record PreparedBatch(String modelVersion, List<Observation> observations) {}

    record Observation(String observationId, long flowIndex, Map<String, Double> features) {}
}
