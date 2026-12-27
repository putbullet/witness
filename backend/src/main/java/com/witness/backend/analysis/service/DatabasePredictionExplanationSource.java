package com.witness.backend.analysis.service;

import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.model.ArtifactKind;
import com.witness.backend.analysis.repository.AnalysisArtifactRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Profile("!init")
public class DatabasePredictionExplanationSource implements PredictionExplanationSource {
    private final AnalysisRepository analyses;
    private final FlowPredictionRepository predictions;
    private final AnalysisArtifactRepository artifacts;

    public DatabasePredictionExplanationSource(AnalysisRepository analyses,
            FlowPredictionRepository predictions, AnalysisArtifactRepository artifacts) {
        this.analyses = analyses; this.predictions = predictions; this.artifacts = artifacts;
    }

    @Override
    @Transactional(readOnly = true, timeout = 1)
    public Snapshot find(UUID analysisId, UUID ownerId, String observationId) {
        var analysis = verifyCompletedAnalysis(analysisId, ownerId);
        var prediction = predictions.findByAnalysisIdAndObservationId(analysisId, observationId)
                .orElseThrow(() -> new Failure(Code.PREDICTION_NOT_FOUND));
        if (prediction.getPredictedClass() == null || prediction.getPredictedClass().isBlank()) {
            throw new Failure(Code.FEATURES_UNAVAILABLE);
        }
        return new Snapshot(analysisId, analysis.getModelVersionId(), analysis.getStatusVersion(),
                analysis.getTotalFlows(), prediction.getId(), prediction.getObservationId(), prediction.getFlowIndex(),
                prediction.getPredictedClass(), prediction.getPredictedLabel().name(),
                prediction.getMaliciousProbability(), prediction.getConfidence(),
                featureArtifacts(analysisId));
    }

    @Override
    @Transactional(readOnly = true, timeout = 1)
    public AnalysisSnapshot findAnalysis(UUID analysisId, UUID ownerId) {
        var analysis = verifyCompletedAnalysis(analysisId, ownerId);
        return new AnalysisSnapshot(analysisId, analysis.getModelVersionId(), analysis.getStatusVersion(),
                analysis.getTotalFlows(), analysis.getBenignFlows(), analysis.getMaliciousFlows(),
                featureArtifacts(analysisId));
    }

    private com.witness.backend.analysis.model.Analysis verifyCompletedAnalysis(UUID analysisId, UUID ownerId) {
        var analysis = analyses.findByIdAndRequestedBy(analysisId, ownerId)
                .orElseThrow(() -> new Failure(Code.ANALYSIS_NOT_FOUND));
        if (analysis.getStatus() != AnalysisStatus.COMPLETED || analysis.getTotalFlows() == null
                || analysis.getBenignFlows() == null || analysis.getMaliciousFlows() == null
                || analysis.getBenignFlows() < 0 || analysis.getMaliciousFlows() < 0
                || analysis.getTotalFlows() < 0 || analysis.getBenignFlows() > analysis.getTotalFlows()
                || analysis.getTotalFlows() - analysis.getBenignFlows() != analysis.getMaliciousFlows()
                || predictions.countByAnalysisId(analysisId) != analysis.getTotalFlows()
                || predictions.countByAnalysisIdAndPredictedLabel(analysisId, com.witness.backend.analysis.PredictionLabel.BENIGN) != analysis.getBenignFlows()
                || predictions.countByAnalysisIdAndPredictedLabel(analysisId, com.witness.backend.analysis.PredictionLabel.MALICIOUS) != analysis.getMaliciousFlows()) {
            throw new Failure(Code.RESULTS_NOT_READY);
        }
        return analysis;
    }

    private java.util.List<FeatureArtifact> featureArtifacts(UUID analysisId) {
        return artifacts.findAllByAnalysisIdAndDeletedAtIsNullOrderByCreatedAtDesc(analysisId).stream()
                .filter(a -> a.getKind() == ArtifactKind.FEATURES)
                .map(a -> new FeatureArtifact(a.getStorageKey(), a.getSizeBytes(), a.getSha256())).toList();
    }
}
