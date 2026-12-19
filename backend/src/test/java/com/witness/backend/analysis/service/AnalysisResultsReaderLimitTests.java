package com.witness.backend.analysis.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;

class AnalysisResultsReaderLimitTests {
    @Test
    void rejectsOversizedExportBeforeReadingAdditionalPages() {
        var analyses = mock(AnalysisRepository.class);
        var predictions = mock(FlowPredictionRepository.class);
        var accounts = mock(AccountStatusChecker.class);
        var models = mock(ValidatedModelLookup.class);
        var analysis = mock(Analysis.class);
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID modelId = UUID.randomUUID();
        var user = new AuthenticatedUser(userId, "user@example.test", "hash", true, List.of());
        when(accounts.isActive(userId)).thenReturn(true);
        when(analyses.findByIdAndRequestedBy(id, userId)).thenReturn(Optional.of(analysis));
        when(analysis.getId()).thenReturn(id);
        when(analysis.getStatus()).thenReturn(AnalysisStatus.COMPLETED);
        when(analysis.getTotalFlows()).thenReturn(2L);
        when(analysis.getBenignFlows()).thenReturn(2L);
        when(analysis.getMaliciousFlows()).thenReturn(0L);
        when(analysis.getModelVersionId()).thenReturn(modelId);
        when(models.version(modelId)).thenReturn(Optional.of("v1"));
        when(predictions.findAllByAnalysisIdOrderByFlowIndex(any(), any()))
                .thenReturn(new PageImpl<>(List.of(), PageRequest.of(0, 50), 2));
        when(predictions.countByAnalysisId(id)).thenReturn(2L);
        when(predictions.countByAnalysisIdAndPredictedLabel(id, PredictionLabel.BENIGN)).thenReturn(2L);
        var reader = new AnalysisResultsReader(analyses, predictions, accounts, models, 1);

        var failure = assertThrows(AnalysisResultsReader.Failure.class, () -> reader.exportCsv(id, "all", user));
        assertEquals(AnalysisResultsReader.Code.EXPORT_LIMIT_EXCEEDED, failure.code());
        verify(predictions, times(1)).findAllByAnalysisIdOrderByFlowIndex(any(), any());
    }
}
