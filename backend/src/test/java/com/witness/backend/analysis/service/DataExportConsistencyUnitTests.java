package com.witness.backend.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.dto.AnalysisResultsResponse;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;

/**
 * Independent unit verification of WIT-63 data, aggregation, filter, and CSV export consistency.
 */
class DataExportConsistencyUnitTests {

    @Test
    void multiPageExportMatchesGlobalCountsEscapesFormulasAndPreservesNullConfidence() throws Exception {
        var analyses = mock(AnalysisRepository.class);
        var predictions = mock(FlowPredictionRepository.class);
        var accounts = mock(AccountStatusChecker.class);
        var models = mock(ValidatedModelLookup.class);

        UUID analysisId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID captureId = UUID.randomUUID();
        UUID modelId = UUID.randomUUID();
        var user = new AuthenticatedUser(userId, "analyst@witness.test", "hash", true, List.of());

        Analysis analysis = mock(Analysis.class);
        when(accounts.isActive(userId)).thenReturn(true);
        when(analyses.findByIdAndRequestedBy(analysisId, userId)).thenReturn(Optional.of(analysis));
        when(analysis.getId()).thenReturn(analysisId);
        when(analysis.getCaptureId()).thenReturn(captureId);
        when(analysis.getModelVersionId()).thenReturn(modelId);
        when(analysis.getStatus()).thenReturn(AnalysisStatus.COMPLETED);
        when(analysis.getTotalFlows()).thenReturn(65L);
        when(analysis.getBenignFlows()).thenReturn(40L);
        when(analysis.getMaliciousFlows()).thenReturn(25L);
        when(models.version(modelId)).thenReturn(Optional.of("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"));

        InetAddress src = InetAddress.getByName("192.0.2.10");
        InetAddress dst = InetAddress.getByName("198.51.100.20");
        Instant ts = Instant.parse("2026-12-27T12:00:00Z");

        List<FlowPrediction> allRows = IntStream.range(0, 65).mapToObj(i -> {
            boolean benign = i < 40;
            String obsId = i == 0 ? "=cmd('calc')" : (i == 1 ? "+SUM(A1)" : "obs-" + i);
            String cls = benign ? "BENIGN" : (i == 40 ? "@ALERT,\"TCP\"" : "ATTACK");
            Double conf = (i == 2) ? null : (benign ? 0.91 : 0.87);
            return new FlowPrediction(
                    analysisId,
                    i,
                    obsId,
                    src,
                    dst,
                    1024 + i,
                    443,
                    (short) 6,
                    ts,
                    benign ? PredictionLabel.BENIGN : PredictionLabel.MALICIOUS,
                    benign ? 0.09 : 0.87,
                    cls,
                    conf);
        }).toList();

        when(predictions.countByAnalysisId(analysisId)).thenReturn(65L);
        when(predictions.countByAnalysisIdAndPredictedLabel(analysisId, PredictionLabel.BENIGN)).thenReturn(40L);
        when(predictions.countByAnalysisIdAndPredictedLabel(analysisId, PredictionLabel.MALICIOUS)).thenReturn(25L);

        when(predictions.findAllByAnalysisIdOrderByFlowIndex(eq(analysisId), eq(PageRequest.of(0, 50))))
                .thenReturn(new PageImpl<>(allRows.subList(0, 50), PageRequest.of(0, 50), 65));
        when(predictions.findAllByAnalysisIdOrderByFlowIndex(eq(analysisId), eq(PageRequest.of(1, 50))))
                .thenReturn(new PageImpl<>(allRows.subList(50, 65), PageRequest.of(1, 50), 65));

        var reader = new AnalysisResultsReader(analyses, predictions, accounts, models, 10000);

        AnalysisResultsResponse page1 = reader.byAnalysis(analysisId, 1, "all", "", user);
        assertThat(page1.totalPages()).isEqualTo(2);
        assertThat(page1.totalFlows()).isEqualTo(65L);
        assertThat(page1.benignFlows()).isEqualTo(40L);
        assertThat(page1.maliciousFlows()).isEqualTo(25L);
        assertThat(page1.totalElements()).isEqualTo(65L);
        assertThat(page1.predictions()).hasSize(15);
        assertThat(page1.modelVersion()).isEqualTo("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0");

        String csv = new String(reader.exportCsv(analysisId, "all", "", user), StandardCharsets.UTF_8);
        String[] lines = csv.split("\r\n", -1);
        assertThat(lines[0]).isEqualTo("observation_id,classification,predicted_class,score");
        assertThat(lines[1]).isEqualTo("\"'=cmd('calc')\",Normal,\"BENIGN\",0.91");
        assertThat(lines[2]).isEqualTo("\"'+SUM(A1)\",Normal,\"BENIGN\",0.91");
        assertThat(lines[3]).isEqualTo("\"obs-2\",Normal,\"BENIGN\",");
        assertThat(lines[41]).isEqualTo("\"obs-40\",Suspicious,\"'@ALERT,\"\"TCP\"\"\",0.87");
        // Header + 65 rows + trailing empty string after final CRLF = 67 segments
        assertThat(lines).hasSize(67);
        assertThat(lines[65]).isEqualTo("\"obs-64\",Suspicious,\"ATTACK\",0.87");
        assertThat(lines[66]).isEmpty();
    }

    @Test
    void refusesToServeWhenPersistedAnalysisTotalsDivergeFromFlowRows() {
        var analyses = mock(AnalysisRepository.class);
        var predictions = mock(FlowPredictionRepository.class);
        var accounts = mock(AccountStatusChecker.class);
        var models = mock(ValidatedModelLookup.class);

        UUID analysisId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID modelId = UUID.randomUUID();
        var user = new AuthenticatedUser(userId, "analyst@witness.test", "hash", true, List.of());

        Analysis analysis = mock(Analysis.class);
        when(accounts.isActive(userId)).thenReturn(true);
        when(analyses.findByIdAndRequestedBy(analysisId, userId)).thenReturn(Optional.of(analysis));
        when(analysis.getId()).thenReturn(analysisId);
        when(analysis.getModelVersionId()).thenReturn(modelId);
        when(analysis.getStatus()).thenReturn(AnalysisStatus.COMPLETED);
        when(analysis.getTotalFlows()).thenReturn(10L);
        when(analysis.getBenignFlows()).thenReturn(6L);
        when(analysis.getMaliciousFlows()).thenReturn(4L);
        when(models.version(modelId)).thenReturn(Optional.of("v1.2.0"));

        // Divergent row count in flow_predictions (9 != 10)
        when(predictions.findAllByAnalysisIdOrderByFlowIndex(eq(analysisId), any()))
                .thenReturn(new PageImpl<>(List.of(), PageRequest.of(0, 50), 9));
        when(predictions.countByAnalysisId(analysisId)).thenReturn(9L);
        when(predictions.countByAnalysisIdAndPredictedLabel(analysisId, PredictionLabel.BENIGN)).thenReturn(6L);
        when(predictions.countByAnalysisIdAndPredictedLabel(analysisId, PredictionLabel.MALICIOUS)).thenReturn(3L);

        var reader = new AnalysisResultsReader(analyses, predictions, accounts, models, 10000);

        assertThatThrownBy(() -> reader.byAnalysis(analysisId, 0, "all", "", user))
                .isInstanceOf(AnalysisResultsReader.Failure.class)
                .satisfies(ex -> assertThat(((AnalysisResultsReader.Failure) ex).code())
                        .isEqualTo(AnalysisResultsReader.Code.RESULTS_NOT_READY));

        assertThatThrownBy(() -> reader.exportCsv(analysisId, "all", "", user))
                .isInstanceOf(AnalysisResultsReader.Failure.class)
                .satisfies(ex -> assertThat(((AnalysisResultsReader.Failure) ex).code())
                        .isEqualTo(AnalysisResultsReader.Code.RESULTS_NOT_READY));
    }
}
