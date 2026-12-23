package com.witness.backend.analysis.service;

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
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.beans.factory.annotation.Value;

@Service
public class AnalysisResultsReader {
    private static final int PAGE_SIZE = 50;

    private final AnalysisRepository analyses;
    private final FlowPredictionRepository predictions;
    private final AccountStatusChecker accounts;
    private final ValidatedModelLookup models;
    private final int maxExportRows;

    public AnalysisResultsReader(AnalysisRepository analyses, FlowPredictionRepository predictions,
            AccountStatusChecker accounts, ValidatedModelLookup models,
            @Value("${witness.export.max-rows:10000}") int maxExportRows) {
        this.analyses = analyses;
        this.predictions = predictions;
        this.accounts = accounts;
        this.models = models;
        if (maxExportRows < 1) throw new IllegalArgumentException("witness.export.max-rows must be positive");
        this.maxExportRows = maxExportRows;
    }

    @Transactional(readOnly = true)
    public AnalysisResultsResponse byAnalysis(UUID analysisId, int page, String filter, String term, AuthenticatedUser user) {
        Analysis analysis = analyses.findByIdAndRequestedBy(analysisId, activeUserId(user))
                .orElseThrow(() -> new Failure(Code.ANALYSIS_NOT_FOUND));
        if (analysis.getStatus() != AnalysisStatus.COMPLETED) {
            throw new Failure(Code.RESULTS_NOT_READY);
        }
        return readPage(analysis, page, Filter.parse(filter), term);
    }

    @Transactional(readOnly = true)
    public AnalysisResultsResponse latestForCapture(UUID captureId, int page, String filter, String term,
            AuthenticatedUser user) {
        Analysis analysis = analyses.findFirstByCaptureIdAndRequestedByAndStatusOrderByFinishedAtDescIdDesc(
                captureId, activeUserId(user), AnalysisStatus.COMPLETED)
                .orElseThrow(() -> new Failure(Code.ANALYSIS_NOT_FOUND));
        return readPage(analysis, page, Filter.parse(filter), term);
    }

    @Transactional(readOnly = true)
    public byte[] exportCsv(UUID analysisId, String filter, AuthenticatedUser user) {
        return exportCsv(analysisId, filter, "", user);
    }

    @Transactional(readOnly = true)
    public byte[] exportCsv(UUID analysisId, String filter, String term, AuthenticatedUser user) {
        Analysis analysis = analyses.findByIdAndRequestedBy(analysisId, activeUserId(user))
                .orElseThrow(() -> new Failure(Code.ANALYSIS_NOT_FOUND));
        if (analysis.getStatus() != AnalysisStatus.COMPLETED) {
            throw new Failure(Code.RESULTS_NOT_READY);
        }
        Filter selected = Filter.parse(filter);
        AnalysisResultsResponse first = readPage(analysis, 0, selected, term);
        if (first.totalElements() > maxExportRows) {
            throw new Failure(Code.EXPORT_LIMIT_EXCEEDED);
        }
        StringBuilder csv = new StringBuilder("observation_id,classification,predicted_class,score\r\n");
        appendCsvRows(csv, first.predictions());
        for (int page = 1; page < first.totalPages(); page++) {
            appendCsvRows(csv, readPage(analysis, page, selected, term).predictions());
        }
        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    private UUID activeUserId(AuthenticatedUser user) {
        if (user == null || !accounts.isActive(user.getId())) {
            throw new Failure(Code.ACCOUNT_INACTIVE);
        }
        return user.getId();
    }

    private AnalysisResultsResponse readPage(Analysis analysis, int page, Filter filter, String term) {
        if (page < 0 || page > Integer.MAX_VALUE / PAGE_SIZE) {
            throw new Failure(Code.INVALID_RESULTS_PAGE);
        }
        Page<FlowPrediction> results = !term.isEmpty()
                ? predictions.search(analysis.getId(), filter.label == null ? "ALL" : filter.label.name(),
                        term, PageRequest.of(page, PAGE_SIZE))
                : filter.label == null
                ? predictions.findAllByAnalysisIdOrderByFlowIndex(analysis.getId(), PageRequest.of(page, PAGE_SIZE))
                : predictions.findAllByAnalysisIdAndPredictedLabelOrderByFlowIndex(
                        analysis.getId(), filter.label, PageRequest.of(page, PAGE_SIZE));
        long expectedFilteredCount = switch (filter) {
            case ALL -> analysis.getTotalFlows() == null ? -1 : analysis.getTotalFlows();
            case NORMAL -> analysis.getBenignFlows() == null ? -1 : analysis.getBenignFlows();
            case SUSPICIOUS -> analysis.getMaliciousFlows() == null ? -1 : analysis.getMaliciousFlows();
        };
        if (analysis.getTotalFlows() == null || analysis.getBenignFlows() == null
                || analysis.getMaliciousFlows() == null
                || analysis.getTotalFlows() < 0 || analysis.getBenignFlows() < 0
                || analysis.getMaliciousFlows() < 0
                || analysis.getBenignFlows() > analysis.getTotalFlows()
                || analysis.getTotalFlows() - analysis.getBenignFlows() != analysis.getMaliciousFlows()
                || predictions.countByAnalysisId(analysis.getId()) != analysis.getTotalFlows()
                || results.getTotalElements() > expectedFilteredCount
                || (term.isEmpty() && results.getTotalElements() != expectedFilteredCount)
                || predictions.countByAnalysisIdAndPredictedLabel(analysis.getId(), PredictionLabel.BENIGN)
                    != analysis.getBenignFlows()
                || predictions.countByAnalysisIdAndPredictedLabel(analysis.getId(), PredictionLabel.MALICIOUS)
                    != analysis.getMaliciousFlows()) {
            throw new Failure(Code.RESULTS_NOT_READY);
        }
        String modelVersion = models.version(analysis.getModelVersionId())
                .orElseThrow(() -> new Failure(Code.RESULTS_NOT_READY));
        return new AnalysisResultsResponse(analysis.getId(), page, results.getTotalPages(), filter.value,
                results.map(AnalysisResultsResponse.ObservationResult::from).getContent(),
                analysis.getCaptureId(), analysis.getModelVersionId(), modelVersion,
                analysis.getTotalFlows(), analysis.getBenignFlows(), analysis.getMaliciousFlows(),
                results.getTotalElements());
    }

    private static void appendCsvRows(StringBuilder csv, List<AnalysisResultsResponse.ObservationResult> rows) {
        for (var row : rows) {
            csv.append(csvCell(row.observationId())).append(',')
                    .append(row.canonicalLabel() == PredictionLabel.BENIGN ? "Normal" : "Suspicious")
                    .append(',').append(csvCell(row.predictedClass())).append(',');
            if (row.confidence() != null) {
                csv.append(row.confidence());
            }
            csv.append("\r\n");
        }
    }

    private static String csvCell(String value) {
        if (value == null) {
            return "";
        }
        // Prefix spreadsheet formulas while retaining normal CSV quoting for delimiters and line breaks.
        String safe = !value.isEmpty() && "=+-@\t\r\n".indexOf(value.charAt(0)) >= 0
                ? "'" + value : value;
        return "\"" + safe.replace("\"", "\"\"") + "\"";
    }

    private enum Filter {
        ALL("all", null), NORMAL("normal", PredictionLabel.BENIGN),
        SUSPICIOUS("suspicious", PredictionLabel.MALICIOUS);

        private final String value;
        private final PredictionLabel label;

        Filter(String value, PredictionLabel label) {
            this.value = value;
            this.label = label;
        }

        private static Filter parse(String value) {
            for (Filter filter : values()) {
                if (filter.value.equals(value)) {
                    return filter;
                }
            }
            throw new Failure(Code.INVALID_RESULTS_FILTER);
        }
    }

    public enum Code {
        ACCOUNT_INACTIVE, ANALYSIS_NOT_FOUND, RESULTS_NOT_READY, EXPORT_LIMIT_EXCEEDED, INVALID_RESULTS_PAGE,
        INVALID_RESULTS_FILTER
    }

    public static final class Failure extends RuntimeException {
        private final Code code;

        private Failure(Code code) {
            super(code.name());
            this.code = code;
        }

        public Code code() {
            return code;
        }
    }
}
