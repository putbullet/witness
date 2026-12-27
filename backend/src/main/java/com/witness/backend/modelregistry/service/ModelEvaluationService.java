package com.witness.backend.modelregistry.service;

import com.witness.backend.modelregistry.dto.ModelEvaluationResponse;
import com.witness.backend.modelregistry.dto.ModelEvaluationResponse.ConfusionMatrix;
import com.witness.backend.modelregistry.dto.ModelEvaluationResponse.DerivedMetrics;
import com.witness.backend.modelregistry.dto.ModelEvaluationResponse.EvaluationRecord;
import com.witness.backend.modelregistry.dto.ModelEvaluationResponse.ModelVersionSummary;
import com.witness.backend.modelregistry.dto.ModelEvaluationResponse.PerClassMetric;
import com.witness.backend.modelregistry.dto.ModelEvaluationResponse.ProtocolSummary;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Builds verified evaluation metrics and confusion matrices from persisted model evaluations. */
@Service
@Profile("!init")
public class ModelEvaluationService {
    private static final String POSITIVE_CLASS = "ATTACK";
    private static final String NEGATIVE_CLASS = "BENIGN";

    private final ModelVersionRepository versions;
    private final ModelEvaluationRepository evaluations;

    public ModelEvaluationService(ModelVersionRepository versions, ModelEvaluationRepository evaluations) {
        this.versions = versions;
        this.evaluations = evaluations;
    }

    /** Exception thrown when an explicit model version ID does not exist in the registry. */
    public static class ModelVersionNotFoundException extends RuntimeException {
        public ModelVersionNotFoundException(UUID modelVersionId) {
            super("Model version not found: " + modelVersionId);
        }
    }

    @Transactional(readOnly = true)
    public ModelEvaluationResponse getEvaluations(UUID requestedVersionId) {
        List<ModelVersion> allVersions = versions.findAllByOrderByCreatedAtDesc();
        if (allVersions.isEmpty()) {
            if (requestedVersionId != null) {
                throw new ModelVersionNotFoundException(requestedVersionId);
            }
            return new ModelEvaluationResponse(false, null, List.of(), List.of());
        }

        List<ModelVersionSummary> summaries = allVersions.stream()
                .sorted(Comparator.comparing(ModelVersion::isActive).reversed()
                        .thenComparing(ModelVersion::getCreatedAt, Comparator.reverseOrder()))
                .map(ModelEvaluationService::toSummary)
                .toList();

        ModelVersion selected;
        if (requestedVersionId != null) {
            selected = allVersions.stream()
                    .filter(v -> v.getId().equals(requestedVersionId))
                    .findFirst()
                    .orElseThrow(() -> new ModelVersionNotFoundException(requestedVersionId));
        } else {
            selected = allVersions.stream()
                    .filter(ModelVersion::isActive)
                    .findFirst()
                    .orElse(allVersions.getFirst());
        }

        List<EvaluationRecord> records = evaluations.findAllByModelVersionIdOrderByEvaluatedAtDesc(selected.getId())
                .stream()
                .map(eval -> toEvaluationRecord(selected, eval))
                .toList();

        return new ModelEvaluationResponse(true, toSummary(selected), summaries, records);
    }

    static EvaluationRecord toEvaluationRecord(ModelVersion model, ModelEvaluation eval) {
        long tp = eval.getTruePositive();
        long tn = eval.getTrueNegative();
        long fp = eval.getFalsePositive();
        long fn = eval.getFalseNegative();
        long total = tp + tn + fp + fn;

        Double accuracy = ratio(tp + tn, total);
        Double precision = ratio(tp, tp + fp);
        Double recall = ratio(tp, tp + fn);
        Double f1Score = f1(tp, fp, fn);

        Double benignPrecision = ratio(tn, tn + fn);
        Double specificity = ratio(tn, tn + fp);
        Double benignF1 = f1(tn, fn, fp);

        Double fpr = ratio(fp, fp + tn);
        Double fnr = ratio(fn, fn + tp);
        Double macroF1 = (f1Score != null && benignF1 != null) ? 0.5 * (f1Score + benignF1) : null;
        Double balancedAccuracy = (recall != null && specificity != null) ? 0.5 * (recall + specificity) : null;

        long attackSupport = tp + fn;
        long benignSupport = fp + tn;
        Double weightedF1 = (f1Score != null && benignF1 != null && total > 0)
                ? ((f1Score * attackSupport) + (benignF1 * benignSupport)) / (double) total
                : null;

        ConfusionMatrix cm = new ConfusionMatrix(
                List.of(POSITIVE_CLASS, NEGATIVE_CLASS),
                POSITIVE_CLASS,
                List.of(List.of(tp, fn), List.of(fp, tn)),
                tp, fn, fp, tn);

        DerivedMetrics metrics = new DerivedMetrics(
                accuracy,
                precision,
                recall,
                f1Score,
                macroF1,
                weightedF1,
                balancedAccuracy,
                specificity,
                fpr,
                fnr,
                sanitizeUnitInterval(eval.getRocAuc()),
                sanitizeUnitInterval(eval.getPrAuc()));

        List<PerClassMetric> perClass = List.of(
                new PerClassMetric(POSITIVE_CLASS, precision, recall, f1Score, attackSupport),
                new PerClassMetric(NEGATIVE_CLASS, benignPrecision, specificity, benignF1, benignSupport));

        ProtocolSummary protocol = extractProtocol(eval.getProtocol());
        List<String> limitations = extractLimitations(model, protocol);

        return new EvaluationRecord(
                eval.getId(),
                model.getId(),
                model.getVersion(),
                eval.getDatasetName(),
                eval.getDatasetVersion(),
                eval.getSplitStrategy(),
                eval.getDecisionThreshold(),
                eval.getEvaluatedAt(),
                total,
                cm,
                metrics,
                perClass,
                protocol,
                limitations);
    }

    private static ModelVersionSummary toSummary(ModelVersion model) {
        return new ModelVersionSummary(
                model.getId(),
                model.getVersion(),
                model.getAlgorithm(),
                model.isActive(),
                model.getDecisionThreshold(),
                model.getCreatedAt());
    }

    private static Double ratio(long numerator, long denominator) {
        if (numerator < 0 || denominator <= 0) {
            return null;
        }
        return (double) numerator / (double) denominator;
    }

    private static Double f1(long tp, long fp, long fn) {
        long denominator = (2 * tp) + fp + fn;
        if (tp < 0 || denominator <= 0) {
            return null;
        }
        return (2.0 * tp) / (double) denominator;
    }

    private static Double sanitizeUnitInterval(Double value) {
        if (value == null || !Double.isFinite(value) || value < 0.0 || value > 1.0) {
            return null;
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static ProtocolSummary extractProtocol(Map<String, Object> raw) {
        if (raw == null || raw.isEmpty()) {
            return new ProtocolSummary(null, null, null, null, null, null, null, Map.of());
        }
        Map<String, Object> calMetrics = raw.get("calibration_metrics") instanceof Map<?, ?> map
                ? Collections.unmodifiableMap(new LinkedHashMap<>((Map<String, Object>) map))
                : Map.of();
        return new ProtocolSummary(
                asString(raw.get("partition")),
                asInt(raw.get("random_seed")),
                asLong(raw.get("train_rows")),
                asLong(raw.get("validation_rows")),
                asLong(raw.get("test_rows")),
                asString(raw.get("group_column")),
                asString(raw.get("calibration_method")),
                calMetrics);
    }

    private static List<String> extractLimitations(ModelVersion model, ProtocolSummary protocol) {
        List<String> notes = new ArrayList<>();
        if (protocol.calibrationMethod() == null || "none".equalsIgnoreCase(protocol.calibrationMethod())) {
            notes.add("Scores reflect uncalibrated model output (calibration method: none), not calibrated intrusion probabilities.");
        }
        Object targetMode = model.getExtractorConfig() != null ? model.getExtractorConfig().get("target_mode") : null;
        if ("binary".equals(targetMode)) {
            notes.add("Binary confusion matrix uses class order [ATTACK, BENIGN] with ATTACK as the positive class.");
        }
        notes.add("Offline dataset metrics reflect historical evaluation splits; live network false-positive and recall rates vary by traffic mix.");
        return Collections.unmodifiableList(notes);
    }

    private static String asString(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static Integer asInt(Object value) {
        return value instanceof Number n ? n.intValue() : null;
    }

    private static Long asLong(Object value) {
        return value instanceof Number n ? n.longValue() : null;
    }
}
