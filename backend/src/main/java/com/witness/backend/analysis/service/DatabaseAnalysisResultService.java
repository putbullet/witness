package com.witness.backend.analysis.service;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Persists a complete engine response in the analysis completion transaction. */
@Service
@Profile("!init")
public class DatabaseAnalysisResultService implements AnalysisResultService {
    private final ObjectProvider<AnalysisObservationPreparer> preparers;
    private final FlowPredictionRepository predictions;
    private final ValidatedModelLookup models;

    public DatabaseAnalysisResultService(ObjectProvider<AnalysisObservationPreparer> preparers,
            FlowPredictionRepository predictions, ValidatedModelLookup models) {
        this.preparers = preparers;
        this.predictions = predictions;
        this.models = models;
    }

    @Override
    public boolean isReady() {
        AnalysisObservationPreparer preparer = preparers.getIfAvailable();
        return preparer != null && preparer.isReady();
    }

    @Override
    public PreparedBatch prepare(AnalysisClaim claim) {
        AnalysisObservationPreparer preparer = preparers.getIfAvailable();
        if (preparer == null) {
            throw new IllegalStateException("Capture observation preparation is unavailable");
        }
        return preparer.prepare(claim);
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public void persist(AnalysisClaim claim, AnalysisEngineClient.ClassificationResponse response) {
        if (claim == null || response == null || !response.complete()
                || response.predictions() == null || response.predictions().isEmpty()
                || response.totalObservations() != response.predictions().size()
                || response.normalCount() < 0 || response.suspiciousCount() < 0
                || response.normalCount() + response.suspiciousCount() != response.totalObservations()
                || response.modelVersion() == null
                || !models.version(claim.modelVersionId()).filter(response.modelVersion()::equals).isPresent()) {
            throw invalidResponse();
        }

        List<FlowPrediction> rows = new ArrayList<>(response.predictions().size());
        Set<String> observationIds = new HashSet<>();
        long benign = 0;
        long malicious = 0;
        for (int index = 0; index < response.predictions().size(); index++) {
            AnalysisEngineClient.Prediction prediction = response.predictions().get(index);
            if (prediction == null || prediction.flowIndex() == null || prediction.flowIndex() != index
                    || prediction.observationId() == null || prediction.observationId().isBlank()
                    || prediction.observationId().length() > 255
                    || !observationIds.add(prediction.observationId())
                    || prediction.predictedClass() == null || prediction.predictedClass().isBlank()
                    || prediction.confidence() != null && (!Double.isFinite(prediction.confidence())
                            || prediction.confidence() < 0 || prediction.confidence() > 1)
                    || prediction.maliciousProbability() == null
                    || !Double.isFinite(prediction.maliciousProbability())
                    || prediction.maliciousProbability() < 0 || prediction.maliciousProbability() > 1) {
                throw invalidResponse();
            }
            PredictionLabel label;
            if ("BENIGN".equals(prediction.canonicalLabel())
                    && "normal".equals(prediction.classification())) {
                label = PredictionLabel.BENIGN;
                benign++;
            } else if ("MALICIOUS".equals(prediction.canonicalLabel())
                    && "suspicious".equals(prediction.classification())) {
                label = PredictionLabel.MALICIOUS;
                malicious++;
            } else {
                throw invalidResponse();
            }
            rows.add(new FlowPrediction(claim.id(), index, prediction.observationId(),
                    numericIp(prediction.sourceIp()), numericIp(prediction.destinationIp()),
                    port(prediction.sourcePort()), port(prediction.destinationPort()),
                    protocol(prediction.protocolNumber()), timestamp(prediction.flowStartedAt()),
                    label, prediction.maliciousProbability(),
                    prediction.predictedClass(), prediction.confidence()));
        }
        if (benign != response.normalCount() || malicious != response.suspiciousCount()) {
            throw invalidResponse();
        }
        predictions.saveAllAndFlush(rows);
    }

    private static InetAddress numericIp(String value) {
        if (value == null) {
            return null;
        }
        boolean ipv4 = value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}");
        boolean ipv6 = value.indexOf(':') >= 0 && value.matches("[0-9A-Fa-f:.]+");
        if (!ipv4 && !ipv6) {
            throw invalidResponse();
        }
        try {
            return InetAddress.getByName(value);
        } catch (UnknownHostException exception) {
            throw invalidResponse();
        }
    }

    private static Integer port(Integer value) {
        if (value != null && (value < 0 || value > 65535)) {
            throw invalidResponse();
        }
        return value;
    }

    private static Short protocol(Short value) {
        if (value != null && (value < 0 || value > 255)) {
            throw invalidResponse();
        }
        return value;
    }

    private static Instant timestamp(String value) {
        if (value == null) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException exception) {
            throw invalidResponse();
        }
    }

    private static AnalysisEngineException invalidResponse() {
        return new AnalysisEngineException(AnalysisEngineException.Code.INVALID_RESPONSE);
    }
}
