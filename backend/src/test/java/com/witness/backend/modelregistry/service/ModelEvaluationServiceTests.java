package com.witness.backend.modelregistry.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.witness.backend.modelregistry.dto.ModelEvaluationResponse;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import com.witness.backend.modelregistry.service.ModelEvaluationService.ModelVersionNotFoundException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ModelEvaluationServiceTests {
    private static final String SHA = "12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221";
    private static final String PREP_SHA = "29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a";

    private static ModelVersion sampleModel(String version, boolean active) {
        return new ModelVersion(
                version,
                "CATBOOST",
                version + "/" + version + ".cbm",
                SHA,
                "cicflowmeter",
                "0.5.0",
                Map.of("target_mode", "binary"),
                Map.of("fields", List.of("Flow Duration"), "benign_labels", List.of("BENIGN")),
                "median-imputer-v1",
                PREP_SHA,
                "WITNESS Corpus",
                "1.2.0",
                0.54,
                active);
    }

    @Test
    void computesExactDerivedMetricsAndConfusionMatrixOrientation() {
        ModelVersionRepository versionRepo = mock(ModelVersionRepository.class);
        ModelEvaluationRepository evalRepo = mock(ModelEvaluationRepository.class);
        ModelEvaluationService service = new ModelEvaluationService(versionRepo, evalRepo);

        ModelVersion model = sampleModel("WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0", true);
        ModelEvaluation eval = new ModelEvaluation(
                model.getId(),
                "WITNESS Multi-Source Disjoint PCAP Corpus",
                "1.2.0",
                "group_shuffle_split(group_id)",
                Map.of("partition", "test", "random_seed", 30, "test_rows", 28823, "calibration_method", "none"),
                0.54,
                21314L,
                3096L,
                15L,
                4398L,
                0.9232242212379663,
                0.9905989444512383);

        when(versionRepo.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(model));
        when(evalRepo.findAllByModelVersionIdOrderByEvaluatedAtDesc(model.getId())).thenReturn(List.of(eval));

        ModelEvaluationResponse response = service.getEvaluations(null);
        assertTrue(response.hasRegisteredModels());
        assertEquals(model.getId(), response.selectedVersion().id());
        assertEquals(1, response.evaluations().size());

        var record = response.evaluations().getFirst();
        assertEquals(28823L, record.totalEvaluated());
        assertEquals(List.of("ATTACK", "BENIGN"), record.confusionMatrix().labels());
        assertEquals("ATTACK", record.confusionMatrix().positiveClass());
        assertEquals(List.of(List.of(21314L, 4398L), List.of(15L, 3096L)), record.confusionMatrix().matrix());
        assertEquals(0.8468931061999098, record.metrics().accuracy(), 1e-12);
        assertEquals(0.9992967321487177, record.metrics().precision(), 1e-12);
        assertEquals(0.8289514623522091, record.metrics().recall(), 1e-12);
        assertEquals(0.9061882187878659, record.metrics().f1Score(), 1e-12);
        assertEquals(0.745031874599025, record.metrics().macroF1(), 1e-12);
        assertEquals(0.9120649307903765, record.metrics().balancedAccuracy(), 1e-12);
        assertEquals(0.0048216007714561235, record.metrics().falsePositiveRate(), 1e-12);
        assertEquals(0.1710485376477909, record.metrics().falseNegativeRate(), 1e-12);
        assertEquals("test", record.protocol().partition());
        assertEquals("none", record.protocol().calibrationMethod());
    }

    @Test
    void returnsNullForZeroDenominatorAndHandlesEmptyStatesAndUnknownVersion() {
        ModelVersionRepository versionRepo = mock(ModelVersionRepository.class);
        ModelEvaluationRepository evalRepo = mock(ModelEvaluationRepository.class);
        ModelEvaluationService service = new ModelEvaluationService(versionRepo, evalRepo);

        when(versionRepo.findAllByOrderByCreatedAtDesc()).thenReturn(List.of());
        ModelEvaluationResponse empty = service.getEvaluations(null);
        assertFalse(empty.hasRegisteredModels());
        assertNull(empty.selectedVersion());
        assertTrue(empty.evaluations().isEmpty());

        ModelVersion model = sampleModel("WITNESS-Empty-Eval", true);
        ModelEvaluation zeroEval = new ModelEvaluation(
                model.getId(), "Empty", "1.0", "unit", Map.of(), 0.5,
                0L, 0L, 0L, 0L, null, null);
        var record = ModelEvaluationService.toEvaluationRecord(model, zeroEval);
        assertNull(record.metrics().accuracy());
        assertNull(record.metrics().precision());
        assertNull(record.metrics().recall());
        assertNull(record.metrics().f1Score());
        assertNull(record.metrics().macroF1());
        assertNull(record.metrics().rocAuc());
        assertNotNull(record.confusionMatrix());

        when(versionRepo.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(model));
        UUID unknown = UUID.randomUUID();
        assertThrows(ModelVersionNotFoundException.class, () -> service.getEvaluations(unknown));
    }
}
