package com.witness.backend.modelregistry;

import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelEvaluationRepository;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.util.Optional;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

@Service
@Profile("!init")
public class ActiveValidatedModelService implements ValidatedModelLookup {
    private final ModelVersionRepository versions;
    private final ModelEvaluationRepository evaluations;

    public ActiveValidatedModelService(ModelVersionRepository versions, ModelEvaluationRepository evaluations) {
        this.versions = versions;
        this.evaluations = evaluations;
    }

    @Override
    public Optional<UUID> activeValidatedModelId() {
        return versions.findByActiveTrue().filter(this::hasEvaluation).map(ModelVersion::getId);
    }

    @Override
    public Optional<String> version(UUID modelId) {
        return versions.findById(modelId).map(ModelVersion::getVersion);
    }

    private boolean hasEvaluation(ModelVersion version) {
        return evaluations.existsByModelVersionId(version.getId());
    }
}
