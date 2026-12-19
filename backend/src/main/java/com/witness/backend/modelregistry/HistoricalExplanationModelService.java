package com.witness.backend.modelregistry;

import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.util.Optional;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Profile("!init")
public class HistoricalExplanationModelService implements ExplanationModelLookup {
    private final ModelVersionRepository models;
    public HistoricalExplanationModelService(ModelVersionRepository models) { this.models = models; }

    @Override
    @Transactional(readOnly = true, timeout = 1)
    public Optional<Model> find(UUID modelId) {
        return models.findById(modelId).map(m -> new Model(m.getId(), m.getVersion(),
                m.getArtifactSha256(), m.getPreprocessingVersion(), m.getPreprocessingSha256(),
                m.getExtractorName(), m.getExtractorVersion(),
                m.getExtractorConfig(), m.getFeatureSchema(), m.getDecisionThreshold()));
    }
}
