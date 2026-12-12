package com.witness.backend.modelregistry;

import java.util.Optional;
import java.util.UUID;

/** Resolves the active model only when it has a recorded evaluation. */
public interface ValidatedModelLookup {
    Optional<UUID> activeValidatedModelId();

    Optional<String> version(UUID modelId);
}
