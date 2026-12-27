package com.witness.backend.modelregistry.repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import com.witness.backend.modelregistry.model.ModelVersion;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for registered model versions. */
public interface ModelVersionRepository extends JpaRepository<ModelVersion, UUID> {

    /** @return the single active model, if one has been registered */
    Optional<ModelVersion> findByActiveTrue();

    /** @return all registered model versions ordered newest first */
    List<ModelVersion> findAllByOrderByCreatedAtDesc();

    /**
     * Looks up a model version by its unique label.
     *
     * @param version unique version label
     * @return matching version, if present
     */
    Optional<ModelVersion> findByVersion(String version);

    /** @return all registered model versions ordered newest first */
    List<ModelVersion> findAllByOrderByCreatedAtDesc();
}
