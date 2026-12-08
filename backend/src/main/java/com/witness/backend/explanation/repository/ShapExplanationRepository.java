package com.witness.backend.explanation.repository;

import com.witness.backend.explanation.model.ShapExplanation;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for the optional SHAP explanation of a prediction. */
public interface ShapExplanationRepository extends JpaRepository<ShapExplanation, Long> {
}
