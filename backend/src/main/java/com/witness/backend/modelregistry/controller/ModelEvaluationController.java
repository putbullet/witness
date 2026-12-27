package com.witness.backend.modelregistry.controller;

import com.witness.backend.modelregistry.dto.ModelEvaluationResponse;
import com.witness.backend.modelregistry.service.ModelEvaluationService;
import com.witness.backend.modelregistry.service.ModelEvaluationService.ModelVersionNotFoundException;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Map;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

@RestController
@Profile("!init")
@RequestMapping("/api/admin/models/evaluations")
@Tag(name = "Administration", description = "ADMIN-only model evaluation and registry inspection.")
public class ModelEvaluationController {
    private final ModelEvaluationService evaluations;

    public ModelEvaluationController(ModelEvaluationService evaluations) {
        this.evaluations = evaluations;
    }

    @GetMapping
    @Operation(
            operationId = "getModelEvaluations",
            summary = "Read persisted evaluation metrics and confusion matrix for a model version",
            description = "Returns verified evaluation metrics, per-class support, and confusion matrix for the requested or active model version.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Model evaluation metrics retrieved"),
            @ApiResponse(responseCode = "400", description = "Invalid modelVersionId format", content = @Content),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role required", content = @Content),
            @ApiResponse(responseCode = "404", description = "Requested model version not found", content = @Content)
    })
    public ResponseEntity<ModelEvaluationResponse> list(
            @Parameter(description = "Optional model version UUID; defaults to active registered model")
            @RequestParam(required = false) UUID modelVersionId) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(evaluations.getEvaluations(modelVersionId));
    }

    @ExceptionHandler(ModelVersionNotFoundException.class)
    public ResponseEntity<Map<String, String>> notFound(ModelVersionNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .cacheControl(CacheControl.noStore())
                .body(Map.of("code", "MODEL_VERSION_NOT_FOUND", "message", ex.getMessage()));
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, String>> invalidUuid() {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .cacheControl(CacheControl.noStore())
                .body(Map.of("code", "INVALID_MODEL_VERSION_ID", "message", "Invalid modelVersionId UUID format."));
    }
}
