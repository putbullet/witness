package com.witness.backend.explanation.controller;

import static com.witness.backend.explanation.service.ExplanationFailure.Code.INVALID_EXPLANATION_REQUEST;

import com.witness.backend.explanation.service.ExplanationFailure;
import com.witness.backend.explanation.service.GlobalExplanationService;
import com.witness.backend.identity.AuthenticatedUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.parameters.RequestBody;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.Map;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

@RestController
@Profile("!init")
public class GlobalExplanationController {
    private final GlobalExplanationService service;

    public GlobalExplanationController(GlobalExplanationService service) {
        this.service = service;
    }

    @Schema(additionalProperties = Schema.AdditionalPropertiesValue.FALSE)
    public record GlobalRequest(
            @Schema(allowableValues = {"ALL_FLOWS", "MALICIOUS_FLOWS"}) String scope,
            @Min(1) @Max(500) Integer sampleSize) {}

    @Operation(operationId = "retrieveGlobalExplanation", summary = "Retrieve saved global SHAP importance without calculation",
            description = "Owned completed analysis and active USER session required. Returns saved WIT-58 GlobalImportance or 204 if not yet computed.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Validated saved WIT-58 GlobalImportance"),
            @ApiResponse(responseCode = "204", description = "No saved global importance"),
            @ApiResponse(responseCode = "400", description = "Invalid request"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "USER role required"),
            @ApiResponse(responseCode = "404", description = "Analysis not found"),
            @ApiResponse(responseCode = "409", description = "Incomplete results or invalid saved global importance"),
            @ApiResponse(responseCode = "503", description = "Storage unavailable")})
    @GetMapping(value = "/api/analyses/{analysisId}/explanations/global", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<JsonNode> retrieve(
            @PathVariable String analysisId,
            @RequestParam(required = false) String scope,
            @AuthenticationPrincipal AuthenticatedUser user) {
        UUID id = parseUuid(analysisId);
        JsonNode result = service.retrieve(id, scope, user);
        if (result == null) {
            return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(result);
    }

    @Operation(operationId = "requestGlobalExplanation", summary = "Compute or retrieve global SHAP feature importance",
            description = "Computes mean(|SHAP|) across a bounded deterministic sample of flows for an owned completed analysis.",
            requestBody = @RequestBody(required = true,
                    content = @Content(mediaType = "application/json", schema = @Schema(implementation = GlobalRequest.class))))
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Validated WIT-58 GlobalImportance"),
            @ApiResponse(responseCode = "400", description = "Invalid global importance request"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "USER role and CSRF required"),
            @ApiResponse(responseCode = "404", description = "Analysis not found"),
            @ApiResponse(responseCode = "409", description = "Incompatible or unavailable retained features"),
            @ApiResponse(responseCode = "413", description = "Request exceeds limits"),
            @ApiResponse(responseCode = "429", description = "Capacity exhausted"),
            @ApiResponse(responseCode = "502", description = "Invalid engine response"),
            @ApiResponse(responseCode = "503", description = "Engine or historical model unavailable"),
            @ApiResponse(responseCode = "504", description = "Processing deadline exceeded")})
    @PostMapping(value = "/api/analyses/{analysisId}/explanations/global", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<JsonNode> compute(
            @PathVariable String analysisId,
            @org.springframework.web.bind.annotation.RequestBody GlobalRequest body,
            @AuthenticationPrincipal AuthenticatedUser user) {
        UUID id = parseUuid(analysisId);
        String scope = body != null && body.scope() != null ? body.scope() : "ALL_FLOWS";
        int sampleSize = body != null && body.sampleSize() != null ? body.sampleSize() : 150;
        JsonNode result = service.compute(id, scope, sampleSize, user);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(result);
    }

    @ExceptionHandler(ExplanationFailure.class)
    public ResponseEntity<Map<String, String>> handleFailure(ExplanationFailure failure) {
        return ResponseEntity.status(failure.code().status)
                .cacheControl(CacheControl.noStore())
                .body(Map.of("code", failure.code().name(), "message", failure.code().message));
    }

    private static UUID parseUuid(String analysisId) {
        try {
            UUID id = UUID.fromString(analysisId);
            if (!id.toString().equalsIgnoreCase(analysisId)) {
                throw new IllegalArgumentException();
            }
            return id;
        } catch (IllegalArgumentException e) {
            throw new ExplanationFailure(INVALID_EXPLANATION_REQUEST);
        }
    }
}
