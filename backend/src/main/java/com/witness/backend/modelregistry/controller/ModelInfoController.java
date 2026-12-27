package com.witness.backend.modelregistry.controller;

import com.witness.backend.modelregistry.dto.ModelInfoResponse;
import com.witness.backend.modelregistry.service.ModelInfoService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Exposes active model metadata and runtime consistency details for administrators. */
@RestController
@Profile("!init")
@RequestMapping("/api/admin/models")
@Tag(name = "Administration", description = "ADMIN-only model evaluation and registry inspection.")
public class ModelInfoController {

    private final ModelInfoService service;

    public ModelInfoController(ModelInfoService service) {
        this.service = service;
    }

    @GetMapping("/current")
    @Operation(
            operationId = "getCurrentModelInfo",
            summary = "Read active model metadata and runtime version consistency",
            description = "Returns the active PostgreSQL model version, registered versions, optional expected deployment version, and live ML engine status.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Model information retrieved"),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role required", content = @Content)
    })
    public ResponseEntity<ModelInfoResponse> getCurrentModelInfo() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(service.getCurrentModelInfo());
    }
}
