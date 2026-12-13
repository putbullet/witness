package com.witness.backend.capture.controller;

import com.witness.backend.capture.dto.CaptureResponse;
import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.service.CaptureService;
import com.witness.backend.identity.AuthenticatedUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.CacheControl;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/** HTTP endpoints for importing and retrieving capture metadata. */
@RestController
@Profile("!init")
@RequestMapping("/api/captures")
@Tag(name = "Captures", description = "USER-owned PCAP/PCAPNG imports, metadata and packet previews.")
public class CaptureController {

    private final CaptureService captureService;

    public CaptureController(CaptureService captureService) {
        this.captureService = captureService;
    }

    /** Imports a PCAP or PCAPNG file for the authenticated USER. */
    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "Import a capture", description = "Stores a capture and queues structural validation.")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Capture stored; validation pending"),
            @ApiResponse(responseCode = "400", description = "Missing, empty or unsupported file",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role and CSRF required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "413", description = "Upload exceeds configured limit",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "500", description = "Storage or persistence failure",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class)))
    })
    public ResponseEntity<CaptureResponse> importCapture(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user,
            @RequestPart("file") MultipartFile file) {
        CaptureResponse capture = captureService.importCapture(user, file);
        return ResponseEntity.created(URI.create("/api/captures/" + capture.id()))
                .body(capture);
    }

    /** Lists the authenticated USER's non-deleted captures. */
    @GetMapping
    @Operation(summary = "List my captures")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Non-deleted owned captures"),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class)))
    })
    public ResponseEntity<List<CaptureResponse>> listCaptures(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        return ResponseEntity.ok(captureService.listCaptures(user));
    }

    /** Returns metadata for a capture owned by the authenticated USER. */
    @GetMapping("/{id}")
    @Operation(summary = "Get capture metadata")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Owned capture metadata"),
            @ApiResponse(responseCode = "400", description = "Malformed capture ID",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "404", description = "Capture missing, deleted or owned by another user",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class)))
    })
    public ResponseEntity<CaptureResponse> getCapture(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user,
            @Parameter(description = "Capture UUID") @PathVariable UUID id) {
        return ResponseEntity.ok(captureService.getCapture(user, id));
    }

    /** Returns a bounded packet preview and statistics for a validated owned capture. */
    @GetMapping("/{id}/preview")
    @Operation(summary = "Preview capture packets", description = "Returns bounded packet rows and whole-capture statistics for an AVAILABLE capture.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Preview and statistics"),
            @ApiResponse(responseCode = "400", description = "Malformed capture ID",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "404", description = "Capture missing, deleted or owned by another user",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "409", description = "Capture is not AVAILABLE",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class))),
            @ApiResponse(responseCode = "503", description = "Preview engine unavailable",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.capture.dto.CaptureErrorResponse.class)))
    })
    public ResponseEntity<CapturePreviewResponse> getPreview(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user,
            @Parameter(description = "Capture UUID") @PathVariable UUID id) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(captureService.getPreview(user, id));
    }
}
