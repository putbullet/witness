package com.witness.backend.capture.controller;

import com.witness.backend.capture.dto.CaptureResponse;
import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.service.CaptureService;
import com.witness.backend.identity.AuthenticatedUser;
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
public class CaptureController {

    private final CaptureService captureService;

    public CaptureController(CaptureService captureService) {
        this.captureService = captureService;
    }

    /** Imports a PCAP or PCAPNG file for the authenticated USER. */
    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<CaptureResponse> importCapture(
            @AuthenticationPrincipal AuthenticatedUser user,
            @RequestPart("file") MultipartFile file) {
        CaptureResponse capture = captureService.importCapture(user, file);
        return ResponseEntity.created(URI.create("/api/captures/" + capture.id()))
                .body(capture);
    }

    /** Lists the authenticated USER's non-deleted captures. */
    @GetMapping
    public ResponseEntity<List<CaptureResponse>> listCaptures(
            @AuthenticationPrincipal AuthenticatedUser user) {
        return ResponseEntity.ok(captureService.listCaptures(user));
    }

    /** Returns metadata for a capture owned by the authenticated USER. */
    @GetMapping("/{id}")
    public ResponseEntity<CaptureResponse> getCapture(
            @AuthenticationPrincipal AuthenticatedUser user,
            @PathVariable UUID id) {
        return ResponseEntity.ok(captureService.getCapture(user, id));
    }

    /** Returns a bounded packet preview and statistics for a validated owned capture. */
    @GetMapping("/{id}/preview")
    public ResponseEntity<CapturePreviewResponse> getPreview(
            @AuthenticationPrincipal AuthenticatedUser user,
            @PathVariable UUID id) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(captureService.getPreview(user, id));
    }
}
