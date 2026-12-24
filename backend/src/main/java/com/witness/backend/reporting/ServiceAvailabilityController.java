package com.witness.backend.reporting;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("!init")
@RequestMapping("/api/admin/services")
@Tag(name = "Administration", description = "ADMIN-only monitoring.")
public class ServiceAvailabilityController {
    private final ServiceAvailabilityService availability;

    public ServiceAvailabilityController(ServiceAvailabilityService availability) {
        this.availability = availability;
    }

    @GetMapping("/health")
    @Operation(summary = "Read application and engine availability",
            description = "Returns only allowlisted states, reasons and check times. Results may be cached for 10 seconds.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Latest service checks"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "ADMIN role required")
    })
    public ServiceAvailabilityResponse health() {
        return availability.snapshot();
    }
}
