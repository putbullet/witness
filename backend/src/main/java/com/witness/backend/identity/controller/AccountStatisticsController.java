package com.witness.backend.identity.controller;

import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("!init")
@RequestMapping("/api/admin/statistics/accounts")
public class AccountStatisticsController {
    private static final String PERIOD = "All time";
    private static final String FILE_NAME = "witness-account-statistics.csv";
    private final UserRepository users;

    public AccountStatisticsController(UserRepository users) {
        this.users = users;
    }

    @GetMapping
    @Operation(summary = "Read aggregate counts for all current managed USER accounts")
    @ApiResponse(responseCode = "200", description = "All-time account counts and export snapshot")
    @ApiResponse(responseCode = "401", description = "Session required", content = @Content)
    @ApiResponse(responseCode = "403", description = "ADMIN role required", content = @Content)
    public ResponseEntity<AccountStatistics> statistics() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(snapshot());
    }

    @GetMapping(value = "/export.csv", produces = "text/csv")
    @Operation(summary = "Export aggregate USER account counts")
    @ApiResponse(responseCode = "200", description = "CSV file containing the period, generation time and counts")
    @ApiResponse(responseCode = "401", description = "Session required", content = @Content)
    @ApiResponse(responseCode = "403", description = "ADMIN role required", content = @Content)
    @ApiResponse(responseCode = "409", description = "Dashboard snapshot no longer matches", content = @Content)
    public ResponseEntity<byte[]> export(@RequestParam(required = false) String snapshot) {
        AccountStatistics counts = snapshot();
        if (snapshot != null && !snapshot.equals(counts.snapshot())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).cacheControl(CacheControl.noStore()).build();
        }

        // The period is a fixed label. The other cells contain only an Instant and counts.
        String csv = "period,generated_at_utc,total_users,active_users,inactive_users\r\n"
                + "\"" + PERIOD + "\"," + Instant.now() + ","
                + counts.total() + "," + counts.active() + "," + counts.inactive() + "\r\n";
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(FILE_NAME).build().toString())
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(csv.getBytes(StandardCharsets.UTF_8));
    }

    private AccountStatistics snapshot() {
        var counts = users.countAccountsByRole(UserRole.USER);
        long total = counts.getTotal();
        long active = counts.getActive();
        return new AccountStatistics(PERIOD, total, active, total - active, total + "-" + active);
    }

    public record AccountStatistics(String period, long total, long active, long inactive, String snapshot) {}
}
