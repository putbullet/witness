package com.witness.backend.capture.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;
import java.util.Map;

/** Packet-oriented preview and whole-capture statistics returned for a validated capture. */
@Schema(description = "Packet preview with at most 50 rows and whole-capture statistics.",
        requiredProperties = {"summary", "columns", "rows"})
public record CapturePreviewResponse(
        Summary summary,
        List<String> columns,
        List<PacketRow> rows) {

    @Schema(requiredProperties = {"totalObservations", "totalColumns", "missingValues",
            "totalCapturedBytes", "protocolDistribution", "packetLength"})
    public record Summary(
            long totalObservations,
            int totalColumns,
            long missingValues,
            long totalCapturedBytes,
            Map<String, Long> protocolDistribution,
            NumericStatistics packetLength) {
    }

    @Schema(requiredProperties = {"minimum", "maximum", "mean", "standardDeviation"})
    public record NumericStatistics(
            @Schema(nullable = true) Long minimum,
            @Schema(nullable = true) Long maximum,
            @Schema(nullable = true) Double mean,
            @Schema(nullable = true) Double standardDeviation) {
    }

    @Schema(requiredProperties = {"packetNumber", "timestamp", "sourceIp",
            "destinationIp", "protocol", "length"})
    public record PacketRow(
            long packetNumber,
            @Schema(nullable = true) String timestamp,
            @Schema(nullable = true) String sourceIp,
            @Schema(nullable = true) String destinationIp,
            @Schema(nullable = true) String protocol,
            long length) {
    }
}
