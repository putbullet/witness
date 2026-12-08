package com.witness.backend.capture.dto;

import java.util.List;
import java.util.Map;

/** Packet-oriented preview and whole-capture statistics returned for a validated capture. */
public record CapturePreviewResponse(
        Summary summary,
        List<String> columns,
        List<PacketRow> rows) {

    public record Summary(
            long totalObservations,
            int totalColumns,
            long missingValues,
            long totalCapturedBytes,
            Map<String, Long> protocolDistribution,
            NumericStatistics packetLength) {
    }

    public record NumericStatistics(
            Long minimum,
            Long maximum,
            Double mean,
            Double standardDeviation) {
    }

    public record PacketRow(
            long packetNumber,
            String timestamp,
            String sourceIp,
            String destinationIp,
            String protocol,
            long length) {
    }
}
