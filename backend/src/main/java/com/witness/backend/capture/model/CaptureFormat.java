package com.witness.backend.capture.model;

/**
 * Identifies the supported packet-capture file formats.
 *
 * <p>These values are persisted by name and match the database constraint on
 * {@code captures.file_format}.
 */
public enum CaptureFormat {

    /** The classic packet-capture format. */
    PCAP,

    /** The next-generation packet-capture format. */
    PCAPNG
}
