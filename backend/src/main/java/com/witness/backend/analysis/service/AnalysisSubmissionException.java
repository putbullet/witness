package com.witness.backend.analysis.service;

/** Expected submission failure with a safe, stable API code. */
public final class AnalysisSubmissionException extends RuntimeException {
    public enum Code {
        INVALID_CAPTURE_ID,
        ACCOUNT_INACTIVE,
        CAPTURE_NOT_FOUND,
        CAPTURE_NOT_AVAILABLE,
        DUPLICATE_ANALYSIS,
        QUEUE_FULL,
        MODEL_UNAVAILABLE
    }

    private final Code code;

    public AnalysisSubmissionException(Code code) {
        super(code.name());
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
