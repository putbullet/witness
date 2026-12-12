package com.witness.backend.analysis.service;

public final class AnalysisEngineException extends RuntimeException {
    public enum Code { AUTHENTICATION, UNAVAILABLE, INVALID_RESPONSE }

    private final Code code;

    public AnalysisEngineException(Code code) {
        super(code.name());
        this.code = code;
    }

    public Code getCode() { return code; }
}
