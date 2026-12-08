package com.witness.backend.capture.service;

/** Describes a safe failure while producing a validated capture preview. */
public final class CapturePreviewException extends RuntimeException {

    public enum Code {
        CAPTURE_NOT_READY,
        PREVIEW_UNAVAILABLE
    }

    private final Code code;

    public CapturePreviewException(Code code) {
        super(code.name());
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
