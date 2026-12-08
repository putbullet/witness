package com.witness.backend.capture.service;

/** Describes a safe, expected failure while importing or retrieving a capture. */
public final class CaptureImportException extends RuntimeException {

    public enum Code {
        FILE_REQUIRED,
        EMPTY_FILE,
        INVALID_FILENAME,
        UNSUPPORTED_FORMAT,
        FILE_TOO_LARGE,
        CAPTURE_NOT_FOUND,
        STORAGE_FAILURE,
        PERSISTENCE_FAILURE
    }

    private final Code code;

    public CaptureImportException(Code code) {
        this(code, null);
    }

    public CaptureImportException(Code code, Throwable cause) {
        super(code.name(), cause);
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
