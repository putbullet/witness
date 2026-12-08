package com.witness.backend.capture.controller;

import com.witness.backend.capture.dto.CaptureErrorResponse;
import com.witness.backend.capture.service.CaptureImportException;
import com.witness.backend.capture.service.CaptureImportException.Code;
import com.witness.backend.capture.service.CapturePreviewException;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;

/** Maps expected capture request failures to safe, consistent JSON responses. */
@RestControllerAdvice(basePackageClasses = CaptureController.class)
@Profile("!init")
public class CaptureExceptionHandler {

    @ExceptionHandler(CaptureImportException.class)
    public ResponseEntity<CaptureErrorResponse> captureFailure(CaptureImportException exception) {
        return response(exception.getCode());
    }

    @ExceptionHandler(CapturePreviewException.class)
    public ResponseEntity<CaptureErrorResponse> previewFailure(CapturePreviewException exception) {
        boolean notReady = exception.getCode() == CapturePreviewException.Code.CAPTURE_NOT_READY;
        HttpStatus status = notReady ? HttpStatus.CONFLICT : HttpStatus.SERVICE_UNAVAILABLE;
        String message = notReady
                ? "This capture is not available for preview."
                : "A preview cannot be generated for this capture right now.";
        return ResponseEntity.status(status).body(
                new CaptureErrorResponse(exception.getCode().name(), message));
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<CaptureErrorResponse> uploadTooLarge() {
        return response(Code.FILE_TOO_LARGE);
    }

    @ExceptionHandler(MissingServletRequestPartException.class)
    public ResponseEntity<CaptureErrorResponse> filePartMissing() {
        return response(Code.FILE_REQUIRED);
    }

    @ExceptionHandler(MultipartException.class)
    public ResponseEntity<CaptureErrorResponse> invalidMultipart(MultipartException exception) {
        if (hasCause(exception, MaxUploadSizeExceededException.class)) {
            return response(Code.FILE_TOO_LARGE);
        }
        return ResponseEntity.badRequest().body(new CaptureErrorResponse(
                "INVALID_MULTIPART_REQUEST", "The multipart request is invalid."));
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<CaptureErrorResponse> invalidCaptureId() {
        return ResponseEntity.badRequest().body(new CaptureErrorResponse(
                "INVALID_CAPTURE_ID", "The capture identifier is invalid."));
    }

    private static ResponseEntity<CaptureErrorResponse> response(Code code) {
        HttpStatus status = switch (code) {
            case FILE_REQUIRED, EMPTY_FILE, INVALID_FILENAME, UNSUPPORTED_FORMAT -> HttpStatus.BAD_REQUEST;
            case FILE_TOO_LARGE -> HttpStatus.valueOf(413);
            case CAPTURE_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case STORAGE_FAILURE, PERSISTENCE_FAILURE -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
        String message = switch (code) {
            case FILE_REQUIRED -> "A capture file is required.";
            case EMPTY_FILE -> "The capture file is empty.";
            case INVALID_FILENAME -> "The capture filename is invalid.";
            case UNSUPPORTED_FORMAT -> "Only PCAP and PCAPNG files with matching signatures are supported.";
            case FILE_TOO_LARGE -> "The capture exceeds the configured upload limit.";
            case CAPTURE_NOT_FOUND -> "The requested capture was not found.";
            case STORAGE_FAILURE -> "The capture could not be stored.";
            case PERSISTENCE_FAILURE -> "Capture metadata could not be saved.";
        };
        return ResponseEntity.status(status).body(new CaptureErrorResponse(code.name(), message));
    }

    private static boolean hasCause(Throwable failure, Class<? extends Throwable> expectedType) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (expectedType.isInstance(cause)) {
                return true;
            }
        }
        return false;
    }
}
