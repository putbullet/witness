package com.witness.backend.analysis.controller;

import com.witness.backend.analysis.dto.AnalysisErrorResponse;
import com.witness.backend.analysis.service.AnalysisResultsReader;
import com.witness.backend.analysis.service.AnalysisSubmissionException;
import org.springframework.context.annotation.Profile;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.server.ResponseStatusException;

/** Maps analysis failures to safe API responses. */
@RestControllerAdvice(basePackageClasses = AnalysisController.class)
@Profile("!init")
public class AnalysisExceptionHandler {
    @ExceptionHandler(AnalysisSubmissionException.class)
    public ResponseEntity<AnalysisErrorResponse> submissionFailure(AnalysisSubmissionException failure) {
        HttpStatus status = switch (failure.getCode()) {
            case INVALID_CAPTURE_ID -> HttpStatus.BAD_REQUEST;
            case ACCOUNT_INACTIVE -> HttpStatus.FORBIDDEN;
            case CAPTURE_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case CAPTURE_NOT_AVAILABLE, DUPLICATE_ANALYSIS -> HttpStatus.CONFLICT;
            case QUEUE_FULL -> HttpStatus.TOO_MANY_REQUESTS;
            case MODEL_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
        };
        String message = switch (failure.getCode()) {
            case INVALID_CAPTURE_ID -> "A valid capture identifier is required.";
            case ACCOUNT_INACTIVE -> "This account cannot submit analyses.";
            case CAPTURE_NOT_FOUND -> "The requested capture was not found.";
            case CAPTURE_NOT_AVAILABLE -> "This capture is not available for analysis.";
            case DUPLICATE_ANALYSIS -> "An analysis is already open for this capture.";
            case QUEUE_FULL -> "The analysis queue is full. Please try again later.";
            case MODEL_UNAVAILABLE -> "No validated model is available right now.";
        };
        return ResponseEntity.status(status).body(new AnalysisErrorResponse(failure.getCode().name(), message));
    }

    @ExceptionHandler(AnalysisResultsReader.Failure.class)
    public ResponseEntity<AnalysisErrorResponse> resultsFailure(AnalysisResultsReader.Failure failure) {
        HttpStatus status = switch (failure.code()) {
            case ACCOUNT_INACTIVE -> HttpStatus.FORBIDDEN;
            case ANALYSIS_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case RESULTS_NOT_READY -> HttpStatus.CONFLICT;
            case EXPORT_LIMIT_EXCEEDED -> HttpStatus.PAYLOAD_TOO_LARGE;
            case INVALID_RESULTS_PAGE, INVALID_RESULTS_FILTER -> HttpStatus.BAD_REQUEST;
        };
        String message = switch (failure.code()) {
            case ACCOUNT_INACTIVE -> "This account cannot view analysis results.";
            case ANALYSIS_NOT_FOUND -> "No analysis results were found.";
            case RESULTS_NOT_READY -> "Results are unavailable for this analysis.";
            case EXPORT_LIMIT_EXCEEDED -> "Too many results to export. Apply a narrower filter.";
            case INVALID_RESULTS_PAGE -> "The requested results page is invalid.";
            case INVALID_RESULTS_FILTER -> "The requested results filter is invalid.";
        };
        return ResponseEntity.status(status).body(new AnalysisErrorResponse(failure.code().name(), message));
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class,
            MethodArgumentTypeMismatchException.class, HandlerMethodValidationException.class})
    public ResponseEntity<AnalysisErrorResponse> invalidRequest() {
        return ResponseEntity.badRequest().body(new AnalysisErrorResponse(
                "INVALID_ANALYSIS_REQUEST", "The analysis request is invalid."));
    }

    @ExceptionHandler(AnalysisController.InvalidSearch.class)
    public ResponseEntity<AnalysisErrorResponse> invalidSearch() {
        return ResponseEntity.badRequest().body(new AnalysisErrorResponse(
                "INVALID_SEARCH", "Use a search term of up to 128 characters."));
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<AnalysisErrorResponse> inaccessibleCapture(ResponseStatusException failure) {
        if (failure.getStatusCode().value() == 404) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(new AnalysisErrorResponse(
                    "CAPTURE_NOT_FOUND", "The requested capture was not found."));
        }
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(new AnalysisErrorResponse(
                "ANALYSIS_UNAVAILABLE", "The analysis could not be submitted."));
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<AnalysisErrorResponse> persistenceFailure() {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(new AnalysisErrorResponse(
                "ANALYSIS_UNAVAILABLE", "The analysis request could not be completed."));
    }
}
