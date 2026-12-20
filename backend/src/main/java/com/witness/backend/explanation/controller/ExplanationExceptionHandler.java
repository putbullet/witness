package com.witness.backend.explanation.controller;

import com.witness.backend.explanation.service.ExplanationFailure;
import java.util.Map;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(basePackageClasses = ExplanationController.class)
@Profile("!init")
public class ExplanationExceptionHandler {
    @ExceptionHandler(ExplanationFailure.class)
    public ResponseEntity<Map<String, String>> failure(ExplanationFailure failure) {
        var code = failure.code();
        return ResponseEntity.status(code.status).cacheControl(CacheControl.noStore())
                .body(Map.of("code", code.name(), "message", code.message));
    }
    @ExceptionHandler({HttpMediaTypeNotSupportedException.class,
            org.springframework.web.bind.MissingServletRequestParameterException.class})
    public ResponseEntity<Map<String, String>> invalid() {
        return failure(new ExplanationFailure(ExplanationFailure.Code.INVALID_EXPLANATION_REQUEST));
    }
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> unavailable() {
        return failure(new ExplanationFailure(ExplanationFailure.Code.ENGINE_UNAVAILABLE));
    }
}
