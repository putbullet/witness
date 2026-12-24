package com.witness.backend.identity.controller;

import com.witness.backend.identity.dto.UserCreationErrorResponse;
import com.witness.backend.identity.service.UserAlreadyExistsException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.context.annotation.Profile;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.validation.FieldError;
import com.witness.backend.identity.service.UserNotFoundException;

/** Returns safe, field-level errors for account updates and creation. */
@RestControllerAdvice(basePackageClasses = {UserManagementController.class, AuthController.class})
@Profile("!init")
public class UserCreationExceptionHandler {

    private static final String DUPLICATE_EMAIL_MESSAGE =
            "This email address is already in use.";

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<UserCreationErrorResponse> validationFailed(
            MethodArgumentNotValidException exception) {
        Map<String, String> fieldErrors = exception.getBindingResult()
                .getFieldErrors()
                .stream()
                .collect(Collectors.toMap(
                        FieldError::getField,
                        error -> error.getDefaultMessage() == null
                                ? "Invalid value."
                                : error.getDefaultMessage(),
                        (first, ignored) -> first,
                        LinkedHashMap::new
                ));

        return ResponseEntity.badRequest().body(new UserCreationErrorResponse(
                "Please check the submitted information.", fieldErrors));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<UserCreationErrorResponse> requestBodyUnreadable() {
        return ResponseEntity.badRequest().body(new UserCreationErrorResponse(
                "The request body is invalid.", Map.of()));
    }

    @ExceptionHandler(UserAlreadyExistsException.class)
    public ResponseEntity<UserCreationErrorResponse> emailAlreadyUsed() {
        return duplicateEmailResponse();
    }

    /** Handles a concurrent insert rejected by the database unique index. */
    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<UserCreationErrorResponse> concurrentEmailAlreadyUsed() {
        return duplicateEmailResponse();
    }

    @ExceptionHandler(com.witness.backend.identity.service.UserManagementService.AccountInUseException.class)
    public ResponseEntity<UserCreationErrorResponse> retainedRecords() {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(new UserCreationErrorResponse(
                "This account has retained security records. Deactivate it instead to preserve its history.",
                Map.of()));
    }

    @ExceptionHandler(UserNotFoundException.class)
    public ResponseEntity<UserCreationErrorResponse> userNotFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(
                new UserCreationErrorResponse(
                        "The requested user account was not found.",
                        Map.of()));
    }

    private ResponseEntity<UserCreationErrorResponse> duplicateEmailResponse() {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(
                new UserCreationErrorResponse(
                        DUPLICATE_EMAIL_MESSAGE, Map.of()));
    }
}
