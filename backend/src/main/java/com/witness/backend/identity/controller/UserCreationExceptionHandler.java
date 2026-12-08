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

/** Returns safe, field-level errors for administrator account creation. */
@RestControllerAdvice(basePackageClasses = UserManagementController.class)
@Profile("!init")
public class UserCreationExceptionHandler {

    private static final String DUPLICATE_EMAIL_MESSAGE =
            "Cette adresse email est déjà utilisée.";

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<UserCreationErrorResponse> validationFailed(
            MethodArgumentNotValidException exception) {
        Map<String, String> fieldErrors = exception.getBindingResult()
                .getFieldErrors()
                .stream()
                .collect(Collectors.toMap(
                        FieldError::getField,
                        error -> error.getDefaultMessage() == null
                                ? "Valeur invalide."
                                : error.getDefaultMessage(),
                        (first, ignored) -> first,
                        LinkedHashMap::new
                ));

        return ResponseEntity.badRequest().body(new UserCreationErrorResponse(
                "Vérifiez les informations saisies.", fieldErrors));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<UserCreationErrorResponse> requestBodyUnreadable() {
        return ResponseEntity.badRequest().body(new UserCreationErrorResponse(
                "Le format des informations est invalide.", Map.of()));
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

    private ResponseEntity<UserCreationErrorResponse> duplicateEmailResponse() {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(
                new UserCreationErrorResponse(
                        DUPLICATE_EMAIL_MESSAGE, Map.of()));
    }
}
