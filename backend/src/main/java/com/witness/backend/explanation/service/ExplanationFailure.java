package com.witness.backend.explanation.service;

public final class ExplanationFailure extends RuntimeException {
    public enum Code {
        INVALID_EXPLANATION_REQUEST(400, "The explanation request is invalid."),
        UNSUPPORTED_EXPLANATION_METHOD(400, "Choose SHAP or LIME."),
        AUTHENTICATION_REQUIRED(401, "Authentication is required."),
        ACCESS_DENIED(403, "Access to this resource is denied."),
        ACCOUNT_INACTIVE(403, "This account cannot request explanations."),
        ANALYSIS_NOT_FOUND(404, "The requested analysis was not found."),
        PREDICTION_NOT_FOUND(404, "The requested observation was not found."),
        RESULTS_NOT_READY(409, "Completed, consistent analysis results are required."),
        STORED_EXPLANATION_INVALID(409, "The saved explanation is incomplete or incompatible."),
        EXPLANATION_STORAGE_UNAVAILABLE(503, "Explanation storage is temporarily unavailable."),
        MODEL_VERSION_MISMATCH(409, "The historical model version does not match."),
        FEATURE_SCHEMA_INCOMPATIBLE(409, "The feature schema or units are incompatible."),
        FEATURES_UNAVAILABLE(409, "Verified historical prediction features are unavailable."),
        EXPLANATION_LIMIT_EXCEEDED(413, "The explanation request exceeds supported limits."),
        EXPLANATION_BUSY(429, "The explanation service is busy. Try again later."),
        ENGINE_INVALID_RESPONSE(502, "The explanation engine returned an invalid response."),
        HISTORICAL_MODEL_UNAVAILABLE(503, "The verified historical model is unavailable."),
        ENGINE_UNAVAILABLE(503, "The explanation engine is unavailable."),
        EXPLANATION_UNAVAILABLE(503, "This explanation is not available yet."),
        EXPLANATION_TIMEOUT(504, "The explanation exceeded its processing deadline.");
        public final int status;
        public final String message;
        Code(int status, String message) { this.status = status; this.message = message; }
    }
    private final Code code;
    public ExplanationFailure(Code code) { super(code.name()); this.code = code; }
    public Code code() { return code; }
}
