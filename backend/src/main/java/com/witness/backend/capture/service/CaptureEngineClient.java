package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.dto.CaptureValidationResponse;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Authenticated backend-to-engine client for validation and packet preview. */
@Component
@Profile("!init")
public class CaptureEngineClient {

    private final RestClient restClient;
    private final String internalToken;

    public CaptureEngineClient(
            @Value("${witness.engine.base-url:http://localhost:8000}") String engineBaseUrl,
            @Value("${witness.engine.internal-token:}") String internalToken) {
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(5));
        requestFactory.setReadTimeout(Duration.ofMinutes(20));
        this.restClient = RestClient.builder()
                .baseUrl(engineBaseUrl)
                .requestFactory(requestFactory)
                .build();
        this.internalToken = internalToken;
    }

    public CapturePreviewResponse preview(CaptureEngineRequest capture) {
        try {
            CapturePreviewResponse response = restClient.get()
                    .uri("/internal/captures/{key}/preview?expected_size_bytes={size}",
                            capture.storageKey(), capture.sizeBytes())
                    .headers(this::addInternalAuthentication)
                    .retrieve()
                    .body(CapturePreviewResponse.class);
            if (response == null || response.summary() == null
                    || response.columns() == null || response.rows() == null) {
                throw new CapturePreviewException(CapturePreviewException.Code.PREVIEW_UNAVAILABLE);
            }
            return response;
        } catch (RestClientException exception) {
            throw new CapturePreviewException(CapturePreviewException.Code.PREVIEW_UNAVAILABLE);
        }
    }

    public CaptureValidationResponse validate(CaptureEngineRequest capture) {
        if (internalToken.isBlank()) {
            return new CaptureValidationResponse(
                    false, null, null, "ENGINE_AUTHENTICATION_FAILED", false);
        }
        try {
            CaptureValidationResponse response = restClient.post()
                    .uri("/internal/captures/{key}/validate?expected_size_bytes={size}&expected_sha256={sha256}",
                            capture.storageKey(), capture.sizeBytes(), capture.sha256())
                    .headers(this::addInternalAuthentication)
                    .retrieve()
                    .body(CaptureValidationResponse.class);
            if (!isWellFormedValidationResponse(response)) {
                return CaptureValidationResponse.infrastructureFailure("ENGINE_INVALID_RESPONSE");
            }
            return response;
        } catch (HttpClientErrorException.Unauthorized | HttpClientErrorException.Forbidden exception) {
            return new CaptureValidationResponse(
                    false, null, null, "ENGINE_AUTHENTICATION_FAILED", false);
        } catch (RestClientException exception) {
            return CaptureValidationResponse.infrastructureFailure("ENGINE_UNAVAILABLE");
        }
    }

    private void addInternalAuthentication(HttpHeaders headers) {
        if (!internalToken.isBlank()) {
            headers.setBearerAuth(internalToken);
        }
    }

    private static boolean isWellFormedValidationResponse(CaptureValidationResponse response) {
        if (response == null) {
            return false;
        }
        if (response.valid()) {
            return response.parserVersion() != null
                    && !response.parserVersion().isBlank()
                    && response.parserVersion().length() <= 64
                    && response.packetCount() != null
                    && response.packetCount() > 0
                    && response.errorCode() == null
                    && !response.retryable();
        }
        CaptureValidationErrorCode errorCode = CaptureValidationErrorCode.fromEngine(response.errorCode());
        return response.errorCode() != null
                && response.errorCode().equals(errorCode.name())
                && response.retryable() == errorCode.isRetryable()
                && (response.packetCount() == null || response.packetCount() >= 0);
    }
}
