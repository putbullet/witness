package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.model.Capture;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Calls the internal engine with server-owned capture metadata, never a user path. */
@Component
@Profile("!init")
public class CapturePreviewClient {

    private final RestClient restClient;

    public CapturePreviewClient(
            RestClient.Builder builder,
            @Value("${witness.engine.base-url:http://localhost:8000}") String engineBaseUrl) {
        this.restClient = builder.baseUrl(engineBaseUrl).build();
    }

    public CapturePreviewResponse preview(Capture capture) {
        try {
            CapturePreviewResponse response = restClient.get()
                    .uri("/internal/captures/{key}/preview?expected_size_bytes={size}",
                            capture.getStorageKey(), capture.getSizeBytes())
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
}
