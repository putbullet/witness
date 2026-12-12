package com.witness.backend.shared.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Writes safe JSON security errors for capture routes without changing other API responses. */
public final class CaptureSecurityErrorWriter {

    private CaptureSecurityErrorWriter() {
    }

    public static void writeIfCaptureRequest(
            HttpServletRequest request,
            HttpServletResponse response,
            String code,
            String message) throws IOException {
        String requestPath = request.getRequestURI().substring(request.getContextPath().length());
        if (!requestPath.equals("/api/captures") && !requestPath.startsWith("/api/captures/")) {
            return;
        }

        write(response, code, message);
    }

    public static void writeIfAnalysisRequest(
            HttpServletRequest request, HttpServletResponse response, String code, String message) throws IOException {
        String requestPath = request.getRequestURI().substring(request.getContextPath().length());
        if (!requestPath.equals("/api/analyses") && !requestPath.startsWith("/api/analyses/")) {
            return;
        }
        write(response, code, message);
    }

    private static void write(HttpServletResponse response, String code, String message) throws IOException {
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}");
    }
}
