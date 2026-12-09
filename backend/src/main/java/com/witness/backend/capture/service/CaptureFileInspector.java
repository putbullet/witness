package com.witness.backend.capture.service;

import com.witness.backend.capture.model.CaptureFormat;
import java.io.IOException;
import java.io.PushbackInputStream;
import java.util.Arrays;
import java.util.Locale;
import org.springframework.stereotype.Component;

/** Checks the filename and leading signature without parsing the full capture. */
@Component
public class CaptureFileInspector {
    private static final int SIGNATURE_LENGTH = 4;
    private static final byte[] PCAPNG_SIGNATURE = {0x0a, 0x0d, 0x0d, 0x0a};
    private static final byte[][] PCAP_SIGNATURES = {
        {(byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4},
        {(byte) 0xd4, (byte) 0xc3, (byte) 0xb2, (byte) 0xa1},
        {(byte) 0xa1, (byte) 0xb2, 0x3c, 0x4d},
        {0x4d, 0x3c, (byte) 0xb2, (byte) 0xa1}
    };

    /** Inspects the header and restores it so storage receives every byte. */
    InspectedFile inspect(String filename, PushbackInputStream input) throws IOException {
        CaptureFormat filenameFormat = formatFromFilename(filename);
        byte[] signature = input.readNBytes(SIGNATURE_LENGTH);
        if (signature.length == 0) {
            throw new CaptureImportException(CaptureImportException.Code.EMPTY_FILE);
        }
        CaptureFormat contentFormat = formatFromSignature(signature);
        if (signature.length != SIGNATURE_LENGTH || contentFormat != filenameFormat) {
            throw new CaptureImportException(CaptureImportException.Code.UNSUPPORTED_FORMAT);
        }
        input.unread(signature);
        return new InspectedFile(filename, contentFormat);
    }

    record InspectedFile(String filename, CaptureFormat format) {
    }

    String safeOriginalFilename(String clientFilename) {
        if (clientFilename == null || clientFilename.isBlank()) {
            throw new CaptureImportException(CaptureImportException.Code.INVALID_FILENAME);
        }

        String normalizedSeparators = clientFilename.replace('\\', '/');
        String basename = normalizedSeparators.substring(normalizedSeparators.lastIndexOf('/') + 1);
        StringBuilder safeName = new StringBuilder();
        basename.codePoints().forEach(codePoint -> safeName.appendCodePoint(
                Character.isISOControl(codePoint) || Character.getType(codePoint) == Character.FORMAT
                        ? '_' : codePoint));

        String value = safeName.toString().strip();
        int characterCount = value.codePointCount(0, value.length());
        if (value.isBlank() || characterCount > 255) {
            throw new CaptureImportException(CaptureImportException.Code.INVALID_FILENAME);
        }
        return value;
    }

    CaptureFormat formatFromFilename(String filename) {
        String lowerCaseFilename = filename.toLowerCase(Locale.ROOT);
        if (lowerCaseFilename.endsWith(".pcap")) {
            return CaptureFormat.PCAP;
        }
        if (lowerCaseFilename.endsWith(".pcapng")) {
            return CaptureFormat.PCAPNG;
        }
        throw new CaptureImportException(CaptureImportException.Code.UNSUPPORTED_FORMAT);
    }

    CaptureFormat formatFromSignature(byte[] signature) {
        if (Arrays.equals(signature, PCAPNG_SIGNATURE)) {
            return CaptureFormat.PCAPNG;
        }
        for (byte[] pcapSignature : PCAP_SIGNATURES) {
            if (Arrays.equals(signature, pcapSignature)) {
                return CaptureFormat.PCAP;
            }
        }
        return null;
    }
}
