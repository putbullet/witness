package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CaptureResponse;
import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.capture.storage.CaptureStorage;
import com.witness.backend.capture.storage.StoredCaptureFile;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.OwnershipPolicy;
import java.io.IOException;
import java.io.PushbackInputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Coordinates capture import, metadata persistence, listing, and ownership checks. */
@Service
@Profile("!init")
public class CaptureService {

    private static final Logger LOGGER = LoggerFactory.getLogger(CaptureService.class);

    private static final int SIGNATURE_LENGTH = 4;
    private static final byte[] PCAPNG_SIGNATURE = {0x0a, 0x0d, 0x0d, 0x0a};
    private static final byte[][] PCAP_SIGNATURES = {
        {(byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4},
        {(byte) 0xd4, (byte) 0xc3, (byte) 0xb2, (byte) 0xa1},
        {(byte) 0xa1, (byte) 0xb2, 0x3c, 0x4d},
        {0x4d, 0x3c, (byte) 0xb2, (byte) 0xa1}
    };

    private final CaptureRepository captureRepository;
    private final CaptureStorage captureStorage;
    private final CaptureEngineClient captureEngineClient;
    private final TransactionTemplate transactionTemplate;

    public CaptureService(
            CaptureRepository captureRepository,
            CaptureStorage captureStorage,
            CaptureEngineClient captureEngineClient,
            PlatformTransactionManager transactionManager) {
        this.captureRepository = captureRepository;
        this.captureStorage = captureStorage;
        this.captureEngineClient = captureEngineClient;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.transactionTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** Imports one non-empty PCAP or PCAPNG file for the authenticated account. */
    public CaptureResponse importCapture(AuthenticatedUser user, MultipartFile file) {
        if (file == null) {
            throw new CaptureImportException(CaptureImportException.Code.FILE_REQUIRED);
        }

        String originalFilename = safeOriginalFilename(file.getOriginalFilename());
        CaptureFormat filenameFormat = formatFromFilename(originalFilename);

        StoredCaptureFile storedFile = null;
        try (PushbackInputStream input = new PushbackInputStream(file.getInputStream(), SIGNATURE_LENGTH)) {
            byte[] signature = input.readNBytes(SIGNATURE_LENGTH);
            if (signature.length == 0) {
                throw new CaptureImportException(CaptureImportException.Code.EMPTY_FILE);
            }

            CaptureFormat contentFormat = formatFromSignature(signature);
            if (contentFormat == null || signature.length != SIGNATURE_LENGTH || contentFormat != filenameFormat) {
                throw new CaptureImportException(CaptureImportException.Code.UNSUPPORTED_FORMAT);
            }
            input.unread(signature);

            storedFile = captureStorage.store(input, contentFormat);
        } catch (CaptureImportException exception) {
            throw exception;
        } catch (IOException exception) {
            if (storedFile != null) {
                cleanupAfterImportFailure(storedFile, exception);
            }
            throw new CaptureImportException(CaptureImportException.Code.STORAGE_FAILURE, exception);
        } catch (RuntimeException exception) {
            if (storedFile != null) {
                cleanupAfterImportFailure(storedFile, exception);
            }
            throw exception;
        }

        StoredCaptureFile completeFile = storedFile;
        try {
            CaptureResponse response = transactionTemplate.execute(status -> {
                Capture capture = new Capture(
                        user.getId(),
                        originalFilename,
                        filenameFormat,
                        completeFile.storageKey(),
                        completeFile.sizeBytes(),
                        completeFile.sha256());
                return CaptureResponse.from(captureRepository.saveAndFlush(capture));
            });
            if (response == null) {
                throw new IllegalStateException("Capture metadata transaction returned no result");
            }
            return response;
        } catch (RuntimeException failure) {
            cleanupAfterImportFailure(completeFile, failure);
            throw new CaptureImportException(CaptureImportException.Code.PERSISTENCE_FAILURE, failure);
        }
    }

    /** Lists all non-deleted captures owned by the authenticated account. */
    public List<CaptureResponse> listCaptures(AuthenticatedUser user) {
        return captureRepository.findAllByOwnerIdAndDeletedAtIsNullOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(CaptureResponse::from)
                .toList();
    }

    /** Retrieves metadata only after verifying the current user owns the capture. */
    public CaptureResponse getCapture(AuthenticatedUser user, UUID captureId) {
        return CaptureResponse.from(findOwnedCapture(user, captureId));
    }

    /** Produces a bounded packet preview only for captures accepted by validation. */
    public CapturePreviewResponse getPreview(AuthenticatedUser user, UUID captureId) {
        Capture capture = findOwnedCapture(user, captureId);
        if (capture.getStatus() != CaptureStatus.AVAILABLE) {
            throw new CapturePreviewException(CapturePreviewException.Code.CAPTURE_NOT_READY);
        }
        return captureEngineClient.preview(new CaptureEngineRequest(
                capture.getStorageKey(), capture.getSizeBytes(), capture.getSha256()));
    }

    private Capture findOwnedCapture(AuthenticatedUser user, UUID captureId) {
        Capture capture = captureRepository.findById(captureId)
                .orElseThrow(() -> new CaptureImportException(CaptureImportException.Code.CAPTURE_NOT_FOUND));
        try {
            OwnershipPolicy.requireOwner(user, capture.getOwnerId());
        } catch (ResponseStatusException exception) {
            if (exception.getStatusCode().value() == HttpStatus.NOT_FOUND.value()) {
                throw new CaptureImportException(CaptureImportException.Code.CAPTURE_NOT_FOUND);
            }
            throw exception;
        }

        if (capture.getDeletedAt() != null) {
            throw new CaptureImportException(CaptureImportException.Code.CAPTURE_NOT_FOUND);
        }
        return capture;
    }

    private void cleanupAfterImportFailure(StoredCaptureFile storedFile, Exception failure) {
        try {
            captureStorage.delete(storedFile);
        } catch (IOException | RuntimeException cleanupFailure) {
            failure.addSuppressed(cleanupFailure);
            LOGGER.error("Capture cleanup failed after import failure.");
        }
    }

    private static String safeOriginalFilename(String clientFilename) {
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

    private static CaptureFormat formatFromFilename(String filename) {
        String lowerCaseFilename = filename.toLowerCase(Locale.ROOT);
        if (lowerCaseFilename.endsWith(".pcap")) {
            return CaptureFormat.PCAP;
        }
        if (lowerCaseFilename.endsWith(".pcapng")) {
            return CaptureFormat.PCAPNG;
        }
        throw new CaptureImportException(CaptureImportException.Code.UNSUPPORTED_FORMAT);
    }

    private static CaptureFormat formatFromSignature(byte[] signature) {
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
