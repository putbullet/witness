package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CaptureResponse;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.capture.storage.CaptureStorage;
import com.witness.backend.capture.storage.StoredCaptureFile;
import com.witness.backend.identity.AuthenticatedUser;
import java.io.IOException;
import java.io.PushbackInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

/** Stores an inspected capture and compensates filesystem writes if persistence fails. */
@Service
@Profile("!init")
public class CaptureImportService {
    private static final Logger LOGGER = LoggerFactory.getLogger(CaptureImportService.class);
    private static final int SIGNATURE_LENGTH = 4;

    private final CaptureRepository captureRepository;
    private final CaptureStorage captureStorage;
    private final CaptureFileInspector inspector;
    private final TransactionTemplate transactionTemplate;

    public CaptureImportService(CaptureRepository captureRepository, CaptureStorage captureStorage,
            CaptureFileInspector inspector, PlatformTransactionManager transactionManager) {
        this.captureRepository = captureRepository;
        this.captureStorage = captureStorage;
        this.inspector = inspector;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.transactionTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** Imports one non-empty PCAP or PCAPNG file for the authenticated account. */
    public CaptureResponse importCapture(AuthenticatedUser user, MultipartFile file) {
        if (file == null) {
            throw new CaptureImportException(CaptureImportException.Code.FILE_REQUIRED);
        }
        String originalFilename = inspector.safeOriginalFilename(file.getOriginalFilename());

        StoredCaptureFile storedFile = null;
        CaptureFileInspector.InspectedFile inspected;
        try (PushbackInputStream input = new PushbackInputStream(file.getInputStream(), SIGNATURE_LENGTH)) {
            inspected = inspector.inspect(originalFilename, input);
            storedFile = captureStorage.store(input, inspected.format());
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
                        inspected.filename(),
                        inspected.format(),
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

    private void cleanupAfterImportFailure(StoredCaptureFile storedFile, Exception failure) {
        try {
            captureStorage.delete(storedFile);
        } catch (IOException | RuntimeException cleanupFailure) {
            failure.addSuppressed(cleanupFailure);
            LOGGER.error("Capture cleanup failed after import failure.");
        }
    }

}
