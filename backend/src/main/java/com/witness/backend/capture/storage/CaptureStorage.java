package com.witness.backend.capture.storage;

import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.service.CaptureImportException;
import com.witness.backend.capture.service.CaptureImportException.Code;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.util.unit.DataSize;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Streams capture content to the configured volume using server-generated keys. */
@Component
@Profile("!init")
public class CaptureStorage {

    private static final int BUFFER_SIZE = 8192;
    private static final Logger LOGGER = LoggerFactory.getLogger(CaptureStorage.class);

    private final Path configuredRoot;
    private final long maxFileSizeBytes;

    public CaptureStorage(
            @Value("${witness.storage.captures-path:/data/captures}") String capturesPath,
            @Value("${witness.upload.max-file-size:50MB}") DataSize maxFileSize) {
        this.configuredRoot = Path.of(capturesPath).toAbsolutePath().normalize();
        this.maxFileSizeBytes = maxFileSize.toBytes();
        if (maxFileSizeBytes <= 0) {
            throw new IllegalArgumentException("witness.upload.max-file-size must be positive");
        }
    }

    /**
     * Writes a bounded stream to a temporary file, calculates its size and digest,
     * then moves it to a unique relative key without replacing an existing file.
     */
    public StoredCaptureFile store(InputStream input, CaptureFormat format) {
        Path temporaryFile = null;
        Path completedFile = null;
        boolean completed = false;

        try {
            Path root = prepareRoot();
            temporaryFile = Files.createTempFile(root, ".capture-", ".part");
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long sizeBytes = 0;

            try (OutputStream output = Files.newOutputStream(
                    temporaryFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                byte[] buffer = new byte[BUFFER_SIZE];
                int read;
                while ((read = input.read(buffer)) != -1) {
                    if (read > maxFileSizeBytes - sizeBytes) {
                        throw new CaptureImportException(Code.FILE_TOO_LARGE);
                    }
                    output.write(buffer, 0, read);
                    digest.update(buffer, 0, read);
                    sizeBytes += read;
                }
            }

            if (sizeBytes == 0) {
                throw new CaptureImportException(Code.EMPTY_FILE);
            }

            String extension = format == CaptureFormat.PCAP ? ".pcap" : ".pcapng";
            String storageKey = UUID.randomUUID() + extension;
            completedFile = resolveKey(root, storageKey);
            // The default move fails if the UUID target already exists; replacement is never requested.
            Files.move(temporaryFile, completedFile);
            completed = true;

            return new StoredCaptureFile(
                    storageKey,
                    sizeBytes,
                    HexFormat.of().formatHex(digest.digest()));
        } catch (RuntimeException exception) {
            cleanup(temporaryFile);
            if (completed) {
                cleanup(completedFile);
            }
            throw exception;
        } catch (IOException | NoSuchAlgorithmException exception) {
            cleanup(temporaryFile);
            if (completed) {
                cleanup(completedFile);
            }
            throw new CaptureImportException(Code.STORAGE_FAILURE, exception);
        }
    }

    /** Removes only the file represented by a successful store result. */
    public void delete(StoredCaptureFile storedFile) throws IOException {
        Path root = prepareRoot();
        Files.deleteIfExists(resolveKey(root, storedFile.storageKey()));
    }

    private Path prepareRoot() throws IOException {
        Files.createDirectories(configuredRoot);
        return configuredRoot.toRealPath();
    }

    private static Path resolveKey(Path root, String storageKey) {
        if (!storageKey.matches("^[0-9a-f-]{36}\\.(pcap|pcapng)$")) {
            throw new CaptureImportException(Code.STORAGE_FAILURE);
        }
        Path resolved = root.resolve(storageKey).normalize();
        if (!resolved.startsWith(root) || Path.of(storageKey).isAbsolute()) {
            throw new CaptureImportException(Code.STORAGE_FAILURE);
        }
        return resolved;
    }

    private static void cleanup(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            LOGGER.error("Capture cleanup failed after an import storage error.");
        }
    }
}
