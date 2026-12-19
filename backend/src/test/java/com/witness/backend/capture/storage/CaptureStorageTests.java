package com.witness.backend.capture.storage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.service.CaptureImportException;
import com.witness.backend.capture.service.CaptureImportException.Code;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.util.unit.DataSize;

class CaptureStorageTests {

    @TempDir
    Path storageRoot;

    @Test
    void writesStreamAndCalculatesActualSizeAndSha256() throws Exception {
        byte[] content = {
            (byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4, 1, 2, 3, 4, 5
        };
        CaptureStorage storage = new CaptureStorage(storageRoot.toString(), DataSize.ofBytes(64));

        StoredCaptureFile stored = storage.store(new ByteArrayInputStream(content), CaptureFormat.PCAP);

        assertEquals(content.length, stored.sizeBytes());
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content)), stored.sha256());
        assertArrayEquals(content, Files.readAllBytes(storageRoot.resolve(stored.storageKey())));
        assertEquals(1, fileCount());
    }

    @Test
    void removesTemporaryFileWhenTheStreamExceedsConfiguredLimit() throws Exception {
        CaptureStorage storage = new CaptureStorage(storageRoot.toString(), DataSize.ofBytes(4));

        CaptureImportException exception = assertThrows(CaptureImportException.class,
                () -> storage.store(new ByteArrayInputStream(new byte[5]), CaptureFormat.PCAP));

        assertEquals(Code.FILE_TOO_LARGE, exception.getCode());
        assertEquals(0, fileCount());
    }

    @Test
    void removesTemporaryFileWhenTheIncomingStreamFails() throws Exception {
        CaptureStorage storage = new CaptureStorage(storageRoot.toString(), DataSize.ofBytes(64));
        InputStream failingStream = new InputStream() {
            private boolean returnedHeader;

            @Override
            public int read() throws IOException {
                throw new IOException("synthetic source failure");
            }

            @Override
            public int read(byte[] target, int offset, int length) throws IOException {
                if (!returnedHeader) {
                    byte[] header = {1, 2, 3, 4};
                    System.arraycopy(header, 0, target, offset, header.length);
                    returnedHeader = true;
                    return header.length;
                }
                throw new IOException("synthetic source failure");
            }
        };

        CaptureImportException exception = assertThrows(CaptureImportException.class,
                () -> storage.store(failingStream, CaptureFormat.PCAP));

        assertEquals(Code.STORAGE_FAILURE, exception.getCode());
        assertEquals(0, fileCount());
    }

    @Test
    void removesTemporaryFileWhenTheIncomingStreamFailsUnchecked() throws Exception {
        CaptureStorage storage = new CaptureStorage(storageRoot.toString(), DataSize.ofBytes(64));
        InputStream failingStream = new InputStream() {
            @Override
            public int read() {
                throw new IllegalStateException("synthetic source failure");
            }
        };

        assertThrows(IllegalStateException.class,
                () -> storage.store(failingStream, CaptureFormat.PCAP));
        assertEquals(0, fileCount());
    }

    @Test
    void reportsStorageRootFailureWithoutRemovingExistingFile() throws Exception {
        Path storageRootFile = storageRoot.resolve("existing-root-file");
        byte[] existingContent = {9, 8, 7};
        Files.write(storageRootFile, existingContent);
        CaptureStorage storage = new CaptureStorage(storageRootFile.toString(), DataSize.ofBytes(64));

        CaptureImportException exception = assertThrows(CaptureImportException.class,
                () -> storage.store(new ByteArrayInputStream(new byte[] {1, 2, 3, 4}), CaptureFormat.PCAP));

        assertEquals(Code.STORAGE_FAILURE, exception.getCode());
        assertArrayEquals(existingContent, Files.readAllBytes(storageRootFile));
    }

    private long fileCount() throws IOException {
        try (var files = Files.list(storageRoot)) {
            return files.count();
        }
    }
}
