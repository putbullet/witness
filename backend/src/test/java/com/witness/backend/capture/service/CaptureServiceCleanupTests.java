package com.witness.backend.capture.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.capture.storage.CaptureStorage;
import com.witness.backend.identity.AuthenticatedUser;
import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.util.unit.DataSize;

class CaptureServiceCleanupTests {

    private static final byte[] PCAP_CONTENT = {
        (byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4, 1, 2, 3, 4
    };

    @TempDir
    Path storageRoot;

    @Test
    void removesNewCaptureFileAfterDatabaseSaveFailureAndKeepsExistingFiles() throws Exception {
        Path existingFile = storageRoot.resolve("legacy-capture.pcap");
        Files.write(existingFile, new byte[] {9, 8, 7});
        CaptureRepository repository = repositoryThatFailsOnSave();
        CaptureImportService service = service(repository, transactionManager(false));

        CaptureImportException exception = assertThrows(CaptureImportException.class,
                () -> service.importCapture(user(), upload("new.pcap")));

        assertEquals(CaptureImportException.Code.PERSISTENCE_FAILURE, exception.getCode());
        assertEquals(1, fileCount());
        assertEquals(3, Files.size(existingFile));
    }

    @Test
    void removesNewCaptureFileWhenTransactionCommitFails() throws Exception {
        CaptureRepository repository = repositoryThatReturnsCapture();
        CaptureImportService service = service(repository, transactionManager(true));

        CaptureImportException exception = assertThrows(CaptureImportException.class,
                () -> service.importCapture(user(), upload("new.pcap")));

        assertEquals(CaptureImportException.Code.PERSISTENCE_FAILURE, exception.getCode());
        assertEquals(0, fileCount());
    }

    @Test
    void removesStoredFileBeforePersistenceWhenUploadStreamCloseFails() throws Exception {
        AtomicBoolean saved = new AtomicBoolean();
        CaptureRepository repository = repository((proxy, method, args) -> {
            if (method.getName().equals("saveAndFlush")) {
                saved.set(true);
                return args[0];
            }
            return null;
        });
        CaptureImportService service = service(repository, transactionManager(false));
        MockMultipartFile file = new MockMultipartFile(
                "file", "new.pcap", "application/octet-stream", PCAP_CONTENT) {
            @Override
            public InputStream getInputStream() {
                return new FilterInputStream(new ByteArrayInputStream(PCAP_CONTENT)) {
                    @Override
                    public void close() throws IOException {
                        throw new IOException("synthetic close failure");
                    }
                };
            }
        };

        CaptureImportException exception = assertThrows(CaptureImportException.class,
                () -> service.importCapture(user(), file));

        assertEquals(CaptureImportException.Code.STORAGE_FAILURE, exception.getCode());
        assertFalse(saved.get());
        assertEquals(0, fileCount());
    }

    private CaptureImportService service(
            CaptureRepository repository,
            PlatformTransactionManager transactionManager) {
        CaptureStorage storage = new CaptureStorage(storageRoot.toString(), DataSize.ofBytes(1024));
        return new CaptureImportService(
                repository,
                storage,
                new CaptureFileInspector(),
                transactionManager);
    }

    private static CaptureRepository repositoryThatFailsOnSave() {
        return repository((proxy, method, args) -> {
            if (method.getName().equals("saveAndFlush")) {
                throw new DataIntegrityViolationException("synthetic persistence failure");
            }
            return null;
        });
    }

    private static CaptureRepository repositoryThatReturnsCapture() {
        return repository((proxy, method, args) -> {
            if (method.getName().equals("saveAndFlush")) {
                return args[0];
            }
            return null;
        });
    }

    private static CaptureRepository repository(java.lang.reflect.InvocationHandler handler) {
        return (CaptureRepository) Proxy.newProxyInstance(
                CaptureRepository.class.getClassLoader(),
                new Class<?>[] {CaptureRepository.class},
                (proxy, method, args) -> {
                    if (method.getDeclaringClass() == Object.class) {
                        return switch (method.getName()) {
                            case "toString" -> "CaptureRepository test proxy";
                            case "hashCode" -> System.identityHashCode(proxy);
                            case "equals" -> proxy == args[0];
                            default -> null;
                        };
                    }
                    return handler.invoke(proxy, method, args);
                });
    }

    private static PlatformTransactionManager transactionManager(boolean failAtCommit) {
        return new PlatformTransactionManager() {
            @Override
            public TransactionStatus getTransaction(TransactionDefinition definition) {
                return new SimpleTransactionStatus();
            }

            @Override
            public void commit(TransactionStatus status) {
                if (failAtCommit) {
                    throw new TransactionSystemException("synthetic commit failure");
                }
            }

            @Override
            public void rollback(TransactionStatus status) {
            }
        };
    }

    private static AuthenticatedUser user() {
        return new AuthenticatedUser(
                UUID.randomUUID(),
                "owner@witness.test",
                "unused",
                true,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

    private static MockMultipartFile upload(String filename) {
        return new MockMultipartFile("file", filename, "application/octet-stream", PCAP_CONTENT);
    }

    private long fileCount() throws java.io.IOException {
        try (var files = Files.list(storageRoot)) {
            return files.count();
        }
    }
}
