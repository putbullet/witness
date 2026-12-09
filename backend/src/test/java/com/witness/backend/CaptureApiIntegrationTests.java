package com.witness.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.capture.dto.CapturePreviewResponse;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.capture.dto.CaptureValidationResponse;
import com.witness.backend.capture.service.CaptureEngineClient;
import com.witness.backend.capture.service.CaptureValidationService;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/** Verifies authenticated capture import, metadata, storage, and owner isolation. */
@Testcontainers
@SpringBootTest(classes = BackendApplication.class)
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class CaptureApiIntegrationTests {

    private static final String TEST_PASSWORD = "TestLogin123!";
    private static final String OWNER_EMAIL = "capture.owner@witness.test";
    private static final String OTHER_EMAIL = "capture.other@witness.test";
    private static final String ADMIN_EMAIL = "capture.admin@witness.test";
    private static final byte[][] PCAP_SIGNATURES = {
        {(byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4},
        {(byte) 0xd4, (byte) 0xc3, (byte) 0xb2, (byte) 0xa1},
        {(byte) 0xa1, (byte) 0xb2, 0x3c, 0x4d},
        {0x4d, 0x3c, (byte) 0xb2, (byte) 0xa1}
    };
    private static final byte[] PCAPNG_SIGNATURE = {0x0a, 0x0d, 0x0d, 0x0a};

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_capture_test")
            .withUsername("witness_test")
            .withPassword("witness_test");

    @TempDir
    static Path captureStorage;

    @DynamicPropertySource
    static void configureTestEnvironment(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
        properties.add("witness.storage.captures-path", () -> captureStorage.toString());
        properties.add("spring.servlet.multipart.max-file-size", () -> "1KB");
        properties.add("spring.servlet.multipart.max-request-size", () -> "2KB");
        properties.add("witness.upload.max-file-size", () -> "1KB");
        properties.add("witness.validation.enabled", () -> "false");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CaptureRepository captureRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @MockitoBean
    private CaptureEngineClient captureEngineClient;

    @Autowired
    private CaptureValidationService captureValidationService;

    @BeforeEach
    void createAccounts() {
        captureRepository.deleteAll();
        userRepository.deleteAll();
        createAccount(OWNER_EMAIL, UserRole.USER);
        createAccount(OTHER_EMAIL, UserRole.USER);
        createAccount(ADMIN_EMAIL, UserRole.ADMIN);
    }

    @Test
    void importsPcapEndiannessAndTimestampResolutionVariantsAndPcapng() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);

        for (int index = 0; index < PCAP_SIGNATURES.length; index++) {
            byte[] bytes = captureBytes(PCAP_SIGNATURES[index]);
            String filename = "capture-" + index + ".pcap";
            MvcResult result = importFile(ownerSession, filename, bytes)
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.format").value("PCAP"))
                    .andExpect(jsonPath("$.status").value("PENDING_VALIDATION"))
                    .andExpect(jsonPath("$.sizeBytes").value(bytes.length))
                    .andExpect(jsonPath("$.sha256").isNotEmpty())
                    .andExpect(jsonPath("$.ownerId").doesNotExist())
                    .andExpect(jsonPath("$.storageKey").doesNotExist())
                    .andReturn();

            assertStoredCapture(result, bytes, CaptureFormat.PCAP);
        }

        byte[] pcapngBytes = captureBytes(PCAPNG_SIGNATURE);
        MvcResult pcapngResult = importFile(ownerSession, "capture.pcapng", pcapngBytes)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.format").value("PCAPNG"))
                .andExpect(jsonPath("$.status").value("PENDING_VALIDATION"))
                .andReturn();

        assertStoredCapture(pcapngResult, pcapngBytes, CaptureFormat.PCAPNG);
    }

    @Test
    void sanitizesMaliciousClientFilenameAndUsesGeneratedStorageKey() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        byte[] bytes = captureBytes(PCAP_SIGNATURES[0]);

        MvcResult result = importFile(ownerSession, "..\\private\\capture\r\n.pcap", bytes)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.originalFilename").value("capture__.pcap"))
                .andReturn();

        UUID id = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.id"));
        Capture stored = captureRepository.findById(id).orElseThrow();
        assertThat(stored.getStorageKey()).matches("^[0-9a-f-]{36}\\.pcap$");
        assertThat(stored.getStorageKey()).doesNotContain("..", "/", "\\");
        assertThat(Files.readAllBytes(captureStorage.resolve(stored.getStorageKey()))).containsExactly(bytes);

        importFile(ownerSession, "report" + Character.toString(0x202E) + "gnp.pcap", bytes)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.originalFilename").value("report_gnp.pcap"));
    }

    @Test
    void rejectsMissingEmptyUnsupportedAndSignatureMismatchedFiles() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        CsrfToken csrf = fetchCsrf(ownerSession);

        mockMvc.perform(multipart("/api/captures")
                        .session(ownerSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("FILE_REQUIRED"));

        mockMvc.perform(uploadRequest(ownerSession, csrf,
                        new MockMultipartFile("file", "empty.pcap", "application/octet-stream", new byte[0])))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("EMPTY_FILE"));

        mockMvc.perform(uploadRequest(ownerSession, csrf,
                        new MockMultipartFile("file", "capture.csv", "text/csv", captureBytes(PCAP_SIGNATURES[0]))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("UNSUPPORTED_FORMAT"));

        mockMvc.perform(uploadRequest(ownerSession, csrf,
                        new MockMultipartFile("file", "invalid.pcap", "application/vnd.tcpdump.pcap", new byte[] {1, 2, 3, 4})))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("UNSUPPORTED_FORMAT"));
    }

    @Test
    void rejectsOversizedFileWith413() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        byte[] oversized = new byte[1025];
        System.arraycopy(PCAP_SIGNATURES[0], 0, oversized, 0, PCAP_SIGNATURES[0].length);

        importFile(ownerSession, "oversized.pcap", oversized)
                .andExpect(status().is(413))
                .andExpect(jsonPath("$.code").value("FILE_TOO_LARGE"));
    }

    @Test
    void rejectsAnonymousAdminAndInvalidCsrfRequests() throws Exception {
        MockHttpSession anonymousSession = new MockHttpSession();
        CsrfToken anonymousCsrf = fetchCsrf(anonymousSession);
        mockMvc.perform(get("/api/captures").session(anonymousSession))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(uploadRequest(anonymousSession, anonymousCsrf,
                        new MockMultipartFile("file", "capture.pcap", "application/octet-stream",
                                captureBytes(PCAP_SIGNATURES[0]))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("AUTHENTICATION_REQUIRED"));

        MockHttpSession adminSession = loginAs(ADMIN_EMAIL);
        mockMvc.perform(get("/api/captures").session(adminSession))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ACCESS_DENIED"));

        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        MockMultipartFile file = new MockMultipartFile(
                "file", "capture.pcap", "application/octet-stream", captureBytes(PCAP_SIGNATURES[0]));
        mockMvc.perform(multipart("/api/captures")
                        .file(file)
                        .session(ownerSession)
                        .header("X-CSRF-TOKEN", "invalid-token"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ACCESS_DENIED"));
    }

    @Test
    void listsAndReturnsMetadataOnlyForCapturesOwnedByCurrentUser() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        MockHttpSession otherSession = loginAs(OTHER_EMAIL);
        UUID ownerCaptureId = importId(ownerSession, "owner.pcap", captureBytes(PCAP_SIGNATURES[0]));
        UUID otherCaptureId = importId(otherSession, "other.pcap", captureBytes(PCAP_SIGNATURES[1]));

        mockMvc.perform(get("/api/captures").session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(ownerCaptureId.toString()))
                .andExpect(jsonPath("$[1]").doesNotExist());
        mockMvc.perform(get("/api/captures/{id}", ownerCaptureId).session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(ownerCaptureId.toString()))
                .andExpect(jsonPath("$.status").value("PENDING_VALIDATION"))
                .andExpect(jsonPath("$.storageKey").doesNotExist());
        mockMvc.perform(get("/api/captures/{id}", otherCaptureId).session(ownerSession))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_FOUND"));
    }

    @Test
    void previewsOnlyAvailableCapturesOwnedByTheAuthenticatedUser() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        MockHttpSession otherSession = loginAs(OTHER_EMAIL);
        Capture availableCapture = createCapture(OWNER_EMAIL, CaptureStatus.AVAILABLE);
        Capture otherCapture = createCapture(OTHER_EMAIL, CaptureStatus.AVAILABLE);
        Capture pendingCapture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);

        CapturePreviewResponse preview = new CapturePreviewResponse(
                new CapturePreviewResponse.Summary(
                        2,
                        6,
                        0,
                        86,
                        Map.of("UDP", 2L),
                        new CapturePreviewResponse.NumericStatistics(42L, 44L, 43.0, 1.0)),
                List.of("Packet", "Timestamp (UTC)", "Source IP", "Destination IP", "Protocol", "Length"),
                List.of(new CapturePreviewResponse.PacketRow(
                        1, "2026-12-08T12:00:00Z", "192.0.2.1", "198.51.100.2", "UDP", 42)));
        when(captureEngineClient.preview(any())).thenReturn(preview);

        mockMvc.perform(get("/api/captures/{id}/preview", availableCapture.getId()).session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summary.totalObservations").value(2))
                .andExpect(jsonPath("$.summary.totalColumns").value(6))
                .andExpect(jsonPath("$.summary.missingValues").value(0))
                .andExpect(jsonPath("$.summary.packetLength.mean").value(43.0))
                .andExpect(jsonPath("$.columns[0]").value("Packet"))
                .andExpect(jsonPath("$.rows[0].sourceIp").value("192.0.2.1"))
                .andExpect(header().string("Cache-Control", "no-store"));

        mockMvc.perform(get("/api/captures/{id}/preview", otherCapture.getId()).session(ownerSession))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_FOUND"));
        mockMvc.perform(get("/api/captures/{id}/preview", pendingCapture.getId()).session(ownerSession))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_READY"));
        mockMvc.perform(get("/api/captures/{id}/preview", availableCapture.getId()).session(otherSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/captures/{id}/preview", UUID.randomUUID()).session(ownerSession))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("CAPTURE_NOT_FOUND"));
        mockMvc.perform(get("/api/captures/{id}/preview", availableCapture.getId()))
                .andExpect(status().isUnauthorized());
        verify(captureEngineClient).preview(any());
    }

    @Test
    void claimsPendingCaptureAndPersistsSuccessfulValidation() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        Capture capture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        AtomicBoolean engineCalledInsideTransaction = new AtomicBoolean(true);
        when(captureEngineClient.validate(any())).thenAnswer(invocation -> {
            engineCalledInsideTransaction.set(TransactionSynchronizationManager.isActualTransactionActive());
            return new CaptureValidationResponse(true, "scapy-2.6.1", 3L, null, false);
        });

        assertThat(captureValidationService.processOne()).isTrue();
        assertThat(engineCalledInsideTransaction).isFalse();

        Capture validated = captureRepository.findById(capture.getId()).orElseThrow();
        assertThat(validated.getStatus()).isEqualTo(CaptureStatus.AVAILABLE);
        assertThat(validated.getValidationAttemptCount()).isEqualTo(1);
        assertThat(validated.getValidationCompletedAt()).isNotNull();
        assertThat(validated.getValidationParserVersion()).isEqualTo("scapy-2.6.1");
        assertThat(validated.getValidationPacketCount()).isEqualTo(3L);
        assertThat(validated.getValidationErrorCode()).isNull();

        mockMvc.perform(get("/api/captures/{id}", capture.getId()).session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.validation.attemptCount").value(1))
                .andExpect(jsonPath("$.validation.packetCount").value(3))
                .andExpect(jsonPath("$.validation.parserVersion").value("scapy-2.6.1"));
    }

    @Test
    void rejectsMalformedCaptureWithoutRetrying() {
        Capture capture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        when(captureEngineClient.validate(any())).thenReturn(
                new CaptureValidationResponse(false, "scapy-2.6.1", null, "MALFORMED_CAPTURE", false));

        assertThat(captureValidationService.processOne()).isTrue();

        Capture rejected = captureRepository.findById(capture.getId()).orElseThrow();
        assertThat(rejected.getStatus()).isEqualTo(CaptureStatus.REJECTED);
        assertThat(rejected.getValidationAttemptCount()).isEqualTo(1);
        assertThat(rejected.getValidationErrorCode()).isEqualTo("MALFORMED_CAPTURE");
        assertThat(rejected.getValidationRetryable()).isFalse();
    }

    @Test
    void retriesTransientFailuresAndExhaustsAfterThreeAttempts() {
        Capture capture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        when(captureEngineClient.validate(any())).thenReturn(
                CaptureValidationResponse.infrastructureFailure("ENGINE_UNAVAILABLE"));

        for (int attempt = 1; attempt <= 3; attempt++) {
            assertThat(captureValidationService.processOne()).isTrue();
            Capture afterAttempt = captureRepository.findById(capture.getId()).orElseThrow();
            assertThat(afterAttempt.getValidationAttemptCount()).isEqualTo(attempt);
            if (attempt < 3) {
                assertThat(afterAttempt.getStatus()).isEqualTo(CaptureStatus.PENDING_VALIDATION);
                assertThat(afterAttempt.getValidationRetryable()).isTrue();
                jdbcTemplate.update(
                        "UPDATE captures SET validation_next_attempt_at = CURRENT_TIMESTAMP - INTERVAL '1 second' "
                                + "WHERE id = ?",
                        capture.getId());
            } else {
                assertThat(afterAttempt.getStatus()).isEqualTo(CaptureStatus.VALIDATION_FAILED);
                assertThat(afterAttempt.getValidationCompletedAt()).isNotNull();
                assertThat(afterAttempt.getValidationErrorCode()).isEqualTo("ENGINE_UNAVAILABLE");
                assertThat(afterAttempt.getValidationRetryable()).isTrue();
            }
        }

        assertThat(captureValidationService.processOne()).isFalse();
    }

    @Test
    void recoversExpiredClaimsAndIgnoresResultsForDeletedCaptures() throws Exception {
        Capture recoveredCapture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        jdbcTemplate.update(
                "UPDATE captures SET status = 'VALIDATING', validation_attempt_count = 1, "
                        + "validation_started_at = CURRENT_TIMESTAMP - INTERVAL '31 minutes', "
                        + "validation_lease_until = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE id = ?",
                recoveredCapture.getId());
        when(captureEngineClient.validate(any())).thenReturn(
                new CaptureValidationResponse(true, "scapy-2.6.1", 1L, null, false));

        assertThat(captureValidationService.processOne()).isFalse();
        Capture requeued = captureRepository.findById(recoveredCapture.getId()).orElseThrow();
        assertThat(requeued.getStatus()).isEqualTo(CaptureStatus.PENDING_VALIDATION);
        assertThat(requeued.getValidationAttemptCount()).isEqualTo(1);
        assertThat(requeued.getValidationErrorCode()).isEqualTo("VALIDATION_INTERRUPTED");
        jdbcTemplate.update(
                "UPDATE captures SET validation_next_attempt_at = CURRENT_TIMESTAMP - INTERVAL '1 second' "
                        + "WHERE id = ?",
                recoveredCapture.getId());

        assertThat(captureValidationService.processOne()).isTrue();
        Capture recovered = captureRepository.findById(recoveredCapture.getId()).orElseThrow();
        assertThat(recovered.getStatus()).isEqualTo(CaptureStatus.AVAILABLE);
        assertThat(recovered.getValidationAttemptCount()).isEqualTo(2);

        Capture deletedCapture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        when(captureEngineClient.validate(any())).thenAnswer(invocation -> {
            jdbcTemplate.update(
                    "UPDATE captures SET status = 'DELETED', deleted_at = CURRENT_TIMESTAMP, "
                            + "validation_started_at = NULL, validation_lease_until = NULL WHERE id = ?",
                    deletedCapture.getId());
            return new CaptureValidationResponse(true, "scapy-2.6.1", 1L, null, false);
        });

        assertThat(captureValidationService.processOne()).isTrue();
        assertThat(captureRepository.findById(deletedCapture.getId()).orElseThrow().getStatus())
                .isEqualTo(CaptureStatus.DELETED);
    }

    @Test
    void concurrentWorkersCannotClaimTheSameCapture() throws Exception {
        createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        CountDownLatch validationStarted = new CountDownLatch(1);
        CountDownLatch releaseValidation = new CountDownLatch(1);
        when(captureEngineClient.validate(any())).thenAnswer(invocation -> {
            validationStarted.countDown();
            if (!releaseValidation.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Timed out waiting to release test validation");
            }
            return new CaptureValidationResponse(true, "scapy-2.6.1", 1L, null, false);
        });

        var executor = Executors.newSingleThreadExecutor();
        try {
            var firstWorker = executor.submit(captureValidationService::processOne);
            assertThat(validationStarted.await(10, TimeUnit.SECONDS)).isTrue();
            assertThat(captureValidationService.processOne()).isFalse();
            releaseValidation.countDown();
            assertThat(firstWorker.get(10, TimeUnit.SECONDS)).isTrue();
            verify(captureEngineClient, times(1)).validate(any());
        } finally {
            releaseValidation.countDown();
            executor.shutdownNow();
        }
    }

    @Test
    void staleAttemptCannotOverwriteTheCurrentClaim() {
        Capture capture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        when(captureEngineClient.validate(any())).thenAnswer(invocation -> {
            jdbcTemplate.update("UPDATE captures SET validation_attempt_count = 2, "
                    + "validation_lease_until = CURRENT_TIMESTAMP + INTERVAL '30 minutes' WHERE id = ?",
                    capture.getId());
            return new CaptureValidationResponse(true, "scapy-2.6.1", 1L, null, false);
        });

        assertThat(captureValidationService.processOne()).isTrue();
        Capture current = captureRepository.findById(capture.getId()).orElseThrow();
        assertThat(current.getStatus()).isEqualTo(CaptureStatus.VALIDATING);
        assertThat(current.getValidationAttemptCount()).isEqualTo(2);
        assertThat(current.getValidationCompletedAt()).isNull();
    }

    @Test
    void usersCannotChangeValidationStatusAndForeignUsersCannotReadResult() throws Exception {
        MockHttpSession ownerSession = loginAs(OWNER_EMAIL);
        MockHttpSession otherSession = loginAs(OTHER_EMAIL);
        Capture capture = createCapture(OWNER_EMAIL, CaptureStatus.PENDING_VALIDATION);
        CsrfToken csrf = fetchCsrf(ownerSession);

        mockMvc.perform(post("/api/captures/{id}/validation", capture.getId())
                        .session(ownerSession)
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/captures/{id}", capture.getId()).session(otherSession))
                .andExpect(status().isNotFound());

        assertThat(captureRepository.findById(capture.getId()).orElseThrow().getStatus())
                .isEqualTo(CaptureStatus.PENDING_VALIDATION);
    }

    private Capture createCapture(String ownerEmail, CaptureStatus status) {
        UUID ownerId = userRepository.findByEmailIgnoreCase(ownerEmail).orElseThrow().getId();
        Capture capture = captureRepository.saveAndFlush(new Capture(
                ownerId,
                "sample.pcap",
                CaptureFormat.PCAP,
                UUID.randomUUID() + ".pcap",
                86,
                "a".repeat(64)));
        if (status == CaptureStatus.AVAILABLE) {
            jdbcTemplate.update(
                    "UPDATE captures SET status = 'AVAILABLE' WHERE id = ?",
                    capture.getId());
        }
        return capture;
    }

    private void assertStoredCapture(MvcResult result, byte[] bytes, CaptureFormat expectedFormat)
            throws Exception {
        String responseBody = result.getResponse().getContentAsString();
        UUID id = UUID.fromString(JsonPath.read(responseBody, "$.id"));
        Capture capture = captureRepository.findById(id).orElseThrow();
        String expectedHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));

        assertThat(capture.getOwnerId()).isEqualTo(userRepository.findByEmailIgnoreCase(OWNER_EMAIL).orElseThrow().getId());
        assertThat(capture.getFileFormat()).isEqualTo(expectedFormat);
        assertThat(capture.getStatus()).isEqualTo(CaptureStatus.PENDING_VALIDATION);
        assertThat(capture.getSizeBytes()).isEqualTo(bytes.length);
        assertThat(capture.getSha256()).isEqualTo(expectedHash);
        assertThat(Files.readAllBytes(captureStorage.resolve(capture.getStorageKey()))).containsExactly(bytes);
        assertThat(result.getResponse().getHeader("Location")).isEqualTo("/api/captures/" + id);
    }

    private UUID importId(MockHttpSession session, String filename, byte[] bytes) throws Exception {
        MvcResult result = importFile(session, filename, bytes).andExpect(status().isCreated()).andReturn();
        return UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.id"));
    }

    private org.springframework.test.web.servlet.ResultActions importFile(
            MockHttpSession session, String filename, byte[] bytes) throws Exception {
        return importFile(session, new MockMultipartFile(
                "file", filename, "text/csv", bytes));
    }

    private org.springframework.test.web.servlet.ResultActions importFile(
            MockHttpSession session, MockMultipartFile file) throws Exception {
        return mockMvc.perform(uploadRequest(session, fetchCsrf(session), file));
    }

    private static org.springframework.test.web.servlet.request.MockMultipartHttpServletRequestBuilder uploadRequest(
            MockHttpSession session, CsrfToken csrf, MockMultipartFile file) {
        return multipart("/api/captures")
                .file(file)
                .session(session)
                .header(csrf.headerName(), csrf.token());
    }

    private CsrfToken fetchCsrf(MockHttpSession session) throws Exception {
        MvcResult result = mockMvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk())
                .andReturn();
        String body = result.getResponse().getContentAsString();
        return new CsrfToken(
                JsonPath.read(body, "$.headerName"),
                JsonPath.read(body, "$.token"));
    }

    private MockHttpSession loginAs(String email) throws Exception {
        MockHttpSession session = new MockHttpSession();
        CsrfToken csrf = fetchCsrf(session);
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .session(session)
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", email)
                        .param("password", TEST_PASSWORD))
                .andExpect(status().isNoContent())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private User createAccount(String email, UserRole role) {
        return userRepository.saveAndFlush(new User(
                email,
                passwordEncoder.encode(TEST_PASSWORD),
                "Capture",
                "Account",
                role));
    }

    private static byte[] captureBytes(byte[] signature) {
        byte[] content = new byte[signature.length + 8];
        System.arraycopy(signature, 0, content, 0, signature.length);
        for (int index = signature.length; index < content.length; index++) {
            content[index] = (byte) index;
        }
        return content;
    }

    private record CsrfToken(String headerName, String token) {
    }
}
