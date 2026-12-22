package com.witness.backend.explanation.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.AuthorityUtils;
import tools.jackson.databind.JsonNode;

class ExplanationGatewayTests {
    final ExplanationJson json = new ExplanationJson();
    final PredictionExplanationSource source = mock(PredictionExplanationSource.class);
    final AuthenticatedUserResolver users = mock(AuthenticatedUserResolver.class);
    final ExplanationInputResolver inputs = mock(ExplanationInputResolver.class);
    final ExplanationAdmission admission = mock(ExplanationAdmission.class);
    final ExplanationEngineClient engine = mock(ExplanationEngineClient.class);
    final ExplanationPersistence persistence = mock(ExplanationPersistence.class);
    final AuthenticatedUser user = new AuthenticatedUser(UUID.randomUUID(), "synthetic@example.test", "unused", true,
            AuthorityUtils.createAuthorityList("ROLE_USER"), Instant.now());
    final UUID id = UUID.fromString("11111111-1111-4111-8111-111111111111");
    final PredictionExplanationSource.Snapshot snapshot = new PredictionExplanationSource.Snapshot(id,
            UUID.fromString("22222222-2222-4222-8222-222222222222"), 2, 1, 42, "flow-000000", 0,
            "ATTACK", "MALICIOUS", 0.6224593312018546, 0.6224593312018546, List.of());

    private ExplanationGateway setup() throws Exception {
        JsonNode request = json.parse(ExplanationContractTests.fixtureBytes("internal-request"));
        JsonNode response = json.parse(ExplanationContractTests.fixtureBytes("shap-success"));
        when(users.resolve(user.getUsername())).thenReturn(Optional.of(user));
        when(source.find(id, user.getId(), "flow-000000")).thenReturn(snapshot);
        when(inputs.resolve(snapshot, "SHAP")).thenReturn(new ExplanationInputResolver.Input(request,
                json.mapper.createArrayNode().add(response.path("calculation").get("referenceData")), 0.6224593312018546));
        when(engine.explain(any())).thenAnswer(invocation -> {
            JsonNode actual = invocation.getArgument(0);
            for (String field : List.of("identity", "features", "provenance", "expectedPrediction", "method")) assertEquals(request.get(field), actual.get(field));
            assertTrue(actual.path("timeoutMs").asLong() > 0 && actual.path("timeoutMs").asLong() <= 10000);
            return response;
        });
        when(admission.run(eq(user.getId()), any())).thenAnswer(invocation -> ((Supplier<?>)invocation.getArgument(1)).get());
        when(persistence.save(any(), any(), any(), any())).thenAnswer(invocation -> invocation.getArgument(3));
        return new ExplanationGateway(source, users, inputs, admission, engine, new ExplanationResponseValidator(json), persistence);
    }
    @Test void releasesOnlyValidatedResultAfterFreshAccountAndOwnershipChecks() throws Exception {
        var gateway = setup();
        try {
            assertEquals("SHAP", gateway.explain(id, "flow-000000", "SHAP", user).path("method").asText());
            verify(source, times(3)).find(id, user.getId(), "flow-000000");
            verify(users, times(2)).resolve(user.getUsername());
            verify(inputs, times(2)).resolve(snapshot, "SHAP");
        } finally { gateway.close(); }
    }
    @Test void ownerScopedMissNeverReachesInputsOrEngine() throws Exception {
        var gateway = setup(); when(source.find(id, user.getId(), "flow-000000"))
                .thenThrow(new PredictionExplanationSource.Failure(PredictionExplanationSource.Code.ANALYSIS_NOT_FOUND));
        try {
            assertEquals(ExplanationFailure.Code.ANALYSIS_NOT_FOUND,
                    assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", user)).code());
            verifyNoInteractions(inputs, engine);
        } finally { gateway.close(); }
    }

    @Test void savedResultNeverResolvesModelFilesOrCallsEngine() throws Exception {
        var gateway = setup();
        var saved = json.parse(ExplanationContractTests.fixtureBytes("shap-success"));
        when(persistence.find(snapshot, "SHAP")).thenReturn(Optional.of(saved));
        try {
            assertEquals(saved, gateway.retrieve(id, "flow-000000", "SHAP", user));
            assertEquals(saved, gateway.explain(id, "flow-000000", "SHAP", user));
            verifyNoInteractions(inputs, engine, admission);
        } finally { gateway.close(); }
    }

    @Test void readOnlyMissNeverCalculatesAndInvalidStoredResultNeverRecalculates() throws Exception {
        var gateway = setup();
        try {
            assertNull(gateway.retrieve(id, "flow-000000", "LIME", user));
            when(persistence.find(snapshot, "SHAP")).thenThrow(new ExplanationFailure(ExplanationFailure.Code.STORED_EXPLANATION_INVALID));
            assertEquals(ExplanationFailure.Code.STORED_EXPLANATION_INVALID,
                    assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", user)).code());
            verifyNoInteractions(inputs, engine, admission);
        } finally { gateway.close(); }
    }

    @Test void completedRequestsReleaseWorkerBeforeReturning() throws Exception {
        var gateway = setup();
        try {
            for (int i = 0; i < 100; i++) {
                assertNull(gateway.retrieve(id, "flow-000000", "LIME", user));
            }
            verifyNoInteractions(inputs, engine, admission);
        } finally { gateway.close(); }
    }

    @Test void storageFailureIsSanitizedWithoutAnEngineFallback() throws Exception {
        var gateway = setup();
        when(persistence.find(snapshot, "SHAP")).thenThrow(new org.springframework.dao.DataAccessResourceFailureException("private database detail"));
        try {
            var failure = assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", user));
            assertEquals(ExplanationFailure.Code.EXPLANATION_STORAGE_UNAVAILABLE, failure.code());
            assertFalse(failure.getMessage().contains("private"));
            verifyNoInteractions(inputs, engine, admission);
        } finally { gateway.close(); }
    }
    @Test void statusChangesDuringEngineCallDiscardSuccessfulResult() throws Exception {
        var gateway = setup(); when(users.resolve(user.getUsername())).thenReturn(Optional.of(user), Optional.empty());
        try { assertEquals(ExplanationFailure.Code.ACCOUNT_INACTIVE,
                assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", user)).code()); }
        finally { gateway.close(); }
    }
    @Test void remainingPublicBudgetCanOnlyReduceTheEngineCalculationBudget() throws Exception {
        var gateway = setup();
        doAnswer(invocation -> json.parse(ExplanationContractTests.fixtureBytes("shap-success"))).when(engine).explain(any());
        try {
            gateway.explain(id, "flow-000000", "SHAP", user, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2500));
            var request = org.mockito.ArgumentCaptor.forClass(JsonNode.class);
            verify(engine).explain(request.capture());
            assertTrue(request.getValue().path("timeoutMs").asLong() <= 500);
        } finally { gateway.close(); }
    }

    @Test void serviceGuardsRejectAnonymousWrongRoleAndInvalidSelectionBeforeEngine() throws Exception {
        var gateway = setup();
        var admin = new AuthenticatedUser(UUID.randomUUID(), "admin@example.test", "unused", true,
                AuthorityUtils.createAuthorityList("ROLE_ADMIN"), Instant.now());
        try {
            assertEquals(ExplanationFailure.Code.AUTHENTICATION_REQUIRED,
                    assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", null)).code());
            assertEquals(ExplanationFailure.Code.ACCESS_DENIED,
                    assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", admin)).code());
            assertEquals(ExplanationFailure.Code.INVALID_EXPLANATION_REQUEST,
                    assertThrows(ExplanationFailure.class, () -> gateway.explain(id, null, "SHAP", user)).code());
            verifyNoInteractions(source, inputs, engine);
        } finally { gateway.close(); }
    }

    @Test void overlappingRequestsAreRejectedWithoutAQueue() throws Exception {
        var gateway = setup(); var entered = new CountDownLatch(1); var release = new CountDownLatch(1);
        doAnswer(invocation -> {
            entered.countDown(); assertTrue(release.await(3, TimeUnit.SECONDS));
            return json.parse(ExplanationContractTests.fixtureBytes("shap-success"));
        }).when(engine).explain(any());
        var call = java.util.concurrent.CompletableFuture.supplyAsync(() -> gateway.explain(id, "flow-000000", "SHAP", user));
        try {
            assertTrue(entered.await(3, TimeUnit.SECONDS));
            assertEquals(ExplanationFailure.Code.EXPLANATION_BUSY,
                    assertThrows(ExplanationFailure.class, () -> gateway.explain(id, "flow-000000", "SHAP", user)).code());
            release.countDown(); assertNotNull(call.get(3, TimeUnit.SECONDS));
            verify(engine, times(1)).explain(any());
        } finally { release.countDown(); gateway.close(); }
    }
}
