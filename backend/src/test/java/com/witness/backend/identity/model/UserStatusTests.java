package com.witness.backend.identity.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class UserStatusTests {
    @Test
    void activationIsIdempotentAndPreservesAccountIdentity() {
        User user = new User("user@example.test", "encoded", "Test", "User", UserRole.USER);
        var id = user.getId();
        var createdAt = user.getCreatedAt();
        var initialVersion = user.getUpdatedAt();

        user.deactivate();
        assertFalse(user.isActive());
        assertTrue(user.getUpdatedAt().isAfter(initialVersion));
        var inactiveVersion = user.getUpdatedAt();
        user.deactivate();
        assertEquals(inactiveVersion, user.getUpdatedAt());

        user.activate();
        assertTrue(user.isActive());
        assertTrue(user.getUpdatedAt().isAfter(inactiveVersion));
        var activeVersion = user.getUpdatedAt();
        user.activate();
        assertEquals(activeVersion, user.getUpdatedAt());
        assertEquals(id, user.getId());
        assertEquals(createdAt, user.getCreatedAt());
        assertEquals(UserRole.USER, user.getRole());
        assertEquals("encoded", user.passwordHash());
    }
}
