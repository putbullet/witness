package com.witness.backend.identity;

import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * Data-isolation rule shared by modules that expose user-owned resources.
 *
 * <p>A resource may only be accessed by its owner. Another user's resource
 * returns 404, not 403, so its existence is not revealed. Roles are
 * deliberately ignored: ADMIN has no implicit access to user data.
 */
public final class OwnershipPolicy {

    private OwnershipPolicy() {
    }

    /**
     * Requires the current user to own the resource.
     *
     * @param user the authenticated user
     * @param ownerId UUID of the resource's owner
     * @throws ResponseStatusException with status 404 if the user is not the owner
     */
    public static void requireOwner(AuthenticatedUser user, UUID ownerId) {
        if (user == null || !user.getId().equals(ownerId)) {
            throw new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Ressource introuvable.");
        }
    }
}