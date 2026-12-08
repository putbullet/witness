
package com.witness.backend.identity.service;

/**
 * Indicates that a manageable user account could not be found.
 */
public class UserNotFoundException extends RuntimeException {

    public UserNotFoundException() {
        super("The requested user account was not found.");
    }
}
