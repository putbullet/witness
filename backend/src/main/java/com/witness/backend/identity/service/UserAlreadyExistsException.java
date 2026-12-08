package com.witness.backend.identity.service;

/** Indicates that an email address is already assigned to an account. */
public class UserAlreadyExistsException extends RuntimeException {

    public UserAlreadyExistsException() {
        super("This email address is already in use.");
    }
}
