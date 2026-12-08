package com.witness.backend.identity.service;

/** Indicates that an email address is already assigned to an account. */
public class UserAlreadyExistsException extends RuntimeException {

    public UserAlreadyExistsException() {
        super("Cette adresse email est déjà utilisée.");
    }
}
