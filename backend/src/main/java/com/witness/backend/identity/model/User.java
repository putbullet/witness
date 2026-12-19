package com.witness.backend.identity.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * Represents a WITNESS account and its application role.
 *
 * <p>The identity module owns account data. Other modules keep UUID references
 * to users rather than depending on this entity. Password hashes are deliberately
 * not exposed by a getter or {@code toString()} implementation.
 *
 * @see UserRole
 */
@Entity
@Table(name = "users")
public class User {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "email", nullable = false, length = 254)
    private String email;

    @Column(name = "password_hash", nullable = false, columnDefinition = "text")
    private String passwordHash;

    @Column(name = "first_name", nullable = false, length = 100)
    private String firstName;

    @Column(name = "last_name", nullable = false, length = 100)
    private String lastName;

    @Enumerated(EnumType.STRING)
    @Column(name = "role", nullable = false, length = 10)
    private UserRole role;

    @Column(name = "active", nullable = false)
    private boolean active;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    /** Required by JPA. Use the public constructor when creating a new account. */
    protected User() {
    }

    /**
     * Creates an active account and assigns its UUID in the application.
     *
     * @param email account email; it is trimmed and lowercased before storage
     * @param passwordHash encoded password hash, never a raw password
     * @param firstName account holder's first name
     * @param lastName account holder's last name
     * @param role application role
     * @throws NullPointerException if a required value is {@code null}
     */
    public User(String email, String passwordHash, String firstName, String lastName, UserRole role) {
        Instant now = Instant.now();
        this.id = UUID.randomUUID();
        this.email = normalizeEmail(email);
        this.passwordHash = Objects.requireNonNull(passwordHash, "passwordHash");
        this.firstName = Objects.requireNonNull(firstName, "firstName");
        this.lastName = Objects.requireNonNull(lastName, "lastName");
        this.role = Objects.requireNonNull(role, "role");
        this.active = true;
        this.createdAt = now;
        this.updatedAt = now;
    }

    /**
     * Deactivates the account while retaining its history and foreign-key references.
     *
     * <p>WITNESS uses account deactivation instead of physical deletion so past
     * captures, analyses and audit records remain attributable.
     */
    public void deactivate() {
        if (active) {
            active = false;
            touch();
        }
    }

    /** Restores access without changing the account role, password or history. */
    public void activate() {
        if (!active) {
            active = true;
            touch();
        }
    }

    /**
     * Updates the editable profile information of an account.
     *
     * @param email new email address
     * @param firstName new first name
     * @param lastName new last name
     */
    public void updateProfile(String email, String firstName, String lastName) {
        this.email = normalizeEmail(email);
        this.firstName = Objects.requireNonNull(firstName, "firstName").trim();
        this.lastName = Objects.requireNonNull(lastName, "lastName").trim();
        touch();
    }

    public UUID getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    /**
     * Provides the encoded password for authentication within the identity module.
     *
     * @return the stored password hash
     */
    public String passwordHash() {
        return passwordHash;
    }

    public String getFirstName() {
        return firstName;
    }

    public String getLastName() {
        return lastName;
    }

    public UserRole getRole() {
        return role;
    }

    public boolean isActive() {
        return active;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    private void touch() {
        Instant now = Instant.now();
        Instant next = updatedAt.plusNanos(1_000);
        updatedAt = now.isAfter(next) ? now : next;
    }

    private static String normalizeEmail(String email) {
        return Objects.requireNonNull(email, "email").trim().toLowerCase(Locale.ROOT);
    }
}
