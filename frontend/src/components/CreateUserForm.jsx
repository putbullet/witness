import PasswordInput from './PasswordInput.jsx';
import { useRef, useState } from 'react';
import { createUser } from '../services/sessionService.js';

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const allowedFields = ['email', 'firstName', 'lastName', 'password'];

export default function CreateUserForm({ onCreated, onCancel, onBusyChange, onSessionExpired }) {
  const emailRef = useRef(null);
  const firstNameRef = useRef(null);
  const lastNameRef = useRef(null);
  const passwordRef = useRef(null);

  const [form, setForm] = useState({
    email: '',
    firstName: '',
    lastName: '',
    password: '',
  });
  const [errors, setErrors] = useState({});
  const [feedback, setFeedback] = useState({ type: 'idle', message: '' });
  const [isSubmitting, setIsSubmitting] = useState(false);

  function updateField(event) {
    const { name, value } = event.target;
    setForm((current) => ({ ...current, [name]: value }));
    setErrors((current) => ({ ...current, [name]: undefined }));
    setFeedback({ type: 'idle', message: '' });
  }

  async function handleSubmit(event) {
    event.preventDefault();

    if (isSubmitting) return;

    setFeedback({ type: 'idle', message: '' });

    const nextErrors = {};
    const email = form.email.trim();

    if (!email) {
      nextErrors.email = 'Please enter your email address.';
    } else if (!emailPattern.test(email)) {
      nextErrors.email = 'Please enter a valid email address.';
    }

    if (!form.firstName.trim()) {
      nextErrors.firstName = 'Please enter the first name.';
    }

    if (!form.lastName.trim()) {
      nextErrors.lastName = 'Please enter the last name.';
    }

    if (!form.password) {
      nextErrors.password = 'Please enter a password.';
    } else if (form.password.length < 8) {
      nextErrors.password = 'Password must be at least 8 characters long.';
    }

    setErrors(nextErrors);

    if (Object.keys(nextErrors).length > 0) {
      const firstInvalidField = Object.keys(nextErrors)[0];
      const fieldRefs = {
        email: emailRef,
        firstName: firstNameRef,
        lastName: lastNameRef,
        password: passwordRef,
      };
      fieldRefs[firstInvalidField].current?.focus();
      return;
    }

    setIsSubmitting(true);
    onBusyChange?.(true);

    try {
      const account = await createUser({
        ...form,
        email,
        firstName: form.firstName.trim(),
        lastName: form.lastName.trim(),
      });

      setForm({ email: '', firstName: '', lastName: '', password: '' });
      setErrors({});
      setFeedback({
        type: 'success',
        message: `The account for ${account.firstName} ${account.lastName} was created.`,
      });
      onCreated?.(account);
    } catch (error) {
      if (error?.status === 401 && onSessionExpired) { onSessionExpired(); return; }
      const serverErrors = error?.fieldErrors ?? {};
      const safeErrors = Object.fromEntries(
        Object.entries(serverErrors).filter(
          ([field, message]) =>
            allowedFields.includes(field) && typeof message === 'string',
        ),
      );
      setErrors(safeErrors);
      setFeedback({
        type: 'error',
        message:
          error instanceof Error
            ? error.message
            : 'Unable to create the account. Please try again.',
      });
    } finally {
      setIsSubmitting(false);
      onBusyChange?.(false);
    }
  }

  return (
    <section className="user-creation" aria-labelledby="create-user-title">
      <h2 id="create-user-title">Create a user account</h2>
      <p>The new account will be active with the User role.</p>

      <form className="login-form" onSubmit={handleSubmit} noValidate>
        <div className="form-field">
          <label htmlFor="new-user-email">Email address</label>
          <input
            ref={emailRef}
            id="new-user-email"
            name="email"
            type="email"
            autoComplete="email"
            autoCapitalize="none"
            spellCheck={false}
            required
            maxLength={254}
            value={form.email}
            disabled={isSubmitting}
            aria-invalid={Boolean(errors.email)}
            aria-describedby={errors.email ? 'new-user-email-error' : undefined}
            onChange={updateField}
          />
          {errors.email && (
            <p id="new-user-email-error" className="field-error" role="alert">
              {errors.email}
            </p>
          )}
        </div>

        <div className="form-field">
          <label htmlFor="new-user-first-name">First name</label>
          <input
            ref={firstNameRef}
            id="new-user-first-name"
            name="firstName"
            type="text"
            autoComplete="given-name"
            required
            maxLength={100}
            value={form.firstName}
            disabled={isSubmitting}
            aria-invalid={Boolean(errors.firstName)}
            aria-describedby={
              errors.firstName ? 'new-user-first-name-error' : undefined
            }
            onChange={updateField}
          />
          {errors.firstName && (
            <p
              id="new-user-first-name-error"
              className="field-error"
              role="alert"
            >
              {errors.firstName}
            </p>
          )}
        </div>

        <div className="form-field">
          <label htmlFor="new-user-last-name">Last name</label>
          <input
            ref={lastNameRef}
            id="new-user-last-name"
            name="lastName"
            type="text"
            autoComplete="family-name"
            required
            maxLength={100}
            value={form.lastName}
            disabled={isSubmitting}
            aria-invalid={Boolean(errors.lastName)}
            aria-describedby={
              errors.lastName ? 'new-user-last-name-error' : undefined
            }
            onChange={updateField}
          />
          {errors.lastName && (
            <p
              id="new-user-last-name-error"
              className="field-error"
              role="alert"
            >
              {errors.lastName}
            </p>
          )}
        </div>

        <div className="form-field">
          <label htmlFor="new-user-password">Initial password</label>
          <PasswordInput
            ref={passwordRef}
            id="new-user-password"
            name="password"
            autoComplete="new-password"
            required
            minLength={8}
            maxLength={72}
            value={form.password}
            disabled={isSubmitting}
            aria-invalid={Boolean(errors.password)}
            aria-describedby={
              errors.password ? 'new-user-password-error' : undefined
            }
            onChange={updateField}
          />
          {errors.password && (
            <p
              id="new-user-password-error"
              className="field-error"
              role="alert"
            >
              {errors.password}
            </p>
          )}
        </div>

        <button
          type="submit"
          className="login-submit"
          disabled={isSubmitting}
          aria-busy={isSubmitting}
        >
          {isSubmitting ? 'Creating account…' : 'Create account'}
        </button>
        {onCancel && <button type="button" className="capture-button capture-button--secondary" disabled={isSubmitting} onClick={onCancel}>Cancel</button>}

        <p
          className={`login-feedback login-feedback--${feedback.type}`}
          role="status"
          aria-atomic="true"
        >
          {feedback.message}
        </p>
      </form>
    </section>
  );
}
