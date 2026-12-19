import { useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { login } from '../services/sessionService.js';
import WorkspaceIcon from './layout/WorkspaceIcon.jsx';

export default function LoginForm() {
  const navigate = useNavigate();
  const emailRef = useRef(null);
  const passwordRef = useRef(null);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState({});
  const [feedback, setFeedback] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();

    if (isSubmitting) return;

    setFeedback('');

    const nextErrors = {};
    const normalizedEmail = email.trim();

    if (!normalizedEmail) {
      nextErrors.email = 'Please enter your email address.';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
      nextErrors.email = 'Please enter a valid email address.';
    }

    if (!password) {
      nextErrors.password = 'Please enter your password.';
    }

    setErrors(nextErrors);

    if (Object.keys(nextErrors).length > 0) {
      if (nextErrors.email) {
        emailRef.current?.focus();
      } else {
        passwordRef.current?.focus();
      }

      return;
    }

    setIsSubmitting(true);

    try {
      const account = await login({
        email: normalizedEmail,
        password,
      });

      setPassword('');

      navigate(account.role === 'ADMIN' ? '/admin' : '/espace', {
        replace: true,
      });
    } catch (error) {
      setFeedback(
        error instanceof Error
          ? error.message
          : 'Sign-in failed. Please try again.',
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <form className="login-form" onSubmit={handleSubmit} noValidate>
      <div className="form-field">
        <label htmlFor="email">Email address</label>

        <input
          ref={emailRef}
          id="email"
          name="email"
          type="email"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          required
          value={email}
          disabled={isSubmitting}
          aria-invalid={Boolean(errors.email)}
          aria-describedby={errors.email ? 'email-error' : undefined}
          onChange={(event) => {
            setEmail(event.target.value);
            setFeedback('');
          }}
        />

        {errors.email && (
          <p id="email-error" className="field-error" role="alert">
            {errors.email}
          </p>
        )}
      </div>

      <div className="form-field">
        <label htmlFor="password">Password</label>

        <input
          ref={passwordRef}
          id="password"
          name="password"
          type={showPassword ? 'text' : 'password'}
          autoComplete="current-password"
          required
          value={password}
          disabled={isSubmitting}
          aria-invalid={Boolean(errors.password)}
          aria-describedby={
            errors.password ? 'password-error' : undefined
          }
          onChange={(event) => {
            setPassword(event.target.value);
            setFeedback('');
          }}
        />

        <button type="button" className="password-toggle action-with-icon" onClick={() => setShowPassword((shown) => !shown)} aria-pressed={showPassword}>
          <WorkspaceIcon name={showPassword ? 'viewOff' : 'view'} className="action-icon" />
          {showPassword ? 'Hide password' : 'Show password'}
        </button>

        {errors.password && (
          <p id="password-error" className="field-error" role="alert">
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
        {isSubmitting ? 'Signing in…' : 'Sign in'}
      </button>

      <p
        className={`login-feedback login-feedback--${feedback ? 'error' : 'idle'}`}
        role="status"
        aria-atomic="true"
      >
        {feedback}
      </p>
    </form>
  );
}
