import { useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { login } from '../services/sessionService.js';

export default function LoginForm() {
  const navigate = useNavigate();
  const emailRef = useRef(null);
  const passwordRef = useRef(null);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState({});
  const [feedback, setFeedback] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();

    if (isSubmitting) return;

    setFeedback('');

    const nextErrors = {};
    const normalizedEmail = email.trim();

    if (!normalizedEmail) {
      nextErrors.email = 'Veuillez saisir votre adresse email.';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
      nextErrors.email = 'Veuillez saisir une adresse email valide.';
    }

    if (!password) {
      nextErrors.password = 'Veuillez saisir votre mot de passe.';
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
          : 'La connexion a échoué. Veuillez réessayer.',
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <form className="login-form" onSubmit={handleSubmit} noValidate>
      <div className="form-field">
        <label htmlFor="email">Adresse email</label>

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
        <label htmlFor="password">Mot de passe</label>

        <input
          ref={passwordRef}
          id="password"
          name="password"
          type="password"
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
        {isSubmitting ? 'Connexion en cours…' : 'Se connecter'}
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