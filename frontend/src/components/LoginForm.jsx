import { useRef, useState } from 'react';
import { simulateLogin } from '../services/authService.js';

export default function LoginForm() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState({});
  const [feedback, setFeedback] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const emailRef = useRef(null);
  const passwordRef = useRef(null);

  async function handleSubmit(event) {
    event.preventDefault();

    if (isSubmitting) return;

    setFeedback(null);

    const nextErrors = {};

    if (!email.trim()) {
      nextErrors.email = 'Veuillez saisir votre adresse email.';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      nextErrors.email = 'Veuillez saisir une adresse email valide.';
    }

    if (!password) {
      nextErrors.password = 'Veuillez saisir votre mot de passe.';
    }

    setErrors(nextErrors);

    if (nextErrors.email) {
      emailRef.current.focus();
      return;
    }

    if (nextErrors.password) {
      passwordRef.current.focus();
      return;
    }

    setIsSubmitting(true);

    try {
      const result = await simulateLogin({ email, password });

      setFeedback({
        type: 'success',
        message: result.message,
      });
      setPassword('');
    } catch (error) {
      setFeedback({
        type: 'error',
        message:
          error instanceof Error
            ? error.message
            : 'La simulation a échoué. Veuillez réessayer.',
      });
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <form
      className="login-form"
      onSubmit={handleSubmit}
      noValidate
    >
      <div className="form-field">
        <label htmlFor="login-email">Adresse email</label>
        <input
          ref={emailRef}
          id="login-email"
          name="email"
          type="email"
          autoComplete="username"
          value={email}
          onChange={(event) => {
            setEmail(event.target.value);
            setFeedback(null);
          }}
          disabled={isSubmitting}
          aria-invalid={Boolean(errors.email)}
          aria-describedby={errors.email ? 'login-email-error' : undefined}
          required
        />
        {errors.email && (
          <p id="login-email-error" className="field-error" role="alert">
            {errors.email}
          </p>
        )}
      </div>

      <div className="form-field">
        <label htmlFor="login-password">Mot de passe</label>
        <input
          ref={passwordRef}
          id="login-password"
          name="password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(event) => {
            setPassword(event.target.value);
            setFeedback(null);
          }}
          disabled={isSubmitting}
          aria-invalid={Boolean(errors.password)}
          aria-describedby={errors.password ? 'login-password-error' : undefined}
          required
        />
        {errors.password && (
          <p id="login-password-error" className="field-error" role="alert">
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
        className={`login-feedback login-feedback--${feedback?.type ?? 'idle'}`}
        role="status"
        aria-atomic="true"
      >
        {feedback?.message}
      </p>
    </form>
  );
}