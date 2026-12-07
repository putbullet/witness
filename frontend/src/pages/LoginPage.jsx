import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import LoginForm from '../components/LoginForm.jsx';
import { getCurrentUser } from '../services/sessionService.js';

export default function LoginPage() {
  const navigate = useNavigate();

  const [sessionCheck, setSessionCheck] = useState({
    status: 'loading',
    error: '',
  });

  useEffect(() => {
    document.title = 'Witness | Connexion';

    const controller = new AbortController();

    getCurrentUser({ signal: controller.signal })
      .then((account) => {
        if (controller.signal.aborted) return;

        if (account) {
          navigate(account.role === 'ADMIN' ? '/admin' : '/espace', {
            replace: true,
          });
          return;
        }

        setSessionCheck({
          status: 'anonymous',
          error: '',
        });
      })
      .catch((error) => {
        if (controller.signal.aborted) return;

        setSessionCheck({
          status: 'error',
          error:
            error instanceof Error
              ? error.message
              : 'Impossible de vérifier votre session.',
        });
      });

    return () => controller.abort();
  }, [navigate]);

  return (
    <main className="login-page" aria-labelledby="login-title">
      <h1 id="login-title">Connexion à Witness</h1>

      {sessionCheck.status === 'loading' && (
        <p role="status">Vérification de votre session…</p>
      )}

      {sessionCheck.status === 'error' && (
        <div className="login-form">
          <p
            className="login-feedback login-feedback--error"
            role="alert"
          >
            {sessionCheck.error}
          </p>

          <button
            type="button"
            className="login-submit"
            onClick={() => window.location.reload()}
          >
            Réessayer
          </button>
        </div>
      )}

      {sessionCheck.status === 'anonymous' && <LoginForm />}
    </main>
  );
}