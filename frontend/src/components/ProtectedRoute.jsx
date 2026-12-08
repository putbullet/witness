import { useEffect, useState } from 'react';
import { Outlet, useNavigate } from 'react-router';
import { getCurrentUser } from '../services/sessionService.js';

export default function ProtectedRoute({ allowedRole }) {
  const navigate = useNavigate();

  const [session, setSession] = useState({
    status: 'loading',
    account: null,
    error: '',
  });

  useEffect(() => {
    let controller;

    function verifySession() {
      controller?.abort();
      const requestController = new AbortController();
      controller = requestController;
      setSession({
        status: 'loading',
        account: null,
        error: '',
      });

      getCurrentUser({ signal: requestController.signal })
        .then((account) => {
          if (requestController.signal.aborted) return;

          if (!account) {
            navigate('/login', { replace: true });
            return;
          }

          if (allowedRole && account.role !== allowedRole) {
            const destination =
              account.role === 'ADMIN' ? '/admin' : '/espace';

            navigate(destination, { replace: true });
            return;
          }

          setSession({
            status: 'ready',
            account,
            error: '',
          });
        })
        .catch((error) => {
          if (requestController.signal.aborted) return;

          setSession({
            status: 'error',
            account: null,
            error:
              error instanceof Error
                ? error.message
                : 'Impossible de vérifier votre session.',
          });
        });
    }

    function handlePageShow(event) {
      if (event.persisted) {
        verifySession();
      }
    }

    verifySession();
    window.addEventListener('pageshow', handlePageShow);

    return () => {
      controller?.abort();
      window.removeEventListener('pageshow', handlePageShow);
    };
  }, [allowedRole, navigate]);

  if (session.status === 'error') {
    return (
      <main className="account-page" aria-labelledby="session-title">
        <h1 id="session-title">Vérification impossible</h1>

        <p
          className="login-feedback login-feedback--error"
          role="alert"
        >
          {session.error}
        </p>

        <button
          type="button"
          className="login-submit"
          onClick={() => window.location.reload()}
        >
          Réessayer
        </button>
      </main>
    );
  }

  const canRender =
    session.status === 'ready' &&
    session.account &&
    (!allowedRole || session.account.role === allowedRole);

  if (!canRender) {
    return (
      <main className="account-page" aria-labelledby="session-title">
        <h1 id="session-title">Votre espace</h1>
        <p role="status">Vérification de votre session…</p>
      </main>
    );
  }

  return <Outlet context={session.account} />;
}
