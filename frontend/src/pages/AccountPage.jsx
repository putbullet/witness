import { useEffect, useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router';
import CreateUserForm from '../components/CreateUserForm.jsx';
import { logout } from '../services/sessionService.js';

export default function AccountPage() {
  const account = useOutletContext();
  const navigate = useNavigate();
  const headingRef = useRef(null);
  const logoutInProgress = useRef(false);
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState('');

  const isAdmin = account.role === 'ADMIN';
  const title = isAdmin
    ? 'Espace administrateur'
    : 'Espace utilisateur';

  const fullName =
    `${account.firstName} ${account.lastName}`.trim() || account.email;

  useEffect(() => {
    document.title = `Witness | ${title}`;
    headingRef.current?.focus();

    return () => {
      document.title = 'Witness | Connexion';
    };
  }, [title]);

  async function handleLogout() {
    if (logoutInProgress.current) return;

    logoutInProgress.current = true;
    setIsLoggingOut(true);
    setLogoutError('');

    try {
      await logout();
      navigate('/login', { replace: true });
    } catch (error) {
      setLogoutError(
        error instanceof Error
          ? error.message
          : 'La déconnexion a échoué. Veuillez réessayer.',
      );
      logoutInProgress.current = false;
      setIsLoggingOut(false);
    }
  }

  return (
    <main className="account-page" aria-labelledby="account-title">
      <h1 id="account-title" ref={headingRef} tabIndex={-1}>
        {title}
      </h1>

      <dl className="account-details">
        <div>
          <dt>Nom</dt>
          <dd>{fullName}</dd>
        </div>

        <div>
          <dt>Adresse email</dt>
          <dd>{account.email}</dd>
        </div>

        <div>
          <dt>Rôle</dt>
          <dd>{isAdmin ? 'Administrateur' : 'Utilisateur'}</dd>
        </div>
      </dl>

      {isAdmin && <CreateUserForm />}

      {logoutError && (
        <p className="login-feedback login-feedback--error" role="alert">
          {logoutError}
        </p>
      )}

      <button
        type="button"
        className="login-submit"
        onClick={handleLogout}
        disabled={isLoggingOut}
        aria-busy={isLoggingOut}
      >
        {isLoggingOut ? 'Déconnexion en cours…' : 'Se déconnecter'}
      </button>
    </main>
  );
}
