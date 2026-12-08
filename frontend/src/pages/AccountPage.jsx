import { useEffect, useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router';
import CreateUserForm from '../components/CreateUserForm.jsx';
import CaptureWorkspace from '../components/captures/CaptureWorkspace.jsx';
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
    ? 'Admin dashboard'
    : 'User dashboard';

  const fullName =
    `${account.firstName} ${account.lastName}`.trim() || account.email;

  useEffect(() => {
    document.title = `Witness | ${title}`;
    headingRef.current?.focus();

    return () => {
      document.title = 'Witness | Sign in';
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
          : 'Sign-out failed. Please try again.',
      );
      logoutInProgress.current = false;
      setIsLoggingOut(false);
    }
  }

  return (
    <main
      className={`account-page${isAdmin ? '' : ' account-page--user'}`}
      aria-labelledby="account-title"
    >
      <h1 id="account-title" ref={headingRef} tabIndex={-1}>
        {title}
      </h1>

      <dl className="account-details">
        <div>
          <dt>Name</dt>
          <dd>{fullName}</dd>
        </div>

        <div>
          <dt>Email address</dt>
          <dd>{account.email}</dd>
        </div>

        <div>
          <dt>Role</dt>
          <dd>{isAdmin ? 'Administrator' : 'User'}</dd>
        </div>
      </dl>

      {isAdmin && <CreateUserForm />}
      {account.role === 'USER' && <CaptureWorkspace />}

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
        {isLoggingOut ? 'Signing out…' : 'Sign out'}
      </button>
    </main>
  );
}
