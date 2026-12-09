import { useEffect, useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router';
import UserDashboard from './UserDashboard.jsx';
import AdminDashboard from './AdminDashboard.jsx';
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

  const Dashboard = isAdmin ? AdminDashboard : UserDashboard;

  return (
    <Dashboard
      account={account}
      headingRef={headingRef}
      isLoggingOut={isLoggingOut}
      logoutError={logoutError}
      onLogout={handleLogout}
    />
  );
}
