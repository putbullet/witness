import { useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router';
import DashboardLayout from './DashboardLayout.jsx';
import { logout } from '../../services/sessionService.js';

const USER_SUBPAGE_NAVIGATION = [
  { label: 'Overview', href: '/espace', icon: 'overview' },
  { label: 'Import capture', href: '/espace#capture-import', icon: 'upload' },
  { label: 'My captures', href: '/espace#capture-library', icon: 'files' },
  { label: 'Analysis history', href: '/espace/analyses', icon: 'history' },
];

export default function UserPageShell({
  title,
  titleId,
  description,
  action,
  fallbackClassName,
  backLink,
  children,
}) {
  const account = useOutletContext();
  const navigate = useNavigate();
  const logoutInProgress = useRef(false);
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState('');

  if (!account) {
    return (
      <main className={fallbackClassName} aria-labelledby={titleId}>
        {backLink}
        <h1 id={titleId}>{title}</h1>
        {children}
      </main>
    );
  }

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
        error instanceof Error ? error.message : 'Sign-out failed. Please try again.',
      );
      logoutInProgress.current = false;
      setIsLoggingOut(false);
    }
  }

  return (
    <DashboardLayout
      account={account}
      workspace="My workspace"
      navigation={USER_SUBPAGE_NAVIGATION}
      title={title}
      titleId={titleId}
      description={description}
      action={action}
      isLoggingOut={isLoggingOut}
      logoutError={logoutError}
      onLogout={handleLogout}
    >
      <section className={fallbackClassName}>
        {backLink}
        {children}
      </section>
    </DashboardLayout>
  );
}
