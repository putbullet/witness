import { useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router';
import DashboardLayout from './DashboardLayout.jsx';
import { logout } from '../../services/sessionService.js';

const USER_SUBPAGE_NAVIGATION = [
  { label: 'Overview', href: '/espace', icon: 'overview' },
  { label: 'My captures', href: '/espace/captures', icon: 'files' },
  { label: 'Analysis history', href: '/espace/analyses', icon: 'history' },
];
const ADMIN_NAVIGATION = [
  { label: 'Overview', href: '/admin', icon: 'overview' },
  { label: 'User accounts', href: '/admin/users', icon: 'users' },
  { label: 'Analysis history', href: '/admin/analyses', icon: 'history' },
  { label: 'Service availability', href: '/admin/services', icon: 'shield' },
  { label: 'Model evaluation', href: '/admin/evaluations', icon: 'metrics' },
  { label: 'Model information', href: '/admin/models', icon: 'model' },
  { label: 'Action history', href: '/admin/audit', icon: 'history' },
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
      workspace={account.role === 'ADMIN' ? 'Administration' : 'My workspace'}
      navigation={account.role === 'ADMIN' ? ADMIN_NAVIGATION : USER_SUBPAGE_NAVIGATION}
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
