import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import WitnessBrand from './WitnessBrand.jsx';
import WorkspaceIcon from './WorkspaceIcon.jsx';
import './DashboardLayout.css';

export default function DashboardLayout({
  account,
  workspace,
  navigation,
  title,
  titleId = 'account-title',
  description,
  headingRef,
  action,
  isLoggingOut,
  logoutError,
  onLogout,
  children,
}) {
  const fullName = `${account.firstName} ${account.lastName}`.trim() || account.email;
  const initials = `${account.firstName?.[0] ?? ''}${account.lastName?.[0] ?? ''}`
    .toUpperCase() || account.email[0].toUpperCase();
  const role = account.role === 'ADMIN' ? 'Administrator' : 'User';
  const location = useLocation();
  const [activeSection, setActiveSection] = useState(navigation[0].href);

  const currentHref = location.pathname.startsWith('/espace/analyses')
    ? '/espace/analyses'
    : activeSection;

  const isRouteHref = (href) => href.startsWith('/');

  return (
    <div className="dashboard-shell">
      <aside className="dashboard-sidebar" aria-label="Main navigation">
        {location.pathname === '/admin' || location.pathname === '/espace' ? (
          <a className="dashboard-brand-link" href="#overview" aria-label="Witness overview">
            <WitnessBrand />
          </a>
        ) : (
          <Link className="dashboard-brand-link" to="/espace" aria-label="Witness overview">
            <WitnessBrand />
          </Link>
        )}
        <div className="dashboard-sidebar__workspace">
          <span className="dashboard-sidebar__workspace-dot" />
          <span>{workspace}</span>
        </div>
        <nav className="dashboard-navigation" aria-label="Dashboard sections">
          <p className="dashboard-navigation__label">WORKSPACE</p>
          {navigation.map((item) => {
            const isCurrent = currentHref === item.href;
            const className = `dashboard-navigation__item${isCurrent ? ' is-current' : ''}`;
            const content = (
              <>
                <WorkspaceIcon name={item.icon} />
                <span>{item.label}</span>
              </>
            );
            return isRouteHref(item.href) ? (
              <Link
                key={item.href}
                className={className}
                to={item.href}
                aria-current={isCurrent ? 'page' : undefined}
              >
                {content}
              </Link>
            ) : (
              <a
                key={item.href}
                className={className}
                href={item.href}
                aria-current={isCurrent ? 'location' : undefined}
                onClick={() => setActiveSection(item.href)}
              >
                {content}
              </a>
            );
          })}
        </nav>
        <div className="dashboard-sidebar__footer">
          <div className="dashboard-sidebar__profile">
            <span className="dashboard-avatar dashboard-avatar--sidebar" aria-hidden="true">{initials}</span>
            <span className="dashboard-sidebar__profile-copy">
              <strong>{fullName}</strong>
              <small>{role}</small>
            </span>
          </div>
          <button
            className="dashboard-signout"
            type="button"
            onClick={onLogout}
            disabled={isLoggingOut}
            aria-busy={isLoggingOut}
          >
            <WorkspaceIcon name="logout" />
            <span>{isLoggingOut ? 'Signing out…' : 'Sign out'}</span>
          </button>
        </div>
      </aside>
      <div className="dashboard-main">
        <header className="dashboard-topbar">
          <div className="dashboard-topbar__breadcrumb">
            <span>Witness</span>
            <span aria-hidden="true">/</span>
            <strong>{workspace}</strong>
          </div>
          <div className="dashboard-topbar__account">
            <span className="dashboard-topbar__account-copy">
              <strong>{fullName}</strong>
              <small>{role === 'Administrator' ? 'Workspace administrator' : account.email}</small>
            </span>
            <span className="dashboard-avatar" role="img" aria-label={`Signed in as ${fullName}`}>
              {initials}
            </span>
          </div>
        </header>
        <main className="dashboard-content" aria-labelledby={titleId}>
          <section className="dashboard-intro" id="overview">
            <div>
              <p className="dashboard-eyebrow">{workspace.toUpperCase()}</p>
              <h1 id={titleId} ref={headingRef} tabIndex={-1}>{title}</h1>
              <p className="dashboard-intro__description">{description}</p>
            </div>
            {action && (isRouteHref(action.href) ? (
              <Link className="dashboard-primary-action" to={action.href}>
                <WorkspaceIcon name={action.icon} />
                <span>{action.label}</span>
              </Link>
            ) : (
              <a className="dashboard-primary-action" href={action.href}>
                <WorkspaceIcon name={action.icon} />
                <span>{action.label}</span>
              </a>
            ))}
          </section>
          {logoutError && <p className="dashboard-error" role="alert">{logoutError}</p>}
          {children}
          <footer className="dashboard-content-footer">
            <span>WITNESS</span>
            <span>{workspace.endsWith('workspace') ? workspace : `${workspace} workspace`}</span>
          </footer>
        </main>
      </div>
    </div>
  );
}
