import { useState } from 'react';
import WitnessBrand from './WitnessBrand.jsx';
import WorkspaceIcon from './WorkspaceIcon.jsx';
import './DashboardLayout.css';

export default function DashboardLayout({
  account,
  workspace,
  navigation,
  title,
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
  const [activeSection, setActiveSection] = useState(navigation[0].href);

  return (
    <div className="dashboard-shell">
      <aside className="dashboard-sidebar" aria-label="Main navigation">
        <a className="dashboard-brand-link" href="#overview" aria-label="Witness overview">
          <WitnessBrand />
        </a>
        <div className="dashboard-sidebar__workspace">
          <span className="dashboard-sidebar__workspace-dot" />
          <span>{workspace}</span>
        </div>
        <nav className="dashboard-navigation" aria-label="Dashboard sections">
          <p className="dashboard-navigation__label">WORKSPACE</p>
          {navigation.map((item) => (
            <a
              key={item.href}
              className={`dashboard-navigation__item${activeSection === item.href ? ' is-current' : ''}`}
              href={item.href}
              aria-current={activeSection === item.href ? 'location' : undefined}
              onClick={() => setActiveSection(item.href)}
            >
              <WorkspaceIcon name={item.icon} />
              <span>{item.label}</span>
            </a>
          ))}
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
        <main className="dashboard-content" aria-labelledby="account-title">
          <section className="dashboard-intro" id="overview">
            <div>
              <p className="dashboard-eyebrow">{workspace.toUpperCase()}</p>
              <h1 id="account-title" ref={headingRef} tabIndex={-1}>{title}</h1>
              <p className="dashboard-intro__description">{description}</p>
            </div>
            <a className="dashboard-primary-action" href={action.href}>
              <WorkspaceIcon name={action.icon} />
              <span>{action.label}</span>
            </a>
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
