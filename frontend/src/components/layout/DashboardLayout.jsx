import ThemeSelect from '../ThemeSelect.jsx';
import { useEffect, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';
import WitnessBrand from './WitnessBrand.jsx';
import WorkspaceIcon from './WorkspaceIcon.jsx';
import AccountMenu from './AccountMenu.jsx';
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
  const [collapsed, setCollapsed] = useState(() => sessionStorage.getItem('witness.sidebar') === 'compact');
  const drawer = useRef(null);

  useEffect(() => { document.title = `${title} | WITNESS`; }, [title]);

  const currentHref = navigation.filter((item) => item.href.startsWith('/') && (location.pathname === item.href || location.pathname.startsWith(`${item.href}/`))).sort ( (a, b) => b.href.length - a.href.length)[0]?.href || activeSection;

  const isRouteHref = (href) => href.startsWith('/');

  return (
    <div className={`dashboard-shell${collapsed ? ' is-collapsed' : ''}`}>
      <aside className="dashboard-sidebar" aria-label="Main navigation">
        {location.pathname === '/admin' || location.pathname === '/espace' ? (
          <a className="dashboard-brand-link" href="#overview" aria-label="Witness overview">
            <WitnessBrand />
          </a>
        ) : (
          <Link className="dashboard-brand-link" to={account.role === 'ADMIN' ? '/admin' : '/espace'} aria-label="Witness overview">
            <WitnessBrand />
          </Link>
        )}
        <div className="dashboard-sidebar__workspace">
          <span className="dashboard-sidebar__workspace-dot" />
          <span>{workspace}</span>
        </div>
        <nav className="dashboard-navigation" aria-label="Dashboard sections">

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
              <div className="nav-entry" key={item.href}>
              {(item === navigation[0] || item === navigation[1]) && <p className="dashboard-navigation__label">
                {item === navigation[0] ? 'Workspace' : account.role === 'ADMIN' ? 'Access control' : 'Traffic analysis'}
              </p>}
              <Link
                key={item.href}
                className={className}
                to={item.href}
                title={item.label} aria-label={item.label}

                aria-current={isCurrent ? 'page' : undefined}
              >
                {content}
              </Link></div>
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
        <div className="sidebar-context"><WorkspaceIcon name="shield" className="action-icon" />
          <span>{account.role === 'ADMIN' ? 'Identity & access' : 'Network detection'}</span>
        </div>
      </aside>
      <dialog ref={drawer} className="mobile-drawer" aria-label="Workspace navigation">
        <button type="button" onClick={() => drawer.current.close()} className="navigation-toggle">
          <WorkspaceIcon name="close" className="action-icon" /> Close
        </button>
        <nav>{navigation.map(item => <Link key={item.href} className="dashboard-navigation__item"
          to={item.href} aria-current={currentHref === item.href ? 'page' : undefined}
          onClick={() => drawer.current.close()}><WorkspaceIcon name={item.icon} />{item.label}</Link>)}</nav>
      </dialog>
      <div className="dashboard-main">
        <header className="dashboard-topbar">
          <button type="button" className="navigation-toggle navigation-toggle--desktop" onClick={() => {
            sessionStorage.setItem('witness.sidebar', collapsed ? 'full' : 'compact');
            setCollapsed(!collapsed);
          }} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} aria-expanded={!collapsed}><WorkspaceIcon name="menu" className="action-icon" /></button>
          <button type="button" className="navigation-toggle navigation-toggle--mobile" onClick={() => drawer.current.showModal()} aria-label="Toggle navigation" aria-haspopup="dialog"><WorkspaceIcon name="menu" className="action-icon" /></button>
          <div className="dashboard-topbar__breadcrumb">
            <span>{workspace}</span>
            <span aria-hidden="true">/</span>
            <strong>{title}</strong>
          </div>
          <ThemeSelect />
          <div className="dashboard-topbar__account">
            <AccountMenu account={account} fullName={fullName} initials={initials} role={role} isLoggingOut={isLoggingOut} onLogout={onLogout} />
          </div>
        </header>
        <main className="dashboard-content" aria-labelledby={titleId}>
          <section className="dashboard-intro" id="overview">
            <div>
              <p className="dashboard-eyebrow">{workspace.toUpperCase()}</p>
              <h1 id={titleId} ref={headingRef} tabIndex={-1}>{title}</h1>
              <p className="dashboard-intro__description">{description}</p>
            </div>
            {action?.onClick ? (
              <button type="button" className="dashboard-primary-action" onClick={action.onClick}>
                <WorkspaceIcon name={action.icon} />{action.label}
              </button>
            ) : action && (isRouteHref(action.href) ? (
              <Link className="dashboard-primary-action" to={action.href} state={action.state}>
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
