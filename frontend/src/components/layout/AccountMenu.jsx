import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import WorkspaceIcon from './WorkspaceIcon.jsx';

export default function AccountMenu({ account, fullName, initials, role, isLoggingOut, onLogout }) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef(null);
  const triggerRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    function onPointerDown(event) {
      if (!containerRef.current?.contains(event.target)) setOpen(false);
    }
    function onKeyDown(event) {
      if (event.key === 'Escape') {
        setOpen(false);
        triggerRef.current?.focus();
      }
    }
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return <div className="sidebar-account-menu" ref={containerRef}>
    <button ref={triggerRef} type="button" className="dashboard-sidebar__profile" aria-label={`Account menu for ${fullName}`} aria-expanded={open} aria-controls="sidebar-account-menu" onClick={() => setOpen((value) => !value)}>
      <span className="dashboard-avatar dashboard-avatar--sidebar" aria-hidden="true">{initials}</span>
      <span className="dashboard-sidebar__profile-copy"><strong>{fullName}</strong><small>{role}</small></span>
      <WorkspaceIcon name="chevron" className="action-icon sidebar-account-menu__chevron" />
    </button>
    {open && <div className="sidebar-account-menu__panel" id="sidebar-account-menu">
      <div className="sidebar-account-menu__identity"><strong>{fullName}</strong><small>{account.email}</small><small>{role}</small></div>
      <Link className="sidebar-account-menu__item" to={account.role === 'ADMIN' ? '/admin/profile' : '/espace/profile'} onClick={() => setOpen(false)}><WorkspaceIcon name="person" className="action-icon" />My profile</Link>
      {account.role === 'ADMIN' && <Link className="sidebar-account-menu__item" to="/admin/users" onClick={() => setOpen(false)}><WorkspaceIcon name="users" className="action-icon" />Manage users</Link>}
      <button className="sidebar-account-menu__item sidebar-account-menu__logout" type="button" onClick={onLogout} disabled={isLoggingOut} aria-busy={isLoggingOut}><WorkspaceIcon name="logout" className="action-icon" />{isLoggingOut ? 'Signing out…' : 'Sign out'}</button>
    </div>}
  </div>;
}
