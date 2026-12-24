import Distribution from '../components/Distribution.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import DashboardLayout from '../components/layout/DashboardLayout.jsx';
import { listUsers } from '../services/userManagementService.js';
import './WorkspacePages.css';

const navigation = [
  { label: 'Overview', href: '/admin', icon: 'overview' },
  { label: 'User accounts', href: '/admin/users', icon: 'users' },
  { label: 'Service availability', href: '/admin/services', icon: 'shield' },
];

export default function AdminDashboard(props) {
  const navigate = useNavigate();
  const [state, setState] = useState({ users: null, error: '' });
  useEffect(() => {
    const controller = new AbortController();
    listUsers({ signal: controller.signal }).then((users) => { if (!controller.signal.aborted) setState({ users, error: '' }); })
      .catch((error) => { if (controller.signal.aborted) return; if (error.status === 401) navigate('/login', { replace: true }); else setState({ users: null, error: error.message }); });
    return () => controller.abort();
  }, [navigate]);
  const users = state.users || [];
  const active = users.filter(user => user.active).length;
  const recent = users.filter(user => Number.isFinite(Date.parse(user.createdAt)))
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, 5);
  return (
    <DashboardLayout
      {...props}
      workspace="Administration"
      navigation={navigation}
      title="Admin dashboard"
      description="Manage access to your Witness workspace."
      action={{ href: '/admin/users', label: 'Create user', icon: 'userPlus', state: { create: true } }}
    >
      {state.error ? <p role="alert">{state.error}</p> : !state.users ? <p role="status">Loading accounts…</p> : <>
        <dl className="metric-strip">
          <div><dt>Total users</dt><dd>{users.length}</dd></div>
          <div><dt>Active</dt><dd>{active}</dd></div>
          <div><dt>Inactive</dt><dd>{users.length - active}</dd></div>
        </dl>
        <div className="overview-grid">
          <Distribution title="Account status" scope="All managed USER accounts" segments={[
            ['Active', active, 'var(--color-success)'], ['Inactive', users.length - active, '#8c9fb9'],
          ]}>
            <Link to="/admin/users" className="dashboard-primary-action">
              <WorkspaceIcon name="users" />Manage users
            </Link>
          </Distribution>
          <section className="insight">
            <h2>Recent accounts</h2><p>Latest registrations with a creation date</p>
            {!recent.length && <p>No dated accounts available.</p>}
            {recent.map(user => <div className="record" key={user.id}>
              <span className="initials" aria-hidden="true">{user.firstName[0]}{user.lastName[0]}</span>
              <div><strong>{user.firstName} {user.lastName}</strong><small>{user.email}</small></div>
              <time>{new Date(user.createdAt).toLocaleDateString()}</time>
              <span className={`account-status ${user.active ? 'is-active' : ''}`}>{user.active ? 'Active' : 'Inactive'}</span>
            </div>)}
            <Link to="/admin/users">Go to user management →</Link>
          </section>
        </div>
      </>}
    </DashboardLayout>
  );
}
