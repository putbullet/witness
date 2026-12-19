import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import DashboardLayout from '../components/layout/DashboardLayout.jsx';
import { listUsers } from '../services/userManagementService.js';
import './WorkspacePages.css';

const navigation = [
  { label: 'Overview', href: '/admin', icon: 'overview' },
  { label: 'User accounts', href: '/admin/users', icon: 'users' },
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
  return (
    <DashboardLayout
      {...props}
      workspace="Administration"
      navigation={navigation}
      title="Admin dashboard"
      description="Manage access to your Witness workspace."
      action={{ href: '/admin/users', label: 'Manage users', icon: 'users' }}
    >
      <section className="workspace-panel">
        <h2>Managed user accounts</h2><p>Accounts with the USER role that you can manage.</p>
        {state.error ? <p role="alert">{state.error}</p> : !state.users ? <p role="status">Loading accounts…</p> : <dl className="workspace-stats"><div><dt>Total users</dt><dd>{state.users.length}</dd></div><div><dt>Active</dt><dd>{state.users.filter((user) => user.active).length}</dd></div><div><dt>Inactive</dt><dd>{state.users.filter((user) => !user.active).length}</dd></div></dl>}
        <Link to="/admin/users">Go to user management</Link>
      </section>
    </DashboardLayout>
  );
}
