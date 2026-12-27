import Distribution from '../components/Distribution.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import DashboardLayout from '../components/layout/DashboardLayout.jsx';
import { listUsers } from '../services/userManagementService.js';
import { getAccountStatistics, getAccountStatisticsCsv } from '../services/accountStatisticsService.js';
import { getStatistics } from '../services/statisticsService.js';
import './WorkspacePages.css';
import './AdminDashboard.css';

const navigation = [
  { label: 'Overview', href: '/admin', icon: 'overview' },
  { label: 'User accounts', href: '/admin/users', icon: 'users' },
  { label: 'Analysis history', href: '/admin/analyses', icon: 'history' },
  { label: 'Service availability', href: '/admin/services', icon: 'shield' },
  { label: 'Model evaluation', href: '/admin/evaluations', icon: 'metrics' },
  { label: 'Model information', href: '/admin/models', icon: 'model' },
  { label: 'Action history', href: '/admin/audit', icon: 'history' },
];

const groups = [
  {
    title: 'Accounts', scope: 'Administrators and users',
    rows: [['active', 'Active', 'success'], ['inactive', 'Inactive', 'muted']],
  },
  {
    title: 'Model predictions', scope: 'Flows from completed analyses · Suspicious predictions are not confirmed attacks.',
    rows: [['normal', 'Normal', 'success'], ['suspicious', 'Suspicious', 'warning']],
  },
  {
    title: 'Captures', scope: 'All capture records, including deleted files',
    rows: [
      ['waiting', 'Pending validation'], ['validating', 'Validating'],
      ['available', 'Available', 'success'], ['rejected', 'Rejected', 'danger'],
      ['validationFailed', 'Validation failed', 'warning'], ['deleted', 'Deleted', 'muted'],
    ],
  },
  {
    title: 'Analyses', scope: 'All analysis requests',
    rows: [
      ['pending', 'Pending'], ['running', 'Running'],
      ['completed', 'Completed', 'success'], ['failed', 'Failed', 'danger'],
    ],
  },
];

function StatisticsPanel({ group, data }) {
  const { title, scope, rows } = group;
  const total = data && rows.reduce((sum, [key]) => sum + data[key], 0);
  return (
    <section className="insight admin-stat" aria-label={title}>
      <h2>{title}</h2>
      <p>{scope}</p>
      {!data ? <strong>Data unavailable</strong> : <>
        <strong className="admin-stat-total">{total.toLocaleString()}</strong>
        {total === 0 ? <p>No {title.toLowerCase()} recorded.</p> : (
          <dl>
            {rows.map(([key, label, tone]) => (
              <div key={key} data-tone={tone}>
                <dt>{label}</dt>
                <dd>
                  <span aria-hidden="true"><i style={{ width: (100 * data[key] / total) + '%' }} /></span>
                  {data[key].toLocaleString()}
                </dd>
              </div>
            ))}
          </dl>
        )}
      </>}
    </section>
  );
}

function PlatformStatistics({ retry }) {
  const navigate = useNavigate();
  const [state, setState] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    getStatistics(signal).then(data => {
      if (!signal.aborted) setState({ data });
    }).catch(error => {
      if (signal.aborted) return;
      if (error.status === 401) navigate('/login', { replace: true });
      else setState({ forbidden: error.status === 403 });
    });
    return () => controller.abort();
  }, [navigate]);

  if (!state) return <p role="status">Loading platform statistics…</p>;
  if (state.forbidden) return <p role="alert">Administrator access is required.</p>;
  const available = groups.filter(group => group.rows.every(([key]) =>
    Number.isSafeInteger(state.data?.[key]) && state.data[key] >= 0));
  return <>
    {available.length < groups.length && (
      <div className="admin-stat-error" role="alert">
        {available.length ? 'Some statistics are unavailable.' : 'Unable to load platform statistics.'}
        <button type="button" onClick={retry}>Try again</button>
      </div>
    )}
    {available.length > 0 && (
      <div className="overview-grid balanced">
        {groups.map(group => <StatisticsPanel key={group.title} group={group}
          data={available.includes(group) ? state.data : null} />)}
      </div>
    )}
  </>;
}

export default function AdminDashboard(props) {
  const navigate = useNavigate();
  const [state, setState] = useState({ users: null, statistics: null, error: '' });
  const [exportError, setExportError] = useState('');
  const [exporting, setExporting] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([listUsers({ signal: controller.signal }), getAccountStatistics(controller.signal)])
      .then(([users, statistics]) => {
        if (!controller.signal.aborted) setState({ users, statistics, error: '' });
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        if (error.status === 401) navigate('/login', { replace: true });
        else setState({ users: null, statistics: null, error: error.message });
      });
    return () => controller.abort();
  }, [navigate]);

  async function exportCsv() {
    setExportError('');
    setExporting(true);
    try {
      const file = await getAccountStatisticsCsv(state.statistics.snapshot);
      const url = URL.createObjectURL(file);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'witness-account-statistics.csv';
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      if (error.status === 401) navigate('/login', { replace: true });
      else setExportError(error.message);
    } finally {
      setExporting(false);
    }
  }

  const users = state.users || [];
  const recent = users.filter(user => Number.isFinite(Date.parse(user.createdAt)))
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, 5);

  return (
    <DashboardLayout
      {...props}
      workspace="Administration"
      navigation={navigation}
      title="Admin dashboard"
      description="Manage access to your Witness workspace and review platform status."
      action={{ href: '/admin/users', label: 'Create user', icon: 'userPlus', state: { create: true } }}
    >
      {state.error ? <p role="alert">{state.error}</p> : !state.users ? <p role="status">Loading accounts…</p> : <>
        <p>Account statistics period: {state.statistics.period}</p>
        <dl className="metric-strip">
          <div><dt>Total users</dt><dd>{state.statistics.total}</dd></div>
          <div><dt>Active</dt><dd>{state.statistics.active}</dd></div>
          <div><dt>Inactive</dt><dd>{state.statistics.inactive}</dd></div>
        </dl>
        {!state.statistics.total && <p>No managed user accounts. The export contains zero counts.</p>}
        <button className="dashboard-primary-action" type="button" disabled={exporting} onClick={exportCsv}>
          {exporting ? 'Preparing CSV…' : 'Export account statistics CSV'}
        </button>
        {exportError && <p role="alert">{exportError}</p>}
        <div className="overview-grid">
          <Distribution title="Account status" scope="All managed USER accounts" segments={[
            ['Active', state.statistics.active, 'var(--color-success)'], ['Inactive', state.statistics.inactive, '#8c9fb9'],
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
      <PlatformStatistics key={attempt} retry={() => setAttempt(value => value + 1)} />
    </DashboardLayout>
  );
}
