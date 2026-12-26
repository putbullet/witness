import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import Pagination from '../components/Pagination.jsx';
import { getAuditHistory } from '../services/auditService.js';
import './WorkspacePages.css';
import './AdminAuditPage.css';

const actions = {
  CREATE: 'Created', UPDATE: 'Modified', ACTIVATE: 'Activated', DEACTIVATE: 'Deactivated',
};

function History({ query, change }) {
  const navigate = useNavigate();
  const [result, setResult] = useState(null);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    getAuditHistory(query, signal).then(data => {
      if (!signal.aborted) setResult(data);
    }).catch(error => {
      if (signal.aborted) return;
      if (error.status === 401) navigate('/login', { replace: true });
      else setResult({ error: true });
    });
    return () => controller.abort();
  }, [navigate, query]);

  if (!result) return <p role="status">Loading action history…</p>;
  if (result.error) return <div role="alert" className="empty-search">
    <p>Unable to load action history.</p>
    <button className="capture-button capture-button--secondary" onClick={() => change(query)}>Try again</button>
  </div>;
  const filtered = query.action || query.from || query.to;
  return <>
    {!result.events.length ? <p className="empty-search" role="status">
      {filtered ? 'No actions match these filters.' : 'No account actions recorded.'}
    </p> : <div className="workspace-table audit-table">
      <table aria-label="Administrative account actions">
        <thead><tr><th>Time (UTC)</th><th>Action</th><th>Result</th><th>Administrator ID</th><th>Account ID</th></tr></thead>
        <tbody>{result.events.map(event => (
          <tr key={[event.occurredAt, event.actorId, event.targetId, event.action].join('/')}>
            <td data-label="Time (UTC)"><time dateTime={event.occurredAt}>
              {event.occurredAt.slice(0, 19).replace('T', ' ')}
            </time></td>
            <th scope="row" data-label="Action">{actions[event.action]}</th>
            <td data-label="Result"><span className={event.outcome === 'SUCCESS' ? 'account-status is-active' : 'account-status'}>
              {event.outcome === 'SUCCESS' ? 'Success' : 'Failure'}
            </span></td>
            <td data-label="Administrator ID"><code>{event.actorId ?? 'Unavailable'}</code></td>
            <td data-label="Account ID"><code>{event.targetId ?? 'Unavailable'}</code></td>
          </tr>
        ))}</tbody>
      </table>
    </div>}
    {(result.events.length > 0 || query.page > 0) && <Pagination label="History pages"
      page={query.page} size={10} count={result.events.length} hasNext={result.hasNext}
      onPage={page => change({ ...query, page })} />}
  </>;
}

export default function AdminAuditPage() {
  const [request, setRequest] = useState({ query: { page: 0 }, revision: 0 });
  const [invalid, setInvalid] = useState(false);
  function change(query) {
    setInvalid(false);
    setRequest(current => ({ query, revision: current.revision + 1 }));
  }
  function apply(event) {
    event.preventDefault();
    const filters = Object.fromEntries(new FormData(event.currentTarget));
    if (filters.from && filters.to && filters.from > filters.to) {
      setInvalid(true);
      return;
    }
    change({ ...filters, page: 0 });
  }
  return <UserPageShell title="Action history" titleId="audit-title"
    description="Administrative changes to user accounts, newest first. Dates and times are in UTC.">
    <form className="audit-filters" onSubmit={apply} onReset={() => change({ page: 0 })}>
      <label>Action<select name="action">
        <option value="">All actions</option>
        {Object.entries(actions).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></label>
      <label>From<input name="from" type="date" max="9999-12-31" /></label>
      <label>To<input name="to" type="date" max="9999-12-31" /></label>
      <button type="submit" className="capture-button capture-button--primary">Apply filters</button>
      <button type="reset" className="capture-button capture-button--secondary">Reset filters</button>
    </form>
    {invalid && <p role="alert">The start date must be on or before the end date.</p>}
    <History key={request.revision} query={request.query} change={change} />
  </UserPageShell>;
}
