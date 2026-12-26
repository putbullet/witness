import SearchField from '../components/SearchField.jsx';
import useServerSearch from '../components/useServerSearch.js';
import { PAGE_SIZE } from '../services/displayPages.js';
import Pagination from '../components/Pagination.jsx';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { getAnalysisHistory } from '../services/analysisHistoryService.js';
import './AnalysisHistoryPage.css';

const HISTORY_POLL_INTERVAL_MS = 2500;
const statusLabels = {
  PENDING: 'Queued',
  RUNNING: 'Running',
  COMPLETED: 'Completed',
  FAILED: 'Failed',
};
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

function History({ page, term, admin, historyPath }) {
  const navigate = useNavigate();
  const [history, setHistory] = useState(null);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let timeoutId;
    const load = () => {
      getAnalysisHistory({ page, term, admin, tenRows: true, signal: controller.signal })
        .then((response) => {
          if (!controller.signal.aborted) {
            setError('');
            setHistory(response);
            if (response.analyses.some(({ status }) => status === 'PENDING' || status === 'RUNNING')) {
              timeoutId = window.setTimeout(load, HISTORY_POLL_INTERVAL_MS);
            }
          }
        })
        .catch((failure) => {
          if (controller.signal.aborted) return;
          if (failure.status === 401) {
            navigate('/login', { replace: true });
          } else {
            setError(failure instanceof SyntaxError ? 'The server returned unexpected analysis history.' : failure.message);
          }
        });
    };

    load();
    return () => {
      controller.abort();
      window.clearTimeout(timeoutId);
    };
  }, [page, navigate, attempt, term, admin]);

  const hasActiveAnalysis = Boolean(
    history?.analyses?.some(({ status }) => status === 'PENDING' || status === 'RUNNING'),
  );

  if (error) {
    return (
      <div>
        <p role="alert">{error}</p>
        <button className="capture-button capture-button--secondary" type="button" onClick={() => {
          setError('');
          setAttempt((current) => current + 1);
        }}>
          Try again
        </button>
      </div>
    );
  }
  if (!history) return <p role="status">Loading analyses…</p>;
  if (history.analyses.length === 0) {
    if (admin && page === 0) return <p className="capture-empty">No analyses have been requested yet.</p>;
    if (term && page === 0) return <p className="empty-search">No analyses match this capture name.</p>;
    return page === 0
      ? <p className="capture-empty"><WorkspaceIcon name="history" />No analyses yet. Your analyses will appear here after you start one. <Link to="/espace/captures">Import a capture</Link></p>
      : <p>This page has no analyses. <Link to={historyPath}>Go to the first page</Link></p>;
  }

  return (
    <>
      <div className="section-label">Analysis jobs <span>{history.analyses.length} on this page</span></div>
      <div className="analysis-history__toolbar">
        {hasActiveAnalysis && (
          <p className="analysis-history__hint" role="status">
            Refreshing automatically while queued or running analyses complete.
          </p>
        )}
        <button
          type="button"
          className="analysis-history__refresh action-with-icon"
          onClick={() => setAttempt((current) => current + 1)}
        >
          <WorkspaceIcon name="refresh" className="action-icon" />Refresh history
        </button>
      </div>
      <div className="analysis-history__table" role="region" aria-label="Analysis history table" tabIndex={0}>
        <table>
          <thead>
            <tr>
              <th scope="col">{admin ? 'Analysis ID' : 'Capture'}</th>
              <th scope="col">Requested</th>
              <th scope="col">Status</th>
              {!admin && <th scope="col">Results</th>}
            </tr>
          </thead>
          <tbody>
            {history.analyses.map(({ id, captureName, createdAt, status }) => {
              const name = captureName || 'Capture unavailable';
              const requestedAt = dateTime.format(new Date(createdAt));
              return (
                <tr key={id}>
                  <th scope="row">{admin ? id : <><WorkspaceIcon name="files" className="action-icon" />{name}</>}</th>
                  <td><time dateTime={createdAt}>{requestedAt}</time></td>
                  <td>
                    <span className={`analysis-history__status analysis-history__status--${status.toLowerCase()}`}>
                      {statusLabels[status]}
                    </span>
                  </td>
                  {!admin && <td>
                    {status === 'COMPLETED' ? (
                      <Link className="action-link" to={`${historyPath}/${encodeURIComponent(id)}/results`}
                        state={{ historyPage: page, historyTerm: term, captureName, createdAt }}
                        aria-label={`View results for ${name}, requested ${requestedAt}`}>
                        <WorkspaceIcon name="view" className="action-icon" />View results
                      </Link>
                    ) : status === 'FAILED' ? (
                      <span className="analysis-history__status-note">Execution did not complete</span>
                    ) : (
                      <span className="analysis-history__status-note">Pending completion</span>
                    )}
                  </td>}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <Pagination label="History pages" page={page} size={PAGE_SIZE} count={history.analyses.length}
        state={admin ? undefined : { term }} hasNext={history.hasNext} path={target => `${historyPath}?page=${target}`}
        previous="Newer analyses" next="Older analyses" />
    </>
  );
}

export default function AnalysisHistoryPage({ admin = false }) {
  const query = useServerSearch();
  const [search] = useSearchParams();
  const pageParam = search.get('page') ?? '0';
  const page = Number(pageParam);
  const validPage = /^\d+$/.test(pageParam) && Number.isSafeInteger(page);
  const workspacePath = admin ? '/admin' : '/espace';
  const historyPath = `${workspacePath}/analyses`;

  return (
    <UserPageShell
      title={admin ? 'Platform analysis history' : 'Analysis history'}
      titleId="analysis-history-title"
      description={admin ? 'Track jobs across the platform. Status describes job execution.'
        : 'Track queued, running, completed, and failed analyses for your captures.'}
      action={admin ? undefined : { href: '/espace/captures', label: 'My captures', icon: 'files' }}
      fallbackClassName="analysis-history"
      backLink={<Link className="action-link" to={workspacePath}><WorkspaceIcon name="back" className="action-icon" />{admin ? 'Back to administration' : 'Back to workspace'}</Link>}
    >
      {!admin && <div className="workspace-toolbar">
        <SearchField label="Search history" placeholder="Capture filename" value={query.value} onChange={query.change} />
        {query.value && <button className="capture-button capture-button--secondary" onClick={query.reset}>Reset filters</button>}
      </div>}
      {!admin && query.pending ? <p role="status">Searching…</p> : validPage
        ? <History key={historyPath + page} page={page} term={admin ? '' : query.term} admin={admin} historyPath={historyPath} />
        : <p role="alert">The requested history page is invalid.</p>}
    </UserPageShell>
  );
}
