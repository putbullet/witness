import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { getAnalysisHistory } from '../services/analysisHistoryService.js';
import './AnalysisHistoryPage.css';

const statusLabels = {
  PENDING: 'Queued',
  RUNNING: 'Running',
  COMPLETED: 'Completed',
  FAILED: 'Failed',
};
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const historyPath = '/espace/analyses';

function History({ page }) {
  const navigate = useNavigate();
  const [history, setHistory] = useState(null);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    getAnalysisHistory({ page, signal: controller.signal })
      .then((response) => {
        if (!controller.signal.aborted) setHistory(response);
      })
      .catch((failure) => {
        if (controller.signal.aborted) return;
        if (failure.status === 401) {
          navigate('/login', { replace: true });
        } else {
          setError(failure instanceof SyntaxError
            ? 'The server returned unexpected analysis history.'
            : failure.message);
        }
      });
    return () => controller.abort();
  }, [page, navigate, attempt]);

  if (error) {
    return (
      <div>
        <p role="alert">{error}</p>
        <button type="button" onClick={() => {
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
    return page === 0
      ? <p>No analyses yet. Your analyses will appear here after you start one.</p>
      : <p>This page has no analyses. <Link to={historyPath}>Go to the first page</Link></p>;
  }

  return (
    <>
      <div className="analysis-history__table" role="region" aria-label="Analysis history table" tabIndex={0}>
        <table>
          <thead>
            <tr>
              <th scope="col">Capture</th>
              <th scope="col">Requested</th>
              <th scope="col">Status</th>
              <th scope="col">Results</th>
            </tr>
          </thead>
          <tbody>
            {history.analyses.map(({ id, captureName, createdAt, status }) => {
              const name = captureName || 'Capture unavailable';
              const requestedAt = dateTime.format(new Date(createdAt));
              return (
                <tr key={id}>
                  <th scope="row">{name}</th>
                  <td><time dateTime={createdAt}>{requestedAt}</time></td>
                  <td>
                    <span className={`analysis-history__status analysis-history__status--${status.toLowerCase()}`}>
                      {statusLabels[status]}
                    </span>
                  </td>
                  <td>
                    {status === 'COMPLETED' && (
                      <Link to={`${historyPath}/${encodeURIComponent(id)}/results`}
                        state={{ historyPage: page }}
                        aria-label={`View results for ${name}, requested ${requestedAt}`}>
                        View results
                      </Link>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {(page > 0 || history.hasNext) && (
        <nav className="analysis-history__pagination" aria-label="History pages">
          {page > 0 && <Link to={`${historyPath}?page=${page - 1}`}>Newer analyses</Link>}
          <span>Page {page + 1}</span>
          {history.hasNext && <Link to={`${historyPath}?page=${page + 1}`}>Older analyses</Link>}
        </nav>
      )}
    </>
  );
}

export default function AnalysisHistoryPage() {
  const [search] = useSearchParams();
  const pageParam = search.get('page') ?? '0';
  const page = Number(pageParam);
  const validPage = /^\d+$/.test(pageParam) && Number.isSafeInteger(page);

  return (
    <main className="analysis-history" aria-labelledby="analysis-history-title">
      <Link to="/espace">Back to workspace</Link>
      <h1 id="analysis-history-title">Analysis history</h1>
      {validPage ? <History key={page} page={page} /> : <p role="alert">The requested history page is invalid.</p>}
    </main>
  );
}
