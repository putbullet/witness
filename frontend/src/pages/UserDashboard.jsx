import Distribution from '../components/Distribution.jsx';
import { getAnalysisResults } from '../services/analysisResultsService.js';
import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import DashboardLayout from '../components/layout/DashboardLayout.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { listCaptures } from '../services/captureService.js';
import { getAnalysisHistory } from '../services/analysisHistoryService.js';
import './WorkspacePages.css';

const navigation = [
  { label: 'Overview', href: '/espace', icon: 'overview' },
  { label: 'My captures', href: '/espace/captures', icon: 'files' },
  { label: 'Analysis history', href: '/espace/analyses', icon: 'history' },
];

export default function UserDashboard(props) {
  const navigate = useNavigate();
  const [state, setState] = useState({ captures: null, history: null, error: '' });
  useEffect(() => {
    const controller = new AbortController();
    Promise.all([listCaptures({ signal: controller.signal }), getAnalysisHistory({ page: 0, tenRows: true, signal: controller.signal })])
      .then(([captures, history]) => { if (!controller.signal.aborted) setState({ captures, history, error: '' }); })
      .catch((error) => { if (controller.signal.aborted) return; if (error.status === 401) navigate('/login', { replace: true }); else setState({ captures: null, history: null, error: error.message }); });
    return () => controller.abort();
  }, [navigate]);
  const jobs = state.history?.analyses || [];
  const latest = jobs.find(job => job.status === 'COMPLETED');
  const count = status => jobs.filter(job => job.status === status).length;
  const validated = state.captures?.filter(file => file.status === 'AVAILABLE').length;
  const pending = state.captures?.filter(file => ['VALIDATING', 'PENDING_VALIDATION'].includes(file.status)).length;
  const failed = state.captures?.filter(file => ['REJECTED', 'VALIDATION_FAILED'].includes(file.status)).length;
  return (
    <DashboardLayout
      {...props}
      workspace="My workspace"
      navigation={navigation}
      title="User dashboard"
      description="All personal captures and the latest history page (up to 10 analyses)."
      action={{ href: '/espace/captures', label: 'Import capture', icon: 'upload', state: { importCapture: true } }}
    >
      {state.error ? <p role="alert">{state.error}</p> : !state.history ? <p role="status">Loading workspace…</p> : <>
        <dl className="metric-strip jobs">
          <div><dt>Personal captures</dt><dd>{state.captures.length}</dd><small>{validated} ready</small></div>
          <div><dt>Recent analyses</dt><dd>{jobs.length}</dd></div>
          <div><dt>Completed</dt><dd>{count('COMPLETED')}</dd></div>
          <div><dt>Pending / Running</dt><dd>{count('PENDING') + count('RUNNING')}</dd></div>
          <div><dt>Failed</dt><dd>{count('FAILED')}</dd></div>
        </dl>
        <div className="security-grid">
          {latest ? <LatestResults job={latest} /> : <section className="insight">
            <h2>Observation distribution</h2><p>No completed analysis on the latest history page.</p>
          </section>}

          <Distribution title="Capture validation" scope="All personal captures" segments={[
            ['Ready', validated, 'var(--color-success)'], ['In progress', pending, 'var(--warning)'], ['Rejected / failed', failed, 'var(--color-danger)'],
            ...(state.captures.length > validated + pending + failed ? [['Other', state.captures.length - validated - pending - failed, '#8c9fb9']] : []),
          ]}>
            <Link className="dashboard-primary-action" to="/espace/captures">
              <WorkspaceIcon name="files" />Browse captures
            </Link>
          </Distribution>
        </div>
        <section className="insight recent-table">
          <h2>Recent analyses</h2>
          {!jobs.length ? <p>No analyses yet. Start an analysis from a validated capture.</p> :
            <div className="workspace-table" role="region" aria-label="Recent activity" tabIndex={0}>
              <table><thead><tr><th>Capture</th><th>Requested</th><th>Status</th><th>Results</th></tr></thead>
                <tbody>{jobs.slice(0, 5).map(job => <tr key={job.id}>
                  <th scope="row"><WorkspaceIcon name="files" className="action-icon" /> {job.captureName || 'Capture unavailable'}</th>
                  <td>{new Date(job.createdAt).toLocaleString()}</td>
                  <td><span className={`analysis-history__status analysis-history__status--${job.status.toLowerCase()}`}>{job.status}</span></td>
                  <td>{job.status === 'COMPLETED' ? <ResultLink job={job} /> : '—'}</td>
                </tr>)}</tbody>
              </table>
            </div>}
          <Link className="action-link" to="/espace/analyses"><WorkspaceIcon name="history" className="action-icon" />View analysis history</Link>
        </section>
      </>}
    </DashboardLayout>
  );
}

function ResultLink({ job }) {
  return <Link className="action-link" to={`/espace/analyses/${job.id}/results`}
    state={{ captureName: job.captureName, createdAt: job.createdAt, historyPage: 0 }}><WorkspaceIcon name="view" className="action-icon" />View results</Link>;
}

function LatestResults({ job }) {
  const navigate = useNavigate();
  const [results, setResults] = useState(null);
  useEffect(() => {
    const controller = new AbortController();
    getAnalysisResults({ analysisId: job.id, page: 0, signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) setResults(data); })
      .catch(error => {
        if (controller.signal.aborted) return;
        if (error.status === 401) navigate('/login', { replace: true });
        else setResults(false);
      });
    return () => controller.abort();
  }, [job.id, navigate]);
  if (!results) return <section className="insight"><h2>Observation distribution</h2>
    <p role="status">{results === null ? 'Loading results…' : 'Results unavailable.'}</p></section>;
  return <Distribution title="Latest completed analysis" scope={`${job.captureName || job.id} · ${results.totalFlows.toLocaleString()} observations`}
    segments={[['Normal', results.benignFlows, 'var(--color-success)'], ['Suspicious', results.maliciousFlows, 'var(--color-danger)']]}>
    <ResultLink job={job} />
  </Distribution>;
}
