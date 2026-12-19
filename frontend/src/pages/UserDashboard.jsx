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
    Promise.all([listCaptures({ signal: controller.signal }), getAnalysisHistory({ page: 0, signal: controller.signal })])
      .then(([captures, history]) => { if (!controller.signal.aborted) setState({ captures, history, error: '' }); })
      .catch((error) => { if (controller.signal.aborted) return; if (error.status === 401) navigate('/login', { replace: true }); else setState({ captures: null, history: null, error: error.message }); });
    return () => controller.abort();
  }, [navigate]);
  return (
    <DashboardLayout
      {...props}
      workspace="My workspace"
      navigation={navigation}
      title="User dashboard"
      description="Your network captures, all in one place."
      action={{ href: '/espace/captures', label: 'My captures', icon: 'files' }}
    >
      <section className="workspace-panel"><h2>Workspace overview</h2>
        {state.error ? <p role="alert">{state.error}</p> : !state.history ? <p role="status">Loading workspace…</p> : <>
          <dl className="workspace-stats"><div><dt>Personal captures</dt><dd>{state.captures.length}</dd></div><div><dt>Recent analyses</dt><dd>{state.history.analyses.length}{state.history.hasNext ? '+' : ''}</dd></div></dl>
          <h3>Recent analyses</h3>{state.history.analyses.length === 0 ? <p>No analyses yet.</p> : <ul className="recent-analyses">{state.history.analyses.slice(0, 5).map((analysis) => <li key={analysis.id}><span>{analysis.captureName || 'Capture unavailable'}</span><strong>{analysis.status}</strong></li>)}</ul>}
        </>}
        <div className="quick-links"><Link className="workspace-action workspace-action--primary" to="/espace/captures"><WorkspaceIcon name="upload" className="action-icon" />Import a capture</Link><Link className="workspace-action workspace-action--secondary" to="/espace/analyses"><WorkspaceIcon name="history" className="action-icon" />View analysis history</Link></div>
      </section>
    </DashboardLayout>
  );
}
