import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { requestGlobalImportance, retrieveGlobalImportance } from '../services/explanationService.js';
import ShapContributionChart from './ShapContributionChart.jsx';
import WorkspaceIcon from './layout/WorkspaceIcon.jsx';
import './GlobalImportancePanel.css';

export default function GlobalImportancePanel({ results }) {
  const navigate = useNavigate();
  const [scope, setScope] = useState('ALL_FLOWS');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(results?.analysisId && results?.totalFlows > 0 ? 'retrieving' : false);
  const [retrieved, setRetrieved] = useState(false);
  const [error, setError] = useState('');
  const pending = useRef(null);

  useEffect(() => () => pending.current?.abort(), []);

  useEffect(() => {
    if (!results?.analysisId || results.totalFlows === 0) {
      return;
    }
    const controller = new AbortController();
    pending.current = controller;
    const timer = setTimeout(() => {
      if (pending.current !== controller) return;
      controller.abort();
      pending.current = null;
      setLoading(false);
    }, 16000);
    retrieveGlobalImportance(
      { analysisId: results.analysisId, modelVersionId: results.modelVersionId, modelVersion: results.modelVersion },
      { signal: controller.signal },
    ).then((saved) => {
      if (pending.current !== controller || controller.signal.aborted) return;
      if (saved) {
        setResult(saved);
        setScope(saved.scope);
        setRetrieved(true);
      }
    }).catch((failure) => {
      if (pending.current !== controller || controller.signal.aborted) return;
      if (failure.status === 401) navigate('/login', { replace: true });
      else setError(failure.message || 'Unable to load saved global feature importance.');
    }).finally(() => {
      clearTimeout(timer);
      if (pending.current === controller) {
        pending.current = null;
        setLoading(false);
      }
    });
    return () => { clearTimeout(timer); controller.abort(); };
  }, [results.analysisId, results.modelVersionId, results.modelVersion, results.totalFlows, navigate]);

  function clear() {
    pending.current?.abort();
    pending.current = null;
    setLoading(false);
    setError('');
  }

  async function computeGlobal() {
    if (pending.current && loading !== 'retrieving') return;
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setLoading('calculating');
    setError('');
    setRetrieved(false);
    const timer = setTimeout(() => {
      if (pending.current !== controller) return;
      controller.abort();
      pending.current = null;
      setLoading(false);
      setError('Global feature importance took too long. Try again later.');
    }, 16000);
    try {
      const response = await requestGlobalImportance(
        {
          analysisId: results.analysisId,
          modelVersionId: results.modelVersionId,
          modelVersion: results.modelVersion,
          scope,
          sampleSize: 150,
        },
        { signal: controller.signal },
      );
      if (pending.current === controller && !controller.signal.aborted) {
        setResult(response);
      }
    } catch (failure) {
      if (pending.current !== controller) return;
      if (failure.status === 401) navigate('/login', { replace: true });
      else if (failure.name !== 'AbortError') setError(failure.message || 'Unable to compute global feature importance.');
    } finally {
      clearTimeout(timer);
      if (pending.current === controller) {
        pending.current = null;
        setLoading(false);
      }
    }
  }

  const noMalicious = !results.maliciousFlows;
  return (
    <section className="global-importance-panel" aria-labelledby="global-importance-title">
      <div className="global-importance-panel__header">
        <div>
          <h2 id="global-importance-title">Global feature importance</h2>
          <p className="global-importance-panel__intro">
            Aggregate mean(|SHAP|) importance across sampled flows in this capture. Summarizes overall model sensitivity, not individual causality.
          </p>
        </div>
        <div className="global-importance-panel__controls">
          <label className="global-importance-panel__field">
            <span>Population scope</span>
            <select
              aria-label="Global importance scope"
              value={scope}
              onChange={(event) => { setScope(event.target.value); setError(''); }}
            >
              <option value="ALL_FLOWS">All analyzed flows</option>
              <option value="MALICIOUS_FLOWS" disabled={noMalicious}>
                Suspicious flows only{noMalicious ? ' (none)' : ''}
              </option>
            </select>
          </label>
          <button
            type="button"
            className="capture-button capture-button--primary"
            disabled={loading === 'calculating' || results.totalFlows === 0}
            onClick={computeGlobal}
          >
            <WorkspaceIcon name="view" className="action-icon" />
            {result ? 'Recompute global SHAP' : 'Analyze global importance'}
          </button>
        </div>
      </div>

      {loading && (
        <div className="explanation-panel__message" role="status">
          {loading === 'retrieving' ? 'Checking saved global SHAP ranking…' : 'Computing mean(|SHAP|) across flow sample…'}{' '}
          <button
            className="capture-button capture-button--outline capture-button--compact"
            type="button"
            onClick={() => { clear(); setError('Global importance request cancelled.'); }}
          >
            Cancel
          </button>
        </div>
      )}
      {error && <p className="explanation-panel__message explanation-panel__message--error" role="alert">{error}</p>}
      {!loading && !error && !result && (
        <p className="explanation-panel__message">
          Global SHAP feature importance has not been computed for this analysis yet. Choose a population scope and run Analyze global importance.
        </p>
      )}
      {result && (
        <>
          {retrieved && <p className="global-importance-panel__saved" role="status">Saved global SHAP importance retrieved.</p>}
          <ShapContributionChart globalImportance={result} />
        </>
      )}
    </section>
  );
}
