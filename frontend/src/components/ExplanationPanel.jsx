import WorkspaceIcon from './layout/WorkspaceIcon.jsx';
import WeightBar from './WeightBar.jsx';
import { useEffect, useImperativeHandle, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { requestExplanation, retrieveExplanation } from '../services/explanationService.js';
import ExplanationComparison from './ExplanationComparison.jsx';
import ExplanationContext from './ExplanationContext.jsx';
import ShapContributionChart from './ShapContributionChart.jsx';
import './ExplanationPanel.css';

function signedWeight(value) {
  if (value === 0) return '0';
  return `${value > 0 ? '+' : '−'}${String(Math.abs(value))}`;
}

function limeDirection(value) {
  if (value > 0) return 'Increases target surrogate';
  if (value < 0) return 'Decreases target surrogate';
  return 'No local effect';
}

export default function ExplanationPanel({ results, ref }) {
  const navigate = useNavigate();
  const [observationId, setObservation] = useState(results.predictions[0]?.observationId || '');
  const [method, setMethod] = useState('SHAP');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(results.predictions.length ? 'retrieving' : false);
  const [retrieved, setRetrieved] = useState(false);
  const pending = useRef(null);
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    const row = results.predictions.find((p) => p.observationId === observationId);
    if (!row) return;
    const controller = new AbortController();
    pending.current = controller;
    const timer = setTimeout(() => {
      if (pending.current !== controller) return;
      controller.abort(); pending.current = null;
      setLoading(false); setError('Retrieving the saved explanation took too long. Try again later.');
    }, 16000);
    retrieveExplanation({ ...row, analysisId: results.analysisId, modelVersionId: results.modelVersionId,
      modelVersion: results.modelVersion, method }, { signal: controller.signal }).then((saved) => {
      if (pending.current !== controller || controller.signal.aborted) return;
      setResult(saved); setRetrieved(Boolean(saved));
    }).catch((failure) => {
      if (pending.current !== controller || controller.signal.aborted) return;
      if (failure.status === 401) navigate('/login', { replace: true });
      else setError(failure.message || 'Unable to retrieve the saved explanation.');
    }).finally(() => {
      clearTimeout(timer);
      if (pending.current === controller) { pending.current = null; setLoading(false); }
    });
    return () => { clearTimeout(timer); controller.abort(); };
  }, [results, observationId, method, navigate]);

  function clear() {
    pending.current?.abort(); pending.current = null;
    setLoading(false); setResult(null); setError(''); setRetrieved(false);
  }

  useImperativeHandle(ref, () => ({
    select(id) {
      if (id !== observationId) {
        clear();
        setLoading('retrieving');
        setObservation(id);
      }
      document.getElementById('explanation-observation')?.focus();
    },
  }));

  async function explain() {
    if (pending.current && loading !== 'retrieving') return;
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setLoading('calculating'); setResult(null); setError(''); setRetrieved(false);
    const timer = setTimeout(() => {
      if (pending.current !== controller) return;
      controller.abort(); pending.current = null;
      setLoading(false); setError('The explanation took too long. Try again later.');
    }, 16000);
    const row = results.predictions.find((p) => p.observationId === observationId);
    try {
      const response = await requestExplanation({ ...row, analysisId: results.analysisId,
        modelVersionId: results.modelVersionId, modelVersion: results.modelVersion, method }, { signal: controller.signal });
      if (pending.current === controller && !controller.signal.aborted) setResult(response);
    } catch (failure) {
      if (pending.current !== controller) return;
      if (failure.status === 401) navigate('/login', { replace: true });
      else if (failure.name !== 'AbortError') setError(failure.message || 'Unable to load this explanation.');
    } finally {
      clearTimeout(timer);
      if (pending.current === controller) { pending.current = null; setLoading(false); }
    }
  }

  const maximumWeight = result?.lime ? Math.max(0, ...result.lime.conditions.map(item => Math.abs(item.weight))) : 0;
  return (
    <section className="explanation-panel" aria-labelledby="explanation-title">
      <h2 id="explanation-title">Prediction explanation</h2>
      <p className="explanation-panel__intro">Explanations describe model behavior and do not establish causality or confirm an attack.</p>
      {results.predictions.length === 0 ? <p className="explanation-panel__message">No observations are available on this page to explain.</p> : <>
        <div className="explanation-panel__controls">
          <div className="explanation-panel__field">
            <label htmlFor="explanation-observation">Observation</label>
            <select id="explanation-observation" value={observationId} onChange={(event) => { clear(); setLoading('retrieving'); setObservation(event.target.value); }}>
              {results.predictions.map((row) => <option key={row.observationId} value={row.observationId}>{row.observationId}</option>)}
            </select>
          </div>
          <div className="explanation-panel__field">
            <label htmlFor="explanation-method">Explanation method</label>
            <select id="explanation-method" value={method} onChange={(event) => { clear(); setLoading('retrieving'); setMethod(event.target.value); }}>
              <option value="SHAP">SHAP</option><option value="LIME">LIME</option>
            </select>
          </div>
          <button className="capture-button capture-button--primary" type="button" disabled={loading === 'calculating' || !observationId} onClick={explain}><WorkspaceIcon name="view" className="action-icon" />Explain prediction</button>
        </div>
      </>}
      {loading && <div className="explanation-panel__message" role="status">{loading === 'retrieving' ? 'Loading saved explanation…' : 'Calculating explanation…'} <button className="capture-button capture-button--outline capture-button--compact" type="button" onClick={() => { clear(); setError('Explanation request cancelled. You can request it again.'); }}>Cancel explanation</button></div>}
      {error && <p className="explanation-panel__message explanation-panel__message--error" role="alert">{error}</p>}
      {!loading && !error && !result && results.predictions.length > 0 && <p className="explanation-panel__message">No saved explanation is available. Select an observation and request its explanation to see feature contributions.</p>}
      {result && <>
        {retrieved && <p role="status">Saved explanation retrieved.</p>}
        {result.method === 'SHAP' ? <>
          <ShapContributionChart explanation={result} />
          <p className="explanation-panel__output">Baseline: {result.shap.baseline} · Actual model output: {result.shap.modelOutput} (RAW margin, not a probability)</p>
        </> : <>
          <p>{result.method} · Target: {result.identity.targetClass} · {result.outputSpace}</p>
          <p>Model: {result.identity.modelVersion}</p>
          <p>Model probability: {result.lime.modelOutput} · Local surrogate output: {result.lime.surrogateOutput}</p>
          <p>Local fidelity R²: {result.lime.localFidelityR2 ?? 'Unavailable'} · Random seed: {result.lime.randomSeed}</p>
          <p>Local surrogate weights use a different scale from SHAP RAW contributions.</p>
          <p className="scale-caption">Local weights · zero at center · bars scaled to ±{maximumWeight}</p>
          <ul className="lime-list" aria-label="LIME local surrogate conditions">{result.lime.conditions.map((f) => <li key={f.featureName}>
            {f.condition}: <strong>{signedWeight(f.weight)}</strong> ({limeDirection(f.weight)})
            <WeightBar value={f.weight} maximum={maximumWeight} />
          </li>)}</ul>
        </>}
        <ExplanationContext explanation={result} />
      </>}
      {results.predictions.length > 0 && <ExplanationComparison
        key={`${results.analysisId}:${observationId}`} results={results} observationId={observationId} />}
    </section>
  );
}
