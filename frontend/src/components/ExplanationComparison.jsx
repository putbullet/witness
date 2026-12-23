import WeightBar from './WeightBar.jsx';
import { useEffect, useId, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { requestExplanation } from '../services/explanationService.js';
import { comparisonProblem, comparisonRows } from '../services/explanationComparison.js';
import ShapContributionChart from './ShapContributionChart.jsx';
import ExplanationContext from './ExplanationContext.jsx';
import './ExplanationComparison.css';

const methods = ['SHAP', 'LIME'];
const idle = { status: 'idle', data: null, error: '' };

function signed(value) {
  if (value === 0) return '0';
  return `${value > 0 ? '+' : '−'}${String(Math.abs(value))}`;
}

function limeDirection(value) {
  if (value > 0) return 'Increases target surrogate';
  if (value < 0) return 'Decreases target surrogate';
  return 'No local effect';
}

function LimeCard({ explanation }) {
  const conditions = [...explanation.lime.conditions].sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight));
  return <div className="explanation-comparison__lime">
    <p className="explanation-comparison__eyebrow">LIME · {explanation.outputSpace} local surrogate</p>
    <h5>Conditions around this prediction</h5>
    <p>Weights describe a local approximation for the target class. They are not SHAP contributions.</p>
    {conditions.length > 0 && <p className="scale-caption">Local weights · zero at center · bars scaled to ±{Math.abs(conditions[0].weight)}</p>}
    <ol aria-label="LIME local surrogate conditions">
      {conditions.slice(0, 8).map((entry) => <li key={entry.featureName}>
        <strong>{entry.featureName}</strong>
        <span>{entry.condition}</span>
        <WeightBar value={entry.weight} maximum={Math.abs(conditions[0].weight)} />
        <b>{signed(entry.weight)}<small>{limeDirection(entry.weight)}</small></b>
      </li>)}
    </ol>
    {conditions.length > 8 && <details className="explanation-comparison__all-conditions">
      <summary>View all {conditions.length} LIME conditions</summary>
      <ol aria-label="All LIME local surrogate conditions">{conditions.map((entry) => <li key={entry.featureName}>
        <strong>{entry.featureName}</strong><span>{entry.condition}</span><b>{signed(entry.weight)}<small>{limeDirection(entry.weight)}</small></b>
      </li>)}</ol>
    </details>}
    <p>Model probability: {explanation.lime.modelOutput} · Surrogate output: {explanation.lime.surrogateOutput}</p>
    <p>Local fidelity R²: {explanation.lime.localFidelityR2 ?? 'Unavailable'} · Random seed: {explanation.lime.randomSeed}</p>
  </div>;
}

export default function ExplanationComparison({ results, observationId }) {
  const navigate = useNavigate();
  const methodHeadingId = useId();
  const [started, setStarted] = useState(false);
  const [slots, setSlots] = useState({ SHAP: idle, LIME: idle });
  const controllers = useRef({ SHAP: null, LIME: null });
  const timers = useRef({ SHAP: null, LIME: null });
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    const active = controllers.current;
    const scheduled = timers.current;
    return () => {
      mounted.current = false;
      methods.forEach((method) => {
        active[method]?.abort();
        active[method] = null;
        clearTimeout(scheduled[method]);
      });
    };
  }, []);

  function update(method, value) {
    setSlots((current) => ({ ...current, [method]: value }));
  }

  async function load(method) {
    if (controllers.current[method] || !mounted.current) return 'stopped';
    const row = results.predictions.find((prediction) => prediction.observationId === observationId);
    if (!row) return 'stopped';
    const controller = new AbortController();
    controllers.current[method] = controller;
    update(method, { status: 'loading', data: null, error: '' });
    const timer = setTimeout(() => {
      if (controllers.current[method] !== controller) return;
      controllers.current[method] = null;
      timers.current[method] = null;
      controller.abort();
      update(method, { status: 'error', data: null, error: 'The explanation took too long. Try again later.' });
    }, 16000);
    timers.current[method] = timer;
    try {
      const data = await requestExplanation({ ...row, analysisId: results.analysisId,
        modelVersionId: results.modelVersionId, modelVersion: results.modelVersion, method }, { signal: controller.signal });
      if (controllers.current[method] === controller && !controller.signal.aborted) {
        update(method, { status: 'success', data, error: '' });
      }
    } catch (failure) {
      if (controllers.current[method] !== controller) return 'stopped';
      if (failure.status === 401) {
        methods.forEach((name) => {
          controllers.current[name]?.abort();
          controllers.current[name] = null;
          clearTimeout(timers.current[name]);
          timers.current[name] = null;
        });
        navigate('/login', { replace: true });
        return 'signed-out';
      } else if (failure.name !== 'AbortError') {
        update(method, { status: 'error', data: null, error: failure.message || 'Unable to load this explanation.' });
      }
    } finally {
      clearTimeout(timer);
      if (timers.current[method] === timer) timers.current[method] = null;
      if (controllers.current[method] === controller) controllers.current[method] = null;
    }
    return mounted.current ? 'done' : 'stopped';
  }

  async function loadBoth() {
    setStarted(true);
    update('LIME', { status: 'queued', data: null, error: '' });
    // The engine runs one explanation at a time; start LIME after SHAP settles.
    const outcome = await load('SHAP');
    if (outcome === 'done') await load('LIME');
    else if (outcome === 'stopped' && mounted.current) {
      update('LIME', { status: 'error', data: null, error: 'Comparison stopped. Retry LIME when ready.' });
    }
  }

  function cancel(method) {
    const controller = controllers.current[method];
    if (!controller) return;
    controllers.current[method] = null;
    clearTimeout(timers.current[method]);
    timers.current[method] = null;
    controller.abort();
    update(method, { status: 'error', data: null, error: 'Request cancelled. You can retry this method.' });
  }

  const shap = slots.SHAP.data;
  const lime = slots.LIME.data;
  const problem = shap && lime ? comparisonProblem(shap, lime) : null;
  const rows = shap && lime && !problem ? comparisonRows(shap, lime) : [];

  return <section className="explanation-comparison" aria-labelledby="comparison-title">
    <div className="explanation-comparison__heading">
      <div>
        <h3 id="comparison-title">Compare SHAP and LIME</h3>
        <p>Compare feature presence, rank and direction for the same prediction. RAW SHAP values and LIME local surrogate weights use different scales and reference methods.</p>
      </div>
      {!started && <button className="capture-button capture-button--outline" type="button"
        disabled={!observationId} onClick={loadBoth}>Load both explanations</button>}
    </div>
    {started && <>
      <p className="explanation-comparison__identity">Observation: {observationId} · Target: {shap?.identity.targetClass || lime?.identity.targetClass || 'Loading'} · Model: {shap?.identity.modelVersion || lime?.identity.modelVersion || 'Loading'}</p>
      <div className="explanation-comparison__grid">
        {methods.map((method) => <section className="explanation-comparison__method" key={method}
          aria-labelledby={`${methodHeadingId}-${method.toLowerCase()}`}>
          <h4 id={`${methodHeadingId}-${method.toLowerCase()}`}>{method}</h4>
          {slots[method].status === 'queued' && <div className="explanation-comparison__state" role="status">Waiting for SHAP to finish…</div>}
          {slots[method].status === 'loading' && <div className="explanation-comparison__state" role="status">
            Loading {method}… <button className="capture-button capture-button--outline capture-button--compact" type="button" onClick={() => cancel(method)}>Cancel {method}</button>
          </div>}
          {slots[method].status === 'error' && <div className="explanation-comparison__state explanation-comparison__state--error" role="alert">
            <p>{method}: {slots[method].error}</p>
            <button className="capture-button capture-button--outline capture-button--compact" type="button"
              disabled={methods.some((name) => slots[name].status === 'loading')} onClick={() => load(method)}>Retry {method}</button>
          </div>}
          {slots[method].status === 'success' && <>
            {method === 'SHAP' ? <ShapContributionChart explanation={shap} compact /> : <LimeCard explanation={lime} />}
            <ExplanationContext explanation={slots[method].data} />
          </>}
        </section>)}
      </div>
      {problem && <p className="explanation-comparison__incompatible" role="alert">Comparison unavailable: {problem} Both explanations are shown separately.</p>}
      {rows.length > 0 && <div className="explanation-comparison__aligned">
        <h4>Feature-by-feature view</h4>
        <p>Ranks are calculated within each method by absolute magnitude. “Same direction” only describes the sign for the shared target class; it does not compare effect size or prove agreement.</p>
        <p className="explanation-comparison__scroll-hint">Scroll the table sideways to read every column.</p>
        <div className="explanation-comparison__table-scroll" role="region" aria-label="Aligned SHAP and LIME features" tabIndex={0}>
          <table>
            <caption>SHAP RAW contributions and LIME probability-space local weights for the same prediction.</caption>
            <thead><tr><th scope="col">Feature</th><th scope="col">SHAP · RAW</th><th scope="col">LIME · local surrogate</th><th scope="col">Direction</th></tr></thead>
            <tbody>{rows.map((row) => <tr key={row.featureName} className={row.shapEntry && row.limeEntry ? "shared-feature" : "partial-feature"}>
              <th scope="row" aria-label={row.featureName}>{row.featureName}<small>{row.shapEntry && row.limeEntry ? "Both methods" : "One method"}</small></th>
              <td>{row.shapEntry ? `${signed(row.shapEntry.value)} · rank ${row.shapRank}` : 'Not listed'}</td>
              <td>{row.limeEntry ? <>{row.limeEntry.condition}<br />{signed(row.limeEntry.weight)} · rank {row.limeRank} of {lime.lime.conditions.length}</> : 'Not listed'}</td>
              <td>{row.direction}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </div>}
    </>}
  </section>;
}
