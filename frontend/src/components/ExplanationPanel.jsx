import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { requestExplanation } from '../services/explanationService.js';

export default function ExplanationPanel({ results }) {
  const navigate = useNavigate();
  const [observationId, setObservation] = useState(results.predictions[0]?.observationId || '');
  const [method, setMethod] = useState('SHAP');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const pending = useRef(null);
  useEffect(() => () => pending.current?.abort(), []);

  function clear() {
    pending.current?.abort(); pending.current = null;
    setLoading(false); setResult(null); setError('');
  }

  async function explain() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setLoading(true); setResult(null); setError('');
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

  return (
    <section aria-labelledby="explanation-title">
      <h2 id="explanation-title">Prediction explanation</h2>
      <p>Explanations describe model behavior and do not establish causality or confirm an attack.</p>
      <label htmlFor="explanation-observation">Observation</label>
      <select id="explanation-observation" value={observationId} onChange={(event) => { clear(); setObservation(event.target.value); }}>
        {results.predictions.map((row) => <option key={row.observationId} value={row.observationId}>{row.observationId}</option>)}
      </select>
      <label htmlFor="explanation-method">Explanation method</label>
      <select id="explanation-method" value={method} onChange={(event) => { clear(); setMethod(event.target.value); }}>
        <option value="SHAP">SHAP</option><option value="LIME">LIME</option>
      </select>
      <button type="button" disabled={loading || !observationId} onClick={explain}>Explain prediction</button>
      {loading && <><p role="status">Calculating explanation…</p><button type="button" onClick={clear}>Cancel explanation</button></>}
      {error && <p role="alert">{error}</p>}
      {result && <>
        <p>{result.method} · Target: {result.identity.targetClass} · {result.outputSpace}</p>
        <p>Model: {result.identity.modelVersion} · Method version: {result.methodVersion}</p>
        <p>Schema: {result.identity.featureSchemaVersion} · Pipeline: <code>{result.provenance.pipelineRevision}</code></p>
        {result.method === 'SHAP' ? <>
          <p>Baseline: {result.shap.baseline} · Actual model output: {result.shap.modelOutput} (RAW margin, not a probability)</p>
          <ul>{result.shap.contributions.map((f) => <li key={f.featureName}>{f.featureName}: {f.value}</li>)}</ul>
        </> : <>
          <p>Model probability: {result.lime.modelOutput} · Local surrogate output: {result.lime.surrogateOutput}</p>
          <p>Local fidelity R²: {result.lime.localFidelityR2 ?? 'Unavailable'} · Random seed: {result.lime.randomSeed}</p>
          <p>Local surrogate weights use a different scale from SHAP RAW contributions.</p>
          <ul>{result.lime.conditions.map((f) => <li key={f.featureName}>{f.condition}: {f.weight}</li>)}</ul>
        </>}
        <details><summary>Feature inputs and provenance</summary>
          <ul>{result.features.map((f) => <li key={f.name}>{f.name}: {f.value} {f.unit}</li>)}</ul>
          <p>Manifest SHA-256: <code>{result.provenance.manifestSha256}</code></p>
          <p>Artifact SHA-256: <code>{result.provenance.artifactSha256}</code></p>
          <p>Calculated: {result.calculation.computedAt} · Duration: {result.calculation.durationMs} ms</p>
          <p>Reference data: {result.calculation.referenceData?.id || 'No separate reference dataset'}</p>
        </details>
      </>}
    </section>
  );
}
