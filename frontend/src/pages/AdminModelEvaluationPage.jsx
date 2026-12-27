import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import { getModelEvaluations } from '../services/modelEvaluationService.js';
import './AdminModelEvaluationPage.css';

function formatMetric(value, { percent = false } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 'Unavailable';
  return percent ? `${(value * 100).toFixed(2)}%` : value.toFixed(5);
}

function MetricCard({ label, value, hint, percent = false }) {
  return (
    <div className="eval-metric-card">
      <dt>{label}</dt>
      <dd>{formatMetric(value, { percent })}</dd>
      {hint && <p className="eval-metric-card__hint">{hint}</p>}
    </div>
  );
}

export default function AdminModelEvaluationPage() {
  const navigate = useNavigate();
  const [selectedVersionId, setSelectedVersionId] = useState('');
  const [selectedEvalIndex, setSelectedEvalIndex] = useState(0);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    getModelEvaluations({ modelVersionId: selectedVersionId, signal: controller.signal })
      .then((result) => {
        if (controller.signal.aborted) return;
        setData(result);
        setSelectedEvalIndex(0);
      })
      .catch((failure) => {
        if (controller.signal.aborted) return;
        if (failure.status === 401) {
          navigate('/login', { replace: true });
        } else {
          setError(failure instanceof Error ? failure.message : 'Unable to load model evaluation metrics.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [selectedVersionId, attempt, navigate]);

  const versions = data?.availableVersions || [];
  const evaluations = data?.evaluations || [];
  const activeEval = evaluations[selectedEvalIndex] || evaluations[0] || null;
  const cm = activeEval?.confusionMatrix;
  const metrics = activeEval?.metrics;
  const protocol = activeEval?.protocol;

  return (
    <UserPageShell
      title="Model evaluation"
      titleId="eval-title"
      description="Inspect persisted evaluation metrics, confusion matrix orientation, and dataset provenance for registered models."
      fallbackClassName="workspace-panel"
    >
      <div className="eval-toolbar">
        {versions.length > 0 && (
          <label className="eval-toolbar__field">
            <span>Model version</span>
            <select
              value={selectedVersionId || data?.selectedVersion?.id || ''}
              onChange={(event) => {
                setLoading(true);
                setError('');
                setSelectedVersionId(event.target.value);
              }}
            >
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.version}{v.active ? ' (Active)' : ''}
                </option>
              ))}
            </select>
          </label>
        )}
        {evaluations.length > 1 && (
          <label className="eval-toolbar__field">
            <span>Evaluation run</span>
            <select
              value={String(selectedEvalIndex)}
              onChange={(event) => setSelectedEvalIndex(Number(event.target.value))}
            >
              {evaluations.map((item, idx) => (
                <option key={item.evaluationId} value={String(idx)}>
                  {item.protocol?.partition ? `${item.protocol.partition} — ` : ''}
                  {item.datasetVersion} ({new Date(item.evaluatedAt).toLocaleDateString()})
                </option>
              ))}
            </select>
          </label>
        )}
        <button
          type="button"
          className="capture-button capture-button--secondary"
          onClick={() => {
            setLoading(true);
            setError('');
            setAttempt((prev) => prev + 1);
          }}
          disabled={loading}
        >
          {loading ? 'Loading…' : 'Refresh'}
        </button>
      </div>

      {loading && <p role="status">Loading evaluation metrics…</p>}
      {error && <p className="capture-feedback capture-feedback--error" role="alert">{error}</p>}

      {!loading && !error && data && !data.hasRegisteredModels && (
        <p className="eval-empty">No model versions are currently registered in PostgreSQL.</p>
      )}

      {!loading && !error && data?.hasRegisteredModels && !activeEval && (
        <p className="eval-empty">
          No evaluation records are persisted for model version <strong>{data.selectedVersion?.version}</strong>.
        </p>
      )}

      {!loading && !error && activeEval && (
        <div className="eval-content">
          <section className="eval-meta" aria-label="Evaluation context">
            <h2>{activeEval.modelVersion}</h2>
            <p>
              Dataset: <strong>{activeEval.datasetName}</strong> (v{activeEval.datasetVersion}) ·
              Split: <strong>{activeEval.splitStrategy}</strong> ·
              Threshold: <strong>{activeEval.decisionThreshold}</strong> ·
              Evaluated flows: <strong>{activeEval.totalEvaluated.toLocaleString()}</strong> ·
              Evaluated at: <time dateTime={activeEval.evaluatedAt}>{new Date(activeEval.evaluatedAt).toLocaleString()}</time>
            </p>
            <p className="eval-caveat">
              Note: Accuracy reflects overall correctness across both classes and differs from attack recall. Macro F1 weights both classes equally regardless of class imbalance; weighted F1 weights by class support.
            </p>
          </section>

          <section aria-label="Aggregate evaluation metrics">
            <h3>Classification metrics</h3>
            <dl className="eval-metrics-grid">
              <MetricCard label="Accuracy" value={metrics.accuracy} percent hint="All predictions" />
              <MetricCard label="Attack precision" value={metrics.precision} percent hint={`Positive class: ${cm.positiveClass}`} />
              <MetricCard label="Attack recall" value={metrics.recall} percent hint="True positive rate" />
              <MetricCard label="Attack F1" value={metrics.f1Score} hint="Positive-class harmonic mean" />
              <MetricCard label="Macro F1" value={metrics.macroF1} hint="Equal-weight class mean" />
              <MetricCard label="Balanced accuracy" value={metrics.balancedAccuracy} percent hint="Mean of class recalls" />
              <MetricCard label="ROC-AUC" value={metrics.rocAuc} hint="Ranking discrimination" />
              <MetricCard label="PR-AUC" value={metrics.prAuc} hint="Precision-recall area" />
              <MetricCard label="False-positive rate" value={metrics.falsePositiveRate} percent hint="BENIGN flagged ATTACK" />
              <MetricCard label="False-negative rate" value={metrics.falseNegativeRate} percent hint="ATTACK missed as BENIGN" />
            </dl>
          </section>

          <section aria-label="Confusion matrix">
            <h3>Confusion matrix</h3>
            <p className="eval-cm-caption">
              Rows represent actual ground-truth labels; columns represent predicted labels. Class order: <strong>{cm.labels.join(', ')}</strong> · Positive class: <strong>{cm.positiveClass}</strong>.
            </p>
            <div className="workspace-table">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Actual \ Predicted</th>
                    {cm.labels.map((label) => (
                      <th scope="col" key={label}>{label}</th>
                    ))}
                    <th scope="col">Support</th>
                  </tr>
                </thead>
                <tbody>
                  {cm.labels.map((actualLabel, rowIdx) => {
                    const row = cm.matrix[rowIdx] || [0, 0];
                    const rowSupport = row.reduce((acc, v) => acc + v, 0);
                    return (
                      <tr key={actualLabel}>
                        <th scope="row">{actualLabel}</th>
                        {cm.labels.map((predLabel, colIdx) => {
                          const cellTag = rowIdx === 0 && colIdx === 0 ? 'TP'
                            : rowIdx === 0 && colIdx === 1 ? 'FN'
                              : rowIdx === 1 && colIdx === 0 ? 'FP' : 'TN';
                          return (
                            <td key={predLabel} className="eval-cm-cell">
                              <strong>{row[colIdx].toLocaleString()}</strong>
                              <small>{cellTag}</small>
                            </td>
                          );
                        })}
                        <td>{rowSupport.toLocaleString()}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section aria-label="Per-class metrics">
            <h3>Per-class breakdown</h3>
            <div className="workspace-table">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Class</th>
                    <th scope="col">Precision</th>
                    <th scope="col">Recall</th>
                    <th scope="col">F1-score</th>
                    <th scope="col">Support</th>
                  </tr>
                </thead>
                <tbody>
                  {activeEval.perClass.map((cls) => (
                    <tr key={cls.label}>
                      <th scope="row">{cls.label}</th>
                      <td>{formatMetric(cls.precision)}</td>
                      <td>{formatMetric(cls.recall)}</td>
                      <td>{formatMetric(cls.f1Score)}</td>
                      <td>{cls.support.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="eval-protocol" aria-label="Protocol and limitations">
            <h3>Protocol and limitations</h3>
            <dl className="eval-protocol__list">
              <div><dt>Evaluation ID</dt><dd><code>{activeEval.evaluationId}</code></dd></div>
              <div><dt>Partition</dt><dd>{protocol?.partition || 'Not specified'}</dd></div>
              <div><dt>Calibration method</dt><dd>{protocol?.calibrationMethod || 'Not specified'}</dd></div>
              <div><dt>Random seed</dt><dd>{protocol?.randomSeed ?? 'Not specified'}</dd></div>
              <div><dt>Train / Val / Test rows</dt><dd>{[protocol?.trainRows, protocol?.validationRows, protocol?.testRows].map((v) => v == null ? '—' : v.toLocaleString()).join(' / ')}</dd></div>
            </dl>
            {activeEval.limitations.length > 0 && (
              <ul>
                {activeEval.limitations.map((note) => <li key={note}>{note}</li>)}
              </ul>
            )}
          </section>
        </div>
      )}
    </UserPageShell>
  );
}
