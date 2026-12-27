import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import { getCurrentModelInfo } from '../services/modelInfoService.js';
import './AdminModelInfoPage.css';

const STATUS_LABELS = {
  CONSISTENT: 'Consistent',
  VERSION_MISMATCH: 'Version mismatch',
  MODEL_NOT_LOADED: 'Model not loaded',
  ENGINE_UNAVAILABLE: 'Engine unavailable',
  NO_ACTIVE_MODEL: 'No active model',
};

export default function AdminModelInfoPage() {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [showAllFeatures, setShowAllFeatures] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    getCurrentModelInfo({ signal: controller.signal })
      .then((result) => {
        if (!controller.signal.aborted) setData(result);
      })
      .catch((failure) => {
        if (controller.signal.aborted) return;
        if (failure.status === 401) {
          navigate('/login', { replace: true });
        } else {
          setError(failure instanceof Error ? failure.message : 'Unable to load model information.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [attempt, navigate]);

  const active = data?.activeModel;
  const engine = data?.engineStatus;
  const status = data?.consistencyStatus;
  const featureNames = active?.featureNames || [];
  const visibleFeatures = showAllFeatures ? featureNames : featureNames.slice(0, 12);

  return (
    <UserPageShell
      title="Model information"
      titleId="model-info-title"
      description="Inspect the registered PostgreSQL model artifact, feature schema, and live ML engine consistency."
      fallbackClassName="workspace-panel"
    >
      <div className="model-info-toolbar">
        <p>Compares the persisted database registry with the live FastAPI engine health response.</p>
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
          {loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      {loading && <p role="status">Checking registered and loaded model versions…</p>}
      {error && <p className="capture-feedback capture-feedback--error" role="alert">{error}</p>}

      {!loading && !error && data && (
        <>
          <section
            className={`model-info-banner model-info-banner--${String(status || '').toLowerCase()}`}
            aria-label="Version consistency"
          >
            <div className="model-info-banner__row">
              <strong>Consistency status:</strong>
              <span className="model-info-badge">{STATUS_LABELS[status] || status}</span>
              {data.expectedModelVersion && (
                <span>Expected configuration: <code>{data.expectedModelVersion}</code></span>
              )}
            </div>
            <p>{data.consistencySummary}</p>
          </section>

          <div className="model-info-grid">
            <section className="model-info-card" aria-label="Registered PostgreSQL model">
              <h2>Registered model (PostgreSQL)</h2>
              {!active ? (
                <p>No active model version is registered in PostgreSQL.</p>
              ) : (
                <dl className="model-info-dl">
                  <div><dt>Version</dt><dd><strong>{active.version}</strong></dd></div>
                  <div><dt>Algorithm</dt><dd>{active.algorithm}</dd></div>
                  <div><dt>Decision threshold</dt><dd>{active.decisionThreshold}</dd></div>
                  <div><dt>Training dataset</dt><dd>{active.trainingDataset} (v{active.trainingDatasetVersion})</dd></div>
                  <div><dt>Extractor</dt><dd>{active.extractorName} v{active.extractorVersion}</dd></div>
                  <div><dt>Preprocessing</dt><dd>{active.preprocessingVersion}</dd></div>
                  <div><dt>Artifact key</dt><dd><code>{active.artifactKey}</code></dd></div>
                  <div><dt>Artifact SHA-256</dt><dd><code>{active.artifactSha256}</code></dd></div>
                  <div><dt>Preprocessing SHA-256</dt><dd><code>{active.preprocessingSha256}</code></dd></div>
                  <div><dt>Feature count</dt><dd>{active.featureCount}</dd></div>
                  <div><dt>Persisted evaluations</dt><dd>{active.evaluationCount}</dd></div>
                </dl>
              )}
            </section>

            <section className="model-info-card" aria-label="Live ML engine status">
              <h2>Loaded model (ML engine)</h2>
              {!engine ? (
                <p>No engine probe data available.</p>
              ) : (
                <dl className="model-info-dl">
                  <div><dt>Engine reachable</dt><dd>{engine.reachable ? 'Yes' : 'No'}</dd></div>
                  <div><dt>Health status</dt><dd>{engine.status}</dd></div>
                  <div><dt>Model ready</dt><dd>{engine.modelReady ? 'Ready' : 'Not loaded'}</dd></div>
                  <div><dt>Loaded version</dt><dd><code>{engine.modelVersion || 'None'}</code></dd></div>
                  <div><dt>Pipeline ready</dt><dd>{engine.analysisPipelineReady ? 'Ready' : 'Unavailable'}</dd></div>
                  <div><dt>Detail</dt><dd>{engine.detail}</dd></div>
                  <div>
                    <dt>Checked at</dt>
                    <dd><time dateTime={engine.checkedAt}>{new Date(engine.checkedAt).toLocaleString()}</time></dd>
                  </div>
                </dl>
              )}
            </section>
          </div>

          {active && featureNames.length > 0 && (
            <section className="model-info-card model-info-schema" aria-label="Feature schema">
              <div className="model-info-toolbar">
                <h2>Feature schema ({featureNames.length} features)</h2>
                {featureNames.length > 12 && (
                  <button
                    type="button"
                    className="capture-button capture-button--secondary"
                    onClick={() => setShowAllFeatures((prev) => !prev)}
                  >
                    {showAllFeatures ? 'Show fewer features' : `Show all ${featureNames.length} features`}
                  </button>
                )}
              </div>
              <ul className="model-info-features">
                {visibleFeatures.map((name) => (
                  <li key={name}>{name}</li>
                ))}
              </ul>
            </section>
          )}

          {data.registeredVersions?.length > 0 && (
            <section className="model-info-history" aria-label="Registered versions history">
              <h2>Registered model versions</h2>
              <div className="workspace-table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Version</th>
                      <th scope="col">Algorithm</th>
                      <th scope="col">Dataset</th>
                      <th scope="col">Threshold</th>
                      <th scope="col">Status</th>
                      <th scope="col">Evaluations</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.registeredVersions.map((entry) => (
                      <tr key={entry.id}>
                        <td><code>{entry.version}</code></td>
                        <td>{entry.algorithm}</td>
                        <td>v{entry.trainingDatasetVersion}</td>
                        <td>{entry.decisionThreshold}</td>
                        <td>{entry.active ? 'Active' : 'Inactive'}</td>
                        <td>{entry.evaluationCount}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </UserPageShell>
  );
}
