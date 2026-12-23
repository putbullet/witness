import { useRef, useState } from 'react';
import { Link } from 'react-router';
import {
  formatFileSize,
  getCapture,
  getCapturePreview,
  validationMessageForCapture,
} from '../../services/captureService.js';
import { submitAnalysis } from '../../services/analysisService.js';
import ModalDialog from '../ModalDialog.jsx';
import WorkspaceIcon from '../layout/WorkspaceIcon.jsx';

const STATUS_LABELS = {
  PENDING_VALIDATION: 'Pending validation',
  VALIDATING: 'Validation in progress',
  AVAILABLE: 'Available',
  REJECTED: 'Rejected',
  VALIDATION_FAILED: 'Validation failed',
  DELETED: 'Deleted',
};

function formatImportDate(value) {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Date unavailable';
  return new Intl.DateTimeFormat('en-US', {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date);
}

export default function CaptureList({ captures, onSessionExpired }) {
  const detailRequest = useRef(0);
  const submissions = useRef(new Set());
  const [openCaptureId, setOpenCaptureId] = useState('');
  const [detailsById, setDetailsById] = useState({});
  const [loadingCaptureId, setLoadingCaptureId] = useState('');
  const [detailError, setDetailError] = useState({ id: '', message: '' });
  const [openPreviewId, setOpenPreviewId] = useState('');
  const [previewsById, setPreviewsById] = useState({});
  const [loadingPreviewId, setLoadingPreviewId] = useState('');
  const [previewError, setPreviewError] = useState({ id: '', message: '' });
  const [submittingAnalysisId, setSubmittingAnalysisId] = useState('');
  const [queuedAnalysesByCapture, setQueuedAnalysesByCapture] = useState({});
  const [analysisErrorsByCapture, setAnalysisErrorsByCapture] = useState({});

  const [candidate, setCandidate] = useState(null);

  async function startAnalysis(capture) {
    if (submissions.current.size || queuedAnalysesByCapture[capture.id]) return;
    submissions.current.add(capture.id);
    setSubmittingAnalysisId(capture.id);
    setAnalysisErrorsByCapture((current) => {
      const next = { ...current };
      delete next[capture.id];
      return next;
    });

    try {
      const queued = await submitAnalysis({ captureId: capture.id });
      setQueuedAnalysesByCapture((current) => ({ ...current, [capture.id]: queued }));
    } catch (error) {
      if (!onSessionExpired?.(error)) {
        setAnalysisErrorsByCapture((current) => ({
          ...current,
          [capture.id]: {
            code: error?.code || '',
            message:
              error instanceof Error
                ? error.message
                : 'Unable to submit this capture for analysis.',
          },
        }));
      }
    } finally {
      submissions.current.delete(capture.id);
      setSubmittingAnalysisId((current) => (current === capture.id ? '' : current));
    }
  }

  async function toggleDetails(capture) {
    const requestId = ++detailRequest.current;
    setOpenPreviewId('');
    setLoadingPreviewId('');
    if (openCaptureId === capture.id) {
      setOpenCaptureId('');
      setLoadingCaptureId('');
      setDetailError({ id: '', message: '' });
      return;
    }

    if (detailsById[capture.id]) {
      setLoadingCaptureId('');
      setOpenCaptureId(capture.id);
      setDetailError({ id: '', message: '' });
      return;
    }

    setLoadingCaptureId(capture.id);
    setOpenCaptureId('');
    setDetailError({ id: '', message: '' });
    try {
      const details = await getCapture(capture.id);
      if (requestId !== detailRequest.current) return;
      setDetailsById((current) => ({ ...current, [capture.id]: details }));
      setOpenCaptureId(capture.id);
    } catch (error) {
      if (requestId !== detailRequest.current) return;
      if (!onSessionExpired?.(error)) {
        setDetailError({
          id: capture.id,
          message:
            error instanceof Error
              ? error.message
              : 'Unable to load capture metadata. Please try again.',
        });
      }
    } finally {
      if (requestId === detailRequest.current) setLoadingCaptureId('');
    }
  }

  async function togglePreview(capture) {
    const requestId = ++detailRequest.current;
    setOpenCaptureId('');
    setLoadingCaptureId('');
    if (openPreviewId === capture.id) {
      setOpenPreviewId('');
      setLoadingPreviewId('');
      setPreviewError({ id: '', message: '' });
      return;
    }

    if (previewsById[capture.id]) {
      setLoadingPreviewId('');
      setOpenPreviewId(capture.id);
      setPreviewError({ id: '', message: '' });
      return;
    }

    setLoadingPreviewId(capture.id);
    setOpenPreviewId('');
    setPreviewError({ id: '', message: '' });
    try {
      const preview = await getCapturePreview(capture.id);
      if (requestId !== detailRequest.current) return;
      setPreviewsById((current) => ({ ...current, [capture.id]: preview }));
      setOpenPreviewId(capture.id);
    } catch (error) {
      if (requestId !== detailRequest.current) return;
      if (!onSessionExpired?.(error)) {
        setPreviewError({
          id: capture.id,
          message: error instanceof Error
            ? error.message
            : 'Unable to load the capture preview. Please try again.',
        });
      }
    } finally {
      if (requestId === detailRequest.current) setLoadingPreviewId('');
    }
  }

  return (
    <div className="capture-list" aria-labelledby="capture-list-title">
      {candidate && <ModalDialog title="Analyze capture?" onClose={() => setCandidate(null)}>
        <p>Queue <strong>{candidate.originalFilename}</strong> for intrusion detection? You can track the job in analysis history.</p>
        <div className="dialog-actions">
          <button type="button" className="capture-button capture-button--secondary" onClick={() => setCandidate(null)}>Cancel</button>
          <button type="button" className="capture-button capture-button--primary" onClick={() => {
            setCandidate(null);
            startAnalysis(candidate);
          }}>Confirm analysis</button>
        </div>
      </ModalDialog>}
      <h3 id="capture-list-title">Imported captures</h3>
      <ul className="capture-list__items">
        {captures.map((capture) => {
          const detailsId = `capture-details-${capture.id}`;
          const previewId = `capture-preview-${capture.id}`;
          const isOpen = openCaptureId === capture.id;
          const isPreviewOpen = openPreviewId === capture.id;

          return (
            <li className="capture-card" key={capture.id}>
              <div className="capture-card__header">
                <div className="capture-card__title">
                  <h4><WorkspaceIcon name="files" className="action-icon" />{capture.originalFilename}</h4>
                  <span className={`capture-status capture-status--${capture.status.toLowerCase()}`}>
                    {STATUS_LABELS[capture.status] || 'Status unavailable'}
                  </span>
                </div>
                <div className="capture-card__actions">
                  {capture.status === 'AVAILABLE' && (
                    <button
                      type="button"
                      className="capture-button capture-button--primary action-with-icon"
                      onClick={() => setCandidate(capture)}
                      disabled={Boolean(submittingAnalysisId) || Boolean(queuedAnalysesByCapture[capture.id])}
                      aria-busy={submittingAnalysisId === capture.id}
                    >
                      <WorkspaceIcon name="play" className="action-icon" />{submittingAnalysisId === capture.id
                        ? 'Starting analysis…'
                        : 'Analyze capture'}
                    </button>
                  )}
                  <button
                    type="button"
                    className="capture-button capture-button--secondary action-with-icon"
                    onClick={() => toggleDetails(capture)}
                    disabled={loadingCaptureId === capture.id}
                    aria-expanded={isOpen}
                    aria-controls={detailsId}
                  >
                    <WorkspaceIcon name="files" className="action-icon" />{loadingCaptureId === capture.id
                      ? 'Loading metadata…'
                      : isOpen
                        ? 'Hide metadata'
                        : 'Show metadata'}
                  </button>
                  {capture.status === 'AVAILABLE' && (
                    <button
                      type="button"
                      className="capture-button capture-button--secondary action-with-icon"
                      onClick={() => togglePreview(capture)}
                      disabled={loadingPreviewId === capture.id}
                      aria-expanded={isPreviewOpen}
                      aria-controls={previewId}
                    >
                      <WorkspaceIcon name="view" className="action-icon" />{loadingPreviewId === capture.id
                        ? 'Loading preview…'
                        : isPreviewOpen
                          ? 'Hide preview'
                          : 'Preview dataset'}
                    </button>
                  )}
                </div>
              </div>

              <dl className="capture-card__metadata">
                <div>
                  <dt>Format</dt>
                  <dd>{capture.format}</dd>
                </div>
                <div>
                  <dt>File size</dt>
                  <dd>{formatFileSize(capture.sizeBytes)}</dd>
                </div>
                <div>
                  <dt>Imported</dt>
                  <dd>
                    <time dateTime={capture.createdAt}>
                      {formatImportDate(capture.createdAt)}
                    </time>
                  </dd>
                </div>
              </dl>

              {capture.status === 'AVAILABLE' && (
                <div className="capture-card__links">
                  <Link className="action-link" state={{ captureName: capture.originalFilename }} to={`/espace/captures/${encodeURIComponent(capture.id)}/latest-results`}>
                    <WorkspaceIcon name="overview" className="action-icon" />View latest analysis results
                  </Link>
                  <Link className="action-link" to="/espace/analyses"><WorkspaceIcon name="history" className="action-icon" />View analysis history</Link>
                </div>
              )}

              {queuedAnalysesByCapture[capture.id] && (
                <div className="capture-analysis-notice capture-analysis-notice--queued" role="status">
                  <p>
                    <strong>Analysis queued</strong> — status:{' '}
                    <span>{queuedAnalysesByCapture[capture.id].status}</span> (
                    <code>{queuedAnalysesByCapture[capture.id].id}</code>).
                  </p>
                  <p>
                    Execution runs asynchronously.{' '}
                    <Link to="/espace/analyses">Track progress in analysis history</Link>.
                  </p>
                </div>
              )}

              {analysisErrorsByCapture[capture.id] && (
                <div className="capture-analysis-notice capture-analysis-notice--error" role="alert">
                  <p>{analysisErrorsByCapture[capture.id].message}</p>
                  {analysisErrorsByCapture[capture.id].code === 'DUPLICATE_ANALYSIS' && (
                    <p>
                      <Link to="/espace/analyses">Check open analysis in history</Link>
                    </p>
                  )}
                </div>
              )}

              {detailError.id === capture.id && (
                <p className="capture-feedback capture-feedback--error" role="alert">
                  {detailError.message}
                </p>
              )}

              {isOpen && detailsById[capture.id] && (
                <div id={detailsId} className="capture-card__details">
                  <h5>Capture metadata</h5>
                  <dl>
                    <div>
                      <dt>SHA-256</dt>
                      <dd><code>{detailsById[capture.id].sha256}</code></dd>
                    </div>
                    {detailsById[capture.id].validation?.packetCount !== null && (
                      <div>
                        <dt>Validated packets</dt>
                        <dd>{detailsById[capture.id].validation.packetCount.toLocaleString()}</dd>
                      </div>
                    )}
                    {detailsById[capture.id].validation?.parserVersion && (
                      <div>
                        <dt>Parser</dt>
                        <dd>{detailsById[capture.id].validation.parserVersion}</dd>
                      </div>
                    )}
                  </dl>
                </div>
              )}

              {capture.status === 'PENDING_VALIDATION' && (
                <p className="capture-file-help">
                  Validation is queued. Preview will be available if it succeeds.
                </p>
              )}
              {capture.status === 'VALIDATING' && (
                <p className="capture-file-help" role="status" aria-live="polite">
                  The capture is being checked. Preview will be available if validation succeeds.
                </p>
              )}
              {(capture.status === 'REJECTED' || capture.status === 'VALIDATION_FAILED') && (
                <p className="capture-feedback capture-feedback--error" role="status">
                  {validationMessageForCapture(capture)}
                </p>
              )}

              {previewError.id === capture.id && (
                <p className="capture-feedback capture-feedback--error" role="alert">
                  {previewError.message}
                </p>
              )}

              {isPreviewOpen && previewsById[capture.id] && (
                <CapturePreview
                  id={previewId}
                  preview={previewsById[capture.id]}
                />
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function CapturePreview({ id, preview }) {
  const { summary } = preview;
  const numeric = summary.packetLength;

  const protocolTotal = Object.values(summary.protocolDistribution).reduce((sum, count) => sum + count, 0);
  return (
    <section id={id} className="capture-card__preview" aria-label="Capture preview">
      <h5>Packet dataset preview</h5>
      <dl className="capture-preview__summary">
        <div>
          <dt>Observations (packets)</dt>
          <dd>{summary.totalObservations.toLocaleString()}</dd>
        </div>
        <div>
          <dt>Columns</dt>
          <dd>{summary.totalColumns}</dd>
        </div>
        <div>
          <dt>Missing values</dt>
          <dd>{summary.missingValues.toLocaleString()}</dd>
        </div>
        <div>
          <dt>Captured bytes</dt>
          <dd>{formatFileSize(summary.totalCapturedBytes)}</dd>
        </div>
      </dl>

      <div className="capture-preview__statistics">
        <h6>Packet length statistics</h6>
        {numeric.minimum === null ? (
          <p>No numeric packet lengths are available.</p>
        ) : (
          <dl>
            <div><dt>Minimum</dt><dd>{numeric.minimum}</dd></div>
            <div><dt>Maximum</dt><dd>{numeric.maximum}</dd></div>
            <div>
              <dt>Mean</dt>
              <dd>{numeric.mean?.toLocaleString(undefined, { maximumFractionDigits: 2 }) ?? '—'}</dd>
            </div>
            <div>
              <dt>Standard deviation</dt>
              <dd>{numeric.standardDeviation?.toLocaleString(undefined, { maximumFractionDigits: 2 }) ?? '—'}</dd>
            </div>
          </dl>
        )}
      </div>

      <div className="capture-preview__statistics">
        <h6>Protocol distribution</h6>
        {Object.keys(summary.protocolDistribution).length === 0 ? (
          <p>No protocol values are available.</p>
        ) : (
          <ul className="protocol-bars">
            {Object.entries(summary.protocolDistribution).sort((a, b) => b[1] - a[1]).map(([protocol, count]) => (
              <li key={protocol}>
                <span>{protocol}: {count.toLocaleString()}</span>
                <meter aria-label={protocol} value={count} max={protocolTotal || 1} />
              </li>
            ))}
          </ul>
        )}
      </div>

      {preview.rows.length === 0 ? (
        <p className="capture-empty">No packets are available to preview.</p>
      ) : (
        <div className="capture-preview__table-wrapper">
          <table className="capture-preview__table">
            <caption>First {preview.rows.length} packets</caption>
            <thead>
              <tr>
                {preview.columns.map((column) => <th key={column} scope="col">{column}</th>)}
              </tr>
            </thead>
            <tbody>
              {preview.rows.map((row) => (
                <tr key={row.packetNumber}>
                  <td>{row.packetNumber}</td>
                  <td>{row.timestamp || '—'}</td>
                  <td>{row.sourceIp || '—'}</td>
                  <td>{row.destinationIp || '—'}</td>
                  <td>{row.protocol || '—'}</td>
                  <td>{row.length}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
