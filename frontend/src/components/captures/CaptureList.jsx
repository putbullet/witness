import { useRef, useState } from 'react';
import {
  formatFileSize,
  getCapture,
} from '../../services/captureService.js';

const STATUS_LABELS = {
  PENDING_VALIDATION: 'Pending validation',
  AVAILABLE: 'Available',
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
  const [openCaptureId, setOpenCaptureId] = useState('');
  const [detailsById, setDetailsById] = useState({});
  const [loadingCaptureId, setLoadingCaptureId] = useState('');
  const [detailError, setDetailError] = useState({ id: '', message: '' });

  async function toggleDetails(capture) {
    const requestId = ++detailRequest.current;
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

  return (
    <div className="capture-list" aria-labelledby="capture-list-title">
      <h3 id="capture-list-title">Imported captures</h3>
      <ul className="capture-list__items">
        {captures.map((capture) => {
          const detailsId = `capture-details-${capture.id}`;
          const isOpen = openCaptureId === capture.id;

          return (
            <li className="capture-card" key={capture.id}>
              <div className="capture-card__header">
                <div className="capture-card__title">
                  <h4>{capture.originalFilename}</h4>
                  <span className={`capture-status capture-status--${capture.status.toLowerCase()}`}>
                    {STATUS_LABELS[capture.status] || 'Status unavailable'}
                  </span>
                </div>
                <button
                  type="button"
                  className="capture-button capture-button--secondary"
                  onClick={() => toggleDetails(capture)}
                  disabled={loadingCaptureId === capture.id}
                  aria-expanded={isOpen}
                  aria-controls={detailsId}
                >
                  {loadingCaptureId === capture.id
                    ? 'Loading metadata…'
                    : isOpen
                      ? 'Hide metadata'
                      : 'Show metadata'}
                </button>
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
                  </dl>
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
