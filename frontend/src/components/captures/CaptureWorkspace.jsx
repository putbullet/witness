import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import CaptureImportForm from './CaptureImportForm.jsx';
import CaptureList from './CaptureList.jsx';
import WorkspaceIcon from '../layout/WorkspaceIcon.jsx';
import './CaptureWorkspace.css';
import ModalDialog from '../ModalDialog.jsx';
import '../../pages/WorkspacePages.css';
import { listCaptures } from '../../services/captureService.js';

const VALIDATION_POLL_INTERVAL_MS = 1500;

export default function CaptureWorkspace() {
  const navigate = useNavigate();
  const requestSequence = useRef(0);
  const [captures, setCaptures] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [listError, setListError] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [notice, setNotice] = useState('');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const visibleCaptures = captures.filter((capture) => capture.originalFilename.toLowerCase().includes(search.toLowerCase().trim()) && (statusFilter === 'all' || capture.status === statusFilter));

  const handleSessionExpired = useCallback((error) => {
    if (error?.status !== 401) return false;
    navigate('/login', { replace: true });
    return true;
  }, [navigate]);

  const handleListFailure = useCallback((error) => {
    if (error?.name === 'AbortError') return;
    if (!handleSessionExpired(error)) {
      setListError(
        error instanceof Error
          ? error.message
          : 'Unable to load your captures. Please try again.',
      );
    }
  }, [handleSessionExpired]);

  const refreshCaptures = useCallback(async (signal, { quiet = false } = {}) => {
    const requestId = ++requestSequence.current;
    if (!quiet) setIsLoading(true);
    setListError('');

    try {
      const results = await listCaptures({ signal });
      if (signal?.aborted || requestId !== requestSequence.current) return;
      setCaptures(results);
    } catch (error) {
      if (signal?.aborted || requestId !== requestSequence.current) return;
      handleListFailure(error);
    } finally {
      if (!quiet && !signal?.aborted && requestId === requestSequence.current) {
        setIsLoading(false);
      }
    }
  }, [handleListFailure]);

  useEffect(() => {
    const controller = new AbortController();
    const requestId = ++requestSequence.current;

    listCaptures({ signal: controller.signal })
      .then((results) => {
        if (!controller.signal.aborted && requestId === requestSequence.current) {
          setCaptures(results);
        }
      })
      .catch((error) => {
        if (!controller.signal.aborted && requestId === requestSequence.current) {
          handleListFailure(error);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted && requestId === requestSequence.current) {
          setIsLoading(false);
        }
      });

    return () => controller.abort();
  }, [handleListFailure]);

  const hasActiveValidation = captures.some(
    ({ status }) => status === 'PENDING_VALIDATION' || status === 'VALIDATING',
  );

  useEffect(() => {
    if (!hasActiveValidation) return undefined;

    const controller = new AbortController();
    let timeoutId;
    const poll = async () => {
      await refreshCaptures(controller.signal, { quiet: true });
      if (!controller.signal.aborted) {
        timeoutId = window.setTimeout(poll, VALIDATION_POLL_INTERVAL_MS);
      }
    };

    timeoutId = window.setTimeout(poll, VALIDATION_POLL_INTERVAL_MS);
    return () => {
      controller.abort();
      window.clearTimeout(timeoutId);
    };
  }, [hasActiveValidation, refreshCaptures]);

  const availableCount = captures.filter(({ status }) => status === 'AVAILABLE').length;
  const validatingCount = captures.filter(
    ({ status }) => status === 'PENDING_VALIDATION' || status === 'VALIDATING',
  ).length;
  const failedCount = captures.filter(
    ({ status }) => status === 'REJECTED' || status === 'VALIDATION_FAILED',
  ).length;

  return (
    <section className="capture-workspace" aria-labelledby="captures-title">
      <div className="capture-workspace__header">
        <div>
          <h2 id="captures-title">Your captures</h2>
          <p>Import, validate, preview, and submit PCAP/PCAPNG captures for analysis.</p>
        </div>
        <div className="capture-workspace__header-actions">
          <button type="button" className="capture-button capture-button--primary action-with-icon" onClick={() => setImportOpen(true)}><WorkspaceIcon name="upload" className="action-icon" />Import capture</button>
          <Link className="capture-button capture-button--secondary capture-button--link" to="/espace/analyses">
            View analysis history
          </Link>
          <button
            type="button"
            className="capture-button capture-button--secondary action-with-icon"
            onClick={() => refreshCaptures()}
            disabled={isLoading}
            aria-busy={isLoading}
          >
            <WorkspaceIcon name="refresh" className="action-icon" />{isLoading ? 'Refreshing…' : 'Refresh list'}
          </button>
        </div>
      </div>

      {captures.length > 0 && (
        <dl className="capture-summary-strip" aria-label="Capture status summary">
          <div>
            <dt>Total captures</dt>
            <dd>{captures.length}</dd>
          </div>
          <div>
            <dt>Ready for analysis</dt>
            <dd>{availableCount}</dd>
          </div>
          <div>
            <dt>Pending / Validating</dt>
            <dd>{validatingCount}</dd>
          </div>
          <div>
            <dt>Rejected / Failed</dt>
            <dd>{failedCount}</dd>
          </div>
        </dl>
      )}

      {notice && <p className="workspace-notice" role="status">{notice}</p>}
      <div className="workspace-toolbar"><label>Search captures<input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filename" /></label><label>Status<select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}><option value="all">All statuses</option><option value="AVAILABLE">Ready</option><option value="PENDING_VALIDATION">Pending</option><option value="VALIDATING">Validating</option><option value="REJECTED">Rejected captures</option><option value="VALIDATION_FAILED">Failed validation</option></select></label></div>
      <div>
        <div className="capture-library" id="capture-library">
          {captures.length === 0 && <h3>Imported captures</h3>}
          {listError && (
            <p className="capture-feedback capture-feedback--error" role="alert">
              {listError}
            </p>
          )}

          {isLoading && captures.length === 0 && !listError && (
            <p className="capture-loading" role="status" aria-live="polite">
              Loading captures…
            </p>
          )}

          {!isLoading && !listError && captures.length === 0 && (
            <p className="capture-empty" role="status">
              <WorkspaceIcon name="files" />
              <span>No captures imported yet.</span>
              <small>Choose a PCAP or PCAPNG file to get started.</small>
            </p>
          )}

          {captures.length > 0 && visibleCaptures.length === 0 && <p>No captures match your filters.</p>}
          {visibleCaptures.length > 0 && (
            <CaptureList
              captures={visibleCaptures}
              onSessionExpired={handleSessionExpired}
            />
          )}
        </div>
      </div>
      {importOpen && <ModalDialog title="Import capture" busy={uploading} onClose={() => setImportOpen(false)}><CaptureImportForm onSessionExpired={handleSessionExpired} onBusyChange={setUploading} onImported={() => { setImportOpen(false); setNotice('Capture imported. Validation is pending.'); refreshCaptures(); }} /></ModalDialog>}
    </section>
  );
}
