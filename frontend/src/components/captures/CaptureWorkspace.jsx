import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import CaptureImportForm from './CaptureImportForm.jsx';
import CaptureList from './CaptureList.jsx';
import WorkspaceIcon from '../layout/WorkspaceIcon.jsx';
import './CaptureWorkspace.css';
import { listCaptures } from '../../services/captureService.js';

const VALIDATION_POLL_INTERVAL_MS = 1500;

export default function CaptureWorkspace() {
  const navigate = useNavigate();
  const requestSequence = useRef(0);
  const [captures, setCaptures] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [listError, setListError] = useState('');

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

  return (
    <section className="capture-workspace" aria-labelledby="captures-title">
      <div className="capture-workspace__header">
        <div>
          <h2 id="captures-title">Your captures</h2>
          <p>Import and review capture metadata for your account.</p>
        </div>
        <button
          type="button"
          className="capture-button capture-button--secondary"
          onClick={() => refreshCaptures()}
          disabled={isLoading}
          aria-busy={isLoading}
        >
          {isLoading ? 'Refreshing…' : 'Refresh list'}
        </button>
      </div>

      <div className="capture-workspace__grid">
        <CaptureImportForm
          onSessionExpired={handleSessionExpired}
          onImported={() => refreshCaptures()}
        />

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

          {captures.length > 0 && (
            <CaptureList
              captures={captures}
              onSessionExpired={handleSessionExpired}
            />
          )}
        </div>
      </div>
    </section>
  );
}
