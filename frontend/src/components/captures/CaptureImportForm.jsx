import { useRef, useState } from 'react';
import WorkspaceIcon from '../layout/WorkspaceIcon.jsx';
import {
  formatFileSize,
  MAX_CAPTURE_FILE_SIZE_BYTES,
  uploadCapture,
  validateCaptureFile,
} from '../../services/captureService.js';

const MAX_FILE_SIZE_LABEL = formatFileSize(MAX_CAPTURE_FILE_SIZE_BYTES);

export default function CaptureImportForm({ onImported, onSessionExpired, onBusyChange }) {
  const fileInputRef = useRef(null);
  const submitInProgress = useRef(false);
  const [file, setFile] = useState(null);
  const [fileError, setFileError] = useState('');
  const [feedback, setFeedback] = useState({ type: 'idle', message: '' });
  const [isUploading, setIsUploading] = useState(false);

  function chooseFile(event) {
    const nextFile = event.currentTarget.files?.[0] ?? null;
    selectFile(nextFile);
  }

  function selectFile(nextFile) {
    setFile(nextFile);
    setFileError(nextFile ? validateCaptureFile(nextFile) : '');
    setFeedback({ type: 'idle', message: '' });
  }

  function clearFile() {
    setFile(null);
    setFileError('');
    setFeedback({ type: 'idle', message: '' });
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  async function submitUpload(event) {
    event.preventDefault();
    if (submitInProgress.current) return;

    const validationMessage = validateCaptureFile(file);
    if (validationMessage) {
      setFileError(validationMessage);
      setFeedback({ type: 'idle', message: '' });
      return;
    }

    submitInProgress.current = true;
    setIsUploading(true);
    onBusyChange?.(true);
    setFeedback({ type: 'idle', message: '' });

    try {
      const capture = await uploadCapture(file);
      setFile(null);
      setFileError('');
      if (fileInputRef.current) fileInputRef.current.value = '';
      setFeedback({
        type: 'success',
        message: 'Capture imported successfully. Detailed validation is pending.',
      });
      onImported?.(capture);
    } catch (error) {
      if (!onSessionExpired?.(error)) {
        setFeedback({
          type: 'error',
          message:
            error instanceof Error
              ? error.message
              : 'Unable to import the capture. Please try again.',
        });
      }
    } finally {
      submitInProgress.current = false;
      setIsUploading(false);
      onBusyChange?.(false);
    }
  }

  return (
    <form
      className="capture-import"
      id="capture-import"
      onSubmit={submitUpload}
      aria-busy={isUploading}
      aria-labelledby="capture-import-title"
    >
      <span className="capture-import__icon"><WorkspaceIcon name="upload" /></span>
      <h3 id="capture-import-title">Import a capture</h3>
      <p id="capture-file-help" className="capture-file-help">
        Supported formats: PCAP and PCAPNG. Maximum file size: {MAX_FILE_SIZE_LABEL}.
      </p>

      <div className="capture-file-field" onDragOver={(event) => event.preventDefault()} onDrop={(event) => { event.preventDefault(); if (!isUploading) selectFile(event.dataTransfer.files?.[0] ?? null); }}>
        <label htmlFor="capture-file">Capture file</label>
        <p>Drop a file here or browse to select one.</p>
        <input
          ref={fileInputRef}
          id="capture-file"
          name="file"
          type="file"
          accept=".pcap,.pcapng"
          aria-describedby={fileError ? 'capture-file-help capture-file-error' : 'capture-file-help'}
          aria-invalid={Boolean(fileError)}
          onChange={chooseFile}
          disabled={isUploading}
        />
      </div>

      {file && (
        <div className="capture-selection" aria-live="polite">
          <p><span className="capture-selection__label">Format:</span> {file.name.split('.').pop().toUpperCase()}</p>
          <p>
            <span className="capture-selection__label">Selected file:</span>{' '}
            <span>{file.name}</span>
          </p>
          <p>
            <span className="capture-selection__label">File size:</span>{' '}
            <span>{formatFileSize(file.size)}</span>
          </p>
        </div>
      )}

      {fileError && (
        <p id="capture-file-error" className="capture-feedback capture-feedback--error" role="alert">
          {fileError}
        </p>
      )}

      <div className="capture-import__actions">
        <button
          type="submit"
          className="capture-button capture-button--primary action-with-icon"
          disabled={!file || Boolean(fileError) || isUploading}
          aria-busy={isUploading}
        >
          <WorkspaceIcon name="upload" className="action-icon" />{isUploading ? 'Importing…' : 'Import capture'}
        </button>
        {file && (
          <button
            type="button"
            className="capture-button capture-button--secondary"
            onClick={clearFile}
            disabled={isUploading}
          >
            Clear selection
          </button>
        )}
      </div>

      {feedback.message && (
        <p
          className={`capture-feedback capture-feedback--${feedback.type}`}
          role={feedback.type === 'error' ? 'alert' : 'status'}
          aria-live={feedback.type === 'error' ? 'assertive' : 'polite'}
          aria-atomic="true"
        >
          {feedback.message}
        </p>
      )}
    </form>
  );
}
