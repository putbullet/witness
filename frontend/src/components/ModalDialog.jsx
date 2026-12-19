import { useEffect, useRef } from 'react';
import WorkspaceIcon from './layout/WorkspaceIcon.jsx';

export default function ModalDialog({ title, onClose, busy = false, children }) {
  const dialogRef = useRef(null);
  useEffect(() => {
    const dialog = dialogRef.current;
    const previous = document.activeElement;
    dialog.showModal();
    return () => { dialog.close(); previous?.focus(); };
  }, []);

  return (
    <dialog ref={dialogRef} className="modal-dialog" aria-labelledby="modal-title"
      onCancel={(event) => { event.preventDefault(); if (!busy) onClose(); }}>
      <div className="modal-dialog__heading">
        <h2 id="modal-title">{title}</h2>
        <button type="button" className="modal-close action-with-icon" aria-label="Close dialog" disabled={busy} onClick={onClose}><WorkspaceIcon name="close" className="action-icon" /></button>
      </div>
      {children}
    </dialog>
  );
}
