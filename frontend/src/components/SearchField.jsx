import { useId, useRef } from 'react';
import WorkspaceIcon from './layout/WorkspaceIcon.jsx';

export default function SearchField({ label, placeholder, value, onChange, maxLength = 128 }) {
  const id = useId();
  const input = useRef(null);
  return <div className="search-field">
    <label htmlFor={id}>{label}</label>
    <div className="input-control">
      <WorkspaceIcon name="search" className="action-icon" />
      <input id={id} type="search" ref={input} autoComplete="off" value={value}
        placeholder={placeholder} maxLength={maxLength} onChange={event => onChange(event.target.value)} />
      {value && <button className="field-action" aria-label="Clear search" type="button"
        onClick={() => { onChange(''); input.current.focus(); }}>
        <WorkspaceIcon name="close" className="action-icon" />
      </button>}
    </div>
  </div>;
}
