import { useState } from 'react';
import WorkspaceIcon from './layout/WorkspaceIcon.jsx';

export default function PasswordInput(props) {
  const [visible, setVisible] = useState(false);
  const action = visible ? 'Hide password' : 'Show password';
  return <div className="input-control">
    <input {...props} type={visible ? 'text' : 'password'} />
    <button className="field-action" type="button" disabled={props.disabled}
      title={action} aria-pressed={visible} onMouseDown={event => event.preventDefault()}
      onClick={() => setVisible(value => !value)}>
      <WorkspaceIcon name={visible ? 'viewOff' : 'view'} className="action-icon" />
      <span className="control-label">{action}</span>
    </button>
  </div>;
}
