import SearchField from '../components/SearchField.jsx';
import useListPage from '../components/useListPage.js';
import Pagination from '../components/Pagination.jsx';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import ModalDialog from '../components/ModalDialog.jsx';
import CreateUserForm from '../components/CreateUserForm.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { activateUser, deactivateUser, deleteUser, listUsers, updateUser } from '../services/userManagementService.js';
import './WorkspacePages.css';

export default function AdminUsersPage() {
  const navigate = useNavigate();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('all');
  const [sort, setSort] = useState('name');
  const location = useLocation();
  const [dialog, setDialog] = useState(location.state?.create ? { type: 'create' } : null);
  const [busy, setBusy] = useState(false);
  const requestSequence = useRef(0);

  const refresh = useCallback(async (signal) => {
    const requestId = ++requestSequence.current;
    try { const data = await listUsers({ signal }); if (!signal?.aborted && requestId === requestSequence.current) setUsers(data); }
    catch (failure) {
      if (signal?.aborted || requestId !== requestSequence.current) return;
      if (failure.status === 401) navigate('/login', { replace: true });
      else setError(failure.message);
    } finally { if (!signal?.aborted && requestId === requestSequence.current) setLoading(false); }
  }, [navigate]);
  useEffect(() => {
    const controller = new AbortController();
    const requestId = ++requestSequence.current;
    listUsers({ signal: controller.signal })
      .then((data) => { if (!controller.signal.aborted && requestId === requestSequence.current) setUsers(data); })
      .catch((failure) => { if (controller.signal.aborted || requestId !== requestSequence.current) return; if (failure.status === 401) navigate('/login', { replace: true }); else setError(failure.message); })
      .finally(() => { if (!controller.signal.aborted && requestId === requestSequence.current) setLoading(false); });
    return () => { controller.abort(); requestSequence.current += 1; };
  }, [navigate]);

  function complete(message) { setDialog(null); setNotice(message); setLoading(true); setError(''); refresh(); }
  const normalized = query.toLowerCase().trim().replace(/\s+/g, ' ');
  const filtered = users.filter((user) => (status === 'all' || (status === 'active') === user.active)
    && `${user.firstName} ${user.lastName} ${user.email}`.toLowerCase().includes(normalized))
    .sort((a, b) => {
      if (sort === 'created') return (Date.parse(b.createdAt) || 0) - (Date.parse(a.createdAt) || 0) || String(a.id).localeCompare(String(b.id));
      if (sort === 'status' && a.active !== b.active) return a.active ? -1 : 1;
      return a.lastName.localeCompare(b.lastName) || a.firstName.localeCompare(b.firstName);
    });
  const list = useListPage(filtered);

  return <UserPageShell title="User accounts" titleId="users-title" description="Manage access for your user accounts." fallbackClassName="workspace-panel"
    action={{ label: 'Create user', icon: 'userPlus', onClick: () => { setNotice(''); setDialog({ type: 'create' }); } }}>
    {!loading && !error && <dl className="metric-strip">
      <div><dt>Managed accounts</dt><dd>{users.length}</dd></div>
      <div><dt>Active accounts</dt><dd>{users.filter(user => user.active).length}</dd></div>
      <div><dt>Inactive accounts</dt><dd>{users.filter(user => !user.active).length}</dd></div>
    </dl>}
    <div className="section-label">Account directory <span>{filtered.length} matching</span></div>
    <div className="workspace-toolbar">
      <SearchField label="Search accounts" placeholder="Name or email" maxLength={254}
        value={query} onChange={value => { setQuery(value); list.reset(); }} />
      <label>Status<select value={status} onChange={(event) => { setStatus(event.target.value); list.reset(); }}><option value="all">All accounts</option><option value="active">Active</option><option value="inactive">Inactive</option></select></label>
      <label>Sort by<select value={sort} onChange={event => { setSort(event.target.value); list.reset(); }}>
        <option value="name">Last name</option><option value="created">Newest first</option><option value="status">Active first</option>
      </select></label>
      <button type="button" className="capture-button capture-button--secondary action-with-icon" onClick={() => { setLoading(true); setError(''); refresh(); }} disabled={loading}><WorkspaceIcon name="refresh" className="action-icon" />{loading ? 'Refreshing…' : 'Refresh'}</button>
    </div>
    {notice && <p className="workspace-notice" role="status">{notice}</p>}
    {error && <p className="capture-feedback capture-feedback--error" role="alert">{error}</p>}
    {loading ? <p role="status">Loading accounts…</p> : !error && (filtered.length === 0 ? <div className="empty-search"><p>No accounts match your search.</p>
        <button className="capture-button capture-button--secondary" onClick={() => { setQuery(''); setStatus('all'); list.reset(); }}>Reset filters</button></div> :
      <><div className="workspace-table directory"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead><tbody>
        {list.rows.map((user) => <tr key={user.id}><th scope="row"><span className="initials" aria-hidden="true">{user.firstName[0]}{user.lastName[0]}</span>{user.firstName} {user.lastName}</th><td>{user.email}</td><td>{user.role}</td><td><span className={`account-status ${user.active ? 'is-active' : ''}`}>{user.active ? 'Active' : 'Inactive'}</span></td><td>{user.createdAt ? new Date(user.createdAt).toLocaleDateString() : '—'}</td><td><div className="row-actions"><button type="button" className="capture-button capture-button--outline capture-button--compact action-with-icon" onClick={() => setDialog({ type: 'edit', user })}><WorkspaceIcon name="edit" className="action-icon" />Edit</button>{user.active ? <button type="button" className="capture-button capture-button--danger capture-button--compact action-with-icon" onClick={() => setDialog({ type: 'deactivate', user })}><WorkspaceIcon name="userX" className="action-icon" />Deactivate</button> : <button type="button" className="capture-button capture-button--success capture-button--compact action-with-icon" onClick={() => setDialog({ type: 'activate', user })}><WorkspaceIcon name="userCheck" className="action-icon" />Activate</button>}
          <button type="button" className="capture-button capture-button--danger capture-button--compact action-with-icon"
            onClick={() => { setNotice(''); setDialog({ type: 'delete', user }); }}>
            <WorkspaceIcon name="trash" className="action-icon" />Delete
          </button></div></td></tr>)}
      </tbody></table></div><Pagination label="Account pages" {...list.pagination} /></>)}
    {dialog && <ModalDialog title={dialog.type === 'delete' ? 'Delete user' : dialog.type === 'create' ? 'Create user' : dialog.type === 'edit' ? 'Edit user' : dialog.type === 'activate' ? 'Activate account' : 'Deactivate account'} busy={busy} onClose={() => setDialog(null)}>
      {dialog.type === 'create' && <CreateUserForm onCreated={(user) => complete(`Account for ${user.firstName} ${user.lastName} created.`)} onCancel={() => setDialog(null)} onBusyChange={setBusy} onSessionExpired={() => navigate('/login', { replace: true })} />}
      {dialog.type === 'delete' && <DeleteAccount user={dialog.user} busy={busy} onBusy={setBusy}
        onCancel={() => setDialog(null)} onComplete={() => { list.afterDelete(); complete('Account deleted.'); }} />}
      {dialog.type === 'edit' && <EditUser user={dialog.user} onClose={() => setDialog(null)} onBusyChange={setBusy} onComplete={() => complete('Account updated.')} onExpired={() => navigate('/login', { replace: true })} />}
      {(dialog.type === 'deactivate' || dialog.type === 'activate') && <ChangeAccountStatus user={dialog.user} activate={dialog.type === 'activate'} onClose={() => setDialog(null)} onBusyChange={setBusy} onComplete={() => complete(dialog.type === 'activate' ? 'Account activated.' : 'Account deactivated.')} onExpired={() => navigate('/login', { replace: true })} />}
    </ModalDialog>}
  </UserPageShell>;
}

function EditUser({ user, onClose, onBusyChange, onComplete, onExpired }) {
  const [form, setForm] = useState({ firstName: user.firstName, lastName: user.lastName, email: user.email });
  const [error, setError] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});
  const [busy, setBusy] = useState(false);
  async function submit(event) {
    event.preventDefault(); if (busy) return;
    const values = Object.fromEntries(Object.entries(form).map(([key, value]) => [key, value.trim()]));
    const errors = {};
    if (!values.firstName) errors.firstName = 'Enter a first name.';
    if (!values.lastName) errors.lastName = 'Enter a last name.';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values.email)) errors.email = 'Enter a valid email address.';
    setFieldErrors(errors); if (Object.keys(errors).length) return;
    setBusy(true); onBusyChange(true); setError('');
    try { await updateUser(user.id, values); onComplete(); }
    catch (failure) { if (failure.status === 401) onExpired(); else { setError(failure.message); setFieldErrors(failure.fieldErrors || {}); } }
    finally { setBusy(false); onBusyChange(false); }
  }
  return <form className="login-form" onSubmit={submit} noValidate>
    {[['firstName', 'First name'], ['lastName', 'Last name'], ['email', 'Email address']].map(([name, label]) => <div className="form-field" key={name}><label htmlFor={`edit-${name}`}>{label}</label><input id={`edit-${name}`} type={name === 'email' ? 'email' : 'text'} maxLength={name === 'email' ? 254 : 100} value={form[name]} disabled={busy} aria-invalid={Boolean(fieldErrors[name])} aria-describedby={fieldErrors[name] ? `edit-${name}-error` : undefined} onChange={(event) => setForm({ ...form, [name]: event.target.value })} />{fieldErrors[name] && <p id={`edit-${name}-error`} className="field-error">{fieldErrors[name]}</p>}</div>)}
    {error && <p role="alert" className="field-error">{error}</p>}
    <div className="dialog-actions"><button className="capture-button capture-button--secondary action-with-icon" type="button" disabled={busy} onClick={onClose}><WorkspaceIcon name="close" className="action-icon" />Cancel</button><button className="capture-button capture-button--primary action-with-icon" disabled={busy}><WorkspaceIcon name="check" className="action-icon" />{busy ? 'Saving…' : 'Save changes'}</button></div>
  </form>;
}

function ChangeAccountStatus({ user, activate, onClose, onBusyChange, onComplete, onExpired }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit() {
    if (busy) return; setBusy(true); onBusyChange(true); setError('');
    try { await (activate ? activateUser : deactivateUser)(user.id); onComplete(); }
    catch (failure) { if (failure.status === 401) onExpired(); else setError(failure.message); }
    finally { setBusy(false); onBusyChange(false); }
  }
  return <><p>{activate ? 'Activate' : 'Deactivate'} <strong>{user.firstName} {user.lastName}</strong> ({user.email})? {activate ? 'The account will be able to sign in again. Previous sessions remain invalid.' : 'This account will lose access to WITNESS.'}</p><p>Confirm to continue.</p>{error && <p role="alert" className="field-error">{error}</p>}<div className="dialog-actions"><button className="capture-button capture-button--secondary action-with-icon" type="button" disabled={busy} onClick={onClose}><WorkspaceIcon name="close" className="action-icon" />Cancel</button><button className={`capture-button capture-button--${activate ? 'success' : 'danger'} action-with-icon`} type="button" disabled={busy} onClick={submit}><WorkspaceIcon name={activate ? 'userCheck' : 'userX'} className="action-icon" />{busy ? (activate ? 'Activating…' : 'Deactivating…') : (activate ? 'Activate account' : 'Deactivate account')}</button></div></>;
}

function DeleteAccount({ user, busy, onBusy, onCancel, onComplete }) {
  const navigate = useNavigate();
  const [error, setError] = useState('');
  const pending = useRef(false);

  async function removeAccount() {
    if (pending.current) return;
    pending.current = true;
    onBusy(true);
    setError('');
    try {
      await deleteUser(user.id);
      onComplete();
    } catch (failure) {
      if (failure.status === 401) navigate('/login', { replace: true });
      else setError(failure.message);
    } finally {
      pending.current = false;
      onBusy(false);
    }
  }

  return <>
    <p>Permanently delete <strong>{user.firstName} {user.lastName}</strong> ({user.email})?</p>
    <p>This ends account access and cannot be undone. Accounts with retained security records must be deactivated instead.</p>
    {error && <p role="alert">{error}</p>}
    <div className="dialog-actions">
      <button type="button" className="capture-button capture-button--secondary" disabled={busy} onClick={onCancel}>Cancel</button>
      <button type="button" className="capture-button capture-button--danger action-with-icon" disabled={busy} onClick={removeAccount}>
        <WorkspaceIcon name="trash" className="action-icon" />{busy ? 'Deleting…' : 'Delete user'}
      </button>
    </div>
  </>;
}
