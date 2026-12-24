import { useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import { updateOwnProfile } from '../services/profileService.js';
import './ProfilePage.css';

export default function ProfilePage() {
  const account = useOutletContext();
  const navigate = useNavigate();
  const [form, setForm] = useState(() => ({
    firstName: account?.firstName ?? '',
    lastName: account?.lastName ?? '',
    email: account?.email ?? '',
  }));
  const [fieldErrors, setFieldErrors] = useState({});
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);

  async function submit(event) {
    event.preventDefault();
    if (pending.current) return;
    const values = Object.fromEntries(Object.entries(form).map(([key, value]) => [key, value.trim()]));
    const errors = {};
    if (!values.firstName) errors.firstName = 'Enter a first name.';
    if (!values.lastName) errors.lastName = 'Enter a last name.';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(values.email)) errors.email = 'Enter a valid email address.';
    setFieldErrors(errors);
    if (Object.keys(errors).length) return;

    pending.current = true;
    setBusy(true);
    setError('');
    try {
      await updateOwnProfile(values);
      navigate('/login', { replace: true, state: { profileUpdated: true } });
    } catch (failure) {
      if (failure.status === 401) {
        navigate('/login', { replace: true });
      } else {
        setError(failure instanceof Error ? failure.message : 'Unable to update your profile.');
        setFieldErrors(failure.fieldErrors || {});
      }
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return <UserPageShell title="My profile" titleId="profile-title" description="Review and update your account details." fallbackClassName="workspace-panel">
    <div className="profile-details">
      <div className="profile-details__intro">
        <p className="profile-details__eyebrow">ACCOUNT DETAILS</p>
        <h2>Personal information</h2>
        <p>Your changes will be saved to your account. You will need to sign in again after saving.</p>
      </div>
      <form className="profile-form" onSubmit={submit} noValidate>
        <div className="profile-form__names">
          {[['firstName', 'First name'], ['lastName', 'Last name']].map(([name, label]) => <div className="form-field" key={name}>
            <label htmlFor={`profile-${name}`}>{label}</label>
            <input id={`profile-${name}`} type="text" autoComplete={name === 'firstName' ? 'given-name' : 'family-name'} maxLength={100} value={form[name]} disabled={busy} aria-invalid={Boolean(fieldErrors[name])} aria-describedby={fieldErrors[name] ? `profile-${name}-error` : undefined} onChange={(event) => setForm({ ...form, [name]: event.target.value })} />
            {fieldErrors[name] && <p id={`profile-${name}-error`} className="field-error">{fieldErrors[name]}</p>}
          </div>)}
        </div>
        <div className="form-field">
          <label htmlFor="profile-email">Email address</label>
          <input id="profile-email" type="email" autoComplete="email" maxLength={254} value={form.email} disabled={busy} aria-invalid={Boolean(fieldErrors.email)} aria-describedby={fieldErrors.email ? 'profile-email-error' : undefined} onChange={(event) => setForm({ ...form, email: event.target.value })} />
          {fieldErrors.email && <p id="profile-email-error" className="field-error">{fieldErrors.email}</p>}
        </div>
        <div className="profile-form__role"><span>Account role</span><strong>{account?.role === 'ADMIN' ? 'Administrator' : 'User'}</strong></div>
        {error && <p role="alert" className="field-error">{error}</p>}
        <div className="profile-form__actions"><button className="capture-button capture-button--primary" type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save changes'}</button></div>
      </form>
    </div>
  </UserPageShell>;
}
