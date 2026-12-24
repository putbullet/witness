import ThemeSelect from '../components/ThemeSelect.jsx';
import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import LoginForm from '../components/LoginForm.jsx';
import WitnessBrand from '../components/layout/WitnessBrand.jsx';
import { getCurrentUser } from '../services/sessionService.js';
import './LoginPage.css';

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [paused, setPaused] = useState(false);

  const [sessionCheck, setSessionCheck] = useState({
    status: 'loading',
    error: '',
  });

  useEffect(() => {
    document.title = 'Sign in | WITNESS';

    const controller = new AbortController();

    getCurrentUser({ signal: controller.signal })
      .then((account) => {
        if (controller.signal.aborted) return;

        if (account) {
          navigate(account.role === 'ADMIN' ? '/admin' : '/espace', {
            replace: true,
          });
          return;
        }

        setSessionCheck({
          status: 'anonymous',
          error: '',
        });
      })
      .catch((error) => {
        if (controller.signal.aborted) return;

        setSessionCheck({
          status: 'error',
          error:
            error instanceof Error
              ? error.message
              : 'Unable to verify your session.',
        });
      });

    return () => controller.abort();
  }, [navigate]);

  return (
    <main className="auth-page" aria-labelledby="login-title">
      <aside className={paused ? 'auth-story paused' : 'auth-story'} aria-label="Witness workspace">
        <WitnessBrand />
        <div className="auth-story__content">
          <p className="auth-eyebrow">NETWORK INTRUSION DETECTION</p>
          <h2>Inspect traffic.<br />Explain predictions.</h2>
          <p>Analyze packet captures, review suspicious flows and explore the features behind each prediction.</p>
        </div>
        <button className="motion-toggle" type="button" onClick={() => setPaused(value => !value)}>
          {paused ? 'Resume motion' : 'Pause motion'}
        </button>
      </aside>

      <section className="auth-entry" aria-labelledby="login-title">
        <ThemeSelect />
        <div className="auth-entry__content">
          <div className="auth-entry__heading">
            <p className="auth-eyebrow">WELCOME BACK</p>
            <h1 id="login-title">Sign in to Witness</h1>
            <p>Enter your details to access your workspace.</p>
          </div>

          {sessionCheck.status === 'loading' && (
            <p role="status">Checking your session…</p>
          )}

          {sessionCheck.status === 'error' && (
            <div className="login-form">
              <p className="login-feedback login-feedback--error" role="alert">
                {sessionCheck.error}
              </p>
              <button
                type="button"
                className="login-submit"
                onClick={() => window.location.reload()}
              >
                Try again
              </button>
            </div>
          )}

          {sessionCheck.status === 'anonymous' && location.state?.profileUpdated && <p className="profile-saved-notice" role="status">Profile saved. Sign in again with your updated email address.</p>}
          {sessionCheck.status === 'anonymous' && <LoginForm />}
          <p className="auth-entry__help">Need an account? Contact your Witness administrator.</p>
        </div>
        <p className="auth-entry__footer">Your workspace. Your captures.</p>
      </section>
    </main>
  );
}
