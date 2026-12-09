import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import LoginForm from '../components/LoginForm.jsx';
import WitnessBrand from '../components/layout/WitnessBrand.jsx';
import { getCurrentUser } from '../services/sessionService.js';
import './LoginPage.css';

export default function LoginPage() {
  const navigate = useNavigate();

  const [sessionCheck, setSessionCheck] = useState({
    status: 'loading',
    error: '',
  });

  useEffect(() => {
    document.title = 'Witness | Sign in';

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
      <aside className="auth-story" aria-label="Witness workspace">
        <WitnessBrand />
        <div className="auth-story__content">
          <p className="auth-eyebrow">YOUR NETWORK WORKSPACE</p>
          <h2>A clearer view.<br />One capture at a time.</h2>
          <p>A dedicated space for your network captures and the details that matter.</p>
          <div className="auth-network" aria-hidden="true">
            <div className="auth-network__caption"><span>NETWORK CAPTURE</span><span>PCAP / PCAPNG</span></div>
            <svg viewBox="0 0 480 180" fill="none" focusable="false">
              <path className="auth-network__track" d="M0 40h480M0 90h480M0 140h480" />
              <path className="auth-network__route auth-network__route--secondary" d="M0 140h70l50-50h60l50-50h250" />
              <path className="auth-network__route" d="M0 90h105l50 50h80l100-100h145" />
              <path className="auth-network__route auth-network__route--secondary" d="M0 40h65l100 100h140l50-50h125" />
              <g className="auth-network__nodes">
                <circle cx="105" cy="90" r="5" /><circle cx="155" cy="140" r="5" />
                <circle cx="235" cy="140" r="5" /><circle cx="335" cy="40" r="5" />
                <circle cx="435" cy="40" r="5" />
              </g>
            </svg>
            <div className="auth-network__footer"><span>CAPTURE</span><span>ORGANIZE</span><span>REVIEW</span></div>
          </div>
        </div>
        <p className="auth-story__footer">WITNESS <span>Network analysis workspace</span></p>
      </aside>

      <section className="auth-entry" aria-labelledby="login-title">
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

          {sessionCheck.status === 'anonymous' && <LoginForm />}
          <p className="auth-entry__help">Need an account? Contact your Witness administrator.</p>
        </div>
        <p className="auth-entry__footer">Your workspace. Your captures.</p>
      </section>
    </main>
  );
}
