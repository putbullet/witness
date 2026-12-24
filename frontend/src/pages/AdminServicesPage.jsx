import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import { getServiceAvailability } from '../services/serviceAvailabilityService.js';
import './AdminServicesPage.css';

const services = [
  { id: 'application', label: 'Application API' },
  { id: 'engine', label: 'Analysis engine' },
];
const descriptions = {
  HEALTHY: 'The health check is passing.',
  UNHEALTHY: 'The health check reports a problem.',
  TIMEOUT: 'The health check timed out.',
  CHECK_FAILED: 'The health check could not be completed.',
};

export default function AdminServicesPage() {
  const navigate = useNavigate();
  const [checks, setChecks] = useState(null);
  const [loading, setLoading] = useState(true);
  const [cooldown, setCooldown] = useState(false);
  const [error, setError] = useState('');
  const request = useRef(null);
  const cooldownTimer = useRef(null);

  async function refresh() {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError('');
    try {
      const result = await getServiceAvailability({ signal: controller.signal });
      if (!controller.signal.aborted) setChecks(result);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401) {
        navigate('/login', { replace: true });
      } else {
        setChecks(null);
        setError(failure instanceof Error ? failure.message : 'Unable to check service availability.');
      }
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
        setCooldown(true);
        clearTimeout(cooldownTimer.current);
        cooldownTimer.current = setTimeout(() => setCooldown(false), 15000);
      }
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    getServiceAvailability({ signal: controller.signal })
      .then((result) => { if (!controller.signal.aborted) setChecks(result); })
      .catch((failure) => {
        if (controller.signal.aborted) return;
        if (failure.status === 401) navigate('/login', { replace: true });
        else {
          setChecks(null);
          setError(failure instanceof Error ? failure.message : 'Unable to check service availability.');
        }
      })
      .finally(() => {
        if (controller.signal.aborted) return;
        setLoading(false);
        setCooldown(true);
        cooldownTimer.current = setTimeout(() => setCooldown(false), 15000);
      });
    return () => { request.current?.abort(); clearTimeout(cooldownTimer.current); };
  }, [navigate]);

  return <UserPageShell title="Service availability" titleId="services-title" description="Current health of the Witness application and analysis engine." fallbackClassName="workspace-panel">
    <div className="service-health__heading">
      <div><h2>Service checks</h2><p>Each result shows the latest verified check. An available engine does not necessarily mean a model is ready.</p></div>
      <button type="button" className="capture-button capture-button--secondary" onClick={refresh} disabled={loading || cooldown} aria-busy={loading}>
        {loading ? 'Checking…' : cooldown ? 'Refresh available shortly' : 'Refresh status'}
      </button>
    </div>
    {error && <p className="capture-feedback capture-feedback--error" role="alert">{error} Current availability is unknown.</p>}
    <div className="service-health__grid" aria-live="polite">
      {services.map(({ id, label }) => {
        const check = checks?.find((item) => item.service === id);
        const state = check?.state ?? 'UNKNOWN';
        const checkedAt = check?.checkedAt;
        return <section className="service-health__card" key={id} aria-label={label}>
          <div className="service-health__card-top"><h3>{label}</h3><span className={`service-health__badge service-health__badge--${state.toLowerCase()}`}>{state === 'UP' ? 'Available' : state === 'DOWN' ? 'Unavailable' : 'Unknown'}</span></div>
          <p>{check ? descriptions[check.reason] : loading ? 'Checking service status…' : 'No verified status is available.'}</p>
          <p className="service-health__time">Last checked: {checkedAt ? <time dateTime={checkedAt}>{new Date(checkedAt).toLocaleString()}</time> : 'Not verified'}</p>
        </section>;
      })}
    </div>
  </UserPageShell>;
}
