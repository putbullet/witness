import './WitnessBrand.css';

export default function WitnessBrand() {
  return (
    <span className="dashboard-brand">
      <span className="dashboard-brand__mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" fill="none">
          <path d="m4 8 7 16 5-10 5 10 7-16" />
          <circle cx="4" cy="8" r="2" />
          <circle cx="28" cy="8" r="2" />
        </svg>
      </span>
      <span className="dashboard-brand__wordmark">
        <strong>WITNESS</strong>
        <small>NETWORK ANALYSIS</small>
      </span>
    </span>
  );
}
