import { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { getAnalysisResults, getAnalysisResultsCsv } from '../services/analysisResultsService.js';
import './AnalysisResultsPage.css';

const PROTOCOL_NAMES = {
  1: 'ICMP',
  6: 'TCP',
  17: 'UDP',
  47: 'GRE',
  50: 'ESP',
  51: 'AH',
  58: 'ICMPv6',
  132: 'SCTP',
};

function formatFlowEndpoint(row) {
  const { sourceIp, destinationIp, sourcePort, destinationPort, protocolNumber } = row;
  if (!sourceIp && !destinationIp) return '—';
  const source = sourceIp ? (sourcePort !== null && sourcePort !== undefined ? `${sourceIp}:${sourcePort}` : sourceIp) : '—';
  const destination = destinationIp
    ? (destinationPort !== null && destinationPort !== undefined ? `${destinationIp}:${destinationPort}` : destinationIp)
    : '—';
  const protocol = Number.isSafeInteger(protocolNumber)
    ? ` (${PROTOCOL_NAMES[protocolNumber] || `Proto ${protocolNumber}`})`
    : '';
  return `${source} → ${destination}${protocol}`;
}

function formatProbability(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
    return '—';
  }
  return `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 }).format(value * 100)}%`;
}

function AnalysisSummary({ results, firstPagePath, returnState }) {
  const { totalFlows, benignFlows, maliciousFlows, modelVersion } = results;
  const normalPercent = totalFlows === 0 ? 0 : (benignFlows / totalFlows) * 100;
  const suspiciousPercent = totalFlows === 0 ? 0 : (maliciousFlows / totalFlows) * 100;
  const percent = (value) => `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 }).format(value)}%`;

  return (
    <section className="analysis-results__summary" aria-labelledby="analysis-summary-title">
      <h2 id="analysis-summary-title">Analysis summary</h2>
      <p>
        Completed analysis <code>{results.analysisId}</code>
        {results.captureId && <> · Capture <code>{results.captureId}</code></>}
        {modelVersion && (
          <>
            {' '}· Model version <code>{modelVersion}</code>
          </>
        )}
      </p>
      <div className="analysis-results__cards">
        <div className="analysis-results__card">
          <span>Total observations</span>
          <strong>{totalFlows.toLocaleString('en-US')}</strong>
        </div>
        <div className="analysis-results__card">
          <span>Normal observations</span>
          <strong>{benignFlows.toLocaleString('en-US')}</strong>
          <span>{percent(normalPercent)} of total</span>
        </div>
        <div className="analysis-results__card">
          <span>Suspicious observations</span>
          <strong>{maliciousFlows.toLocaleString('en-US')}</strong>
          <span>{percent(suspiciousPercent)} of total</span>
        </div>
      </div>
      {totalFlows > 0 && (
        <div className="analysis-results__distribution" role="img"
          aria-label={`${percent(normalPercent)} normal and ${percent(suspiciousPercent)} suspicious observations`}>
          <span style={{ width: `${normalPercent}%` }} />
        </div>
      )}
      <p>Suspicious observations are model predictions, not confirmed attacks.</p>
      <a href="#analysis-details">View detailed results</a>
      {results.page > 0 && <p><Link to={firstPagePath} state={returnState}>Go to the first page</Link></p>}
    </section>
  );
}

function ExplainabilityStatus() {
  return (
    <section className="analysis-results__explainability" aria-labelledby="explainability-title">
      <h2 id="explainability-title">Explainability (SHAP)</h2>
      <p className="analysis-results__explainability-badge">Not yet available from backend API</p>
      <p>
        Per-flow and global SHAP feature attributions are not yet exposed by the Spring Boot analysis
        endpoints (the engine <code>TreeExplainer</code> helper and database schema exist, while backend
        orchestration and API delivery remain pending).
      </p>
      <p>
        When enabled, SHAP values show how individual network-flow features positively or negatively
        influence a model prediction—they provide model interpretability, not proof of causation.
      </p>
    </section>
  );
}

function Results({ analysisId, captureId, page, filter, onFilterChange, returnState }) {
  const navigate = useNavigate();
  const [results, setResults] = useState(null);
  const [errorMessage, setErrorMessage] = useState('');
  const [exportError, setExportError] = useState('');
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    if (page === null) return undefined;

    getAnalysisResults({ analysisId, captureId, page, filter, signal: controller.signal })
      .then((response) => {
        if (!controller.signal.aborted) setResults(response);
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        if (error.status === 401) {
          navigate('/login', { replace: true });
        } else {
          setErrorMessage(error instanceof SyntaxError
            ? 'The server returned unexpected analysis results.'
            : error.message);
        }
      });
    return () => controller.abort();
  }, [analysisId, captureId, page, filter, navigate]);

  async function exportCsv() {
    setExportError('');
    setExporting(true);
    try {
      const file = await getAnalysisResultsCsv({ analysisId: results.analysisId, filter });
      const url = URL.createObjectURL(file);
      const link = document.createElement('a');
      link.href = url;
      link.download = `analysis-${results.analysisId}-${filter}.csv`;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      if (error.status === 401) navigate('/login', { replace: true });
      else setExportError(error.message || 'Unable to export analysis results.');
    } finally {
      setExporting(false);
    }
  }

  if (page === null) return <p role="alert">The requested results page is invalid.</p>;
  if (errorMessage) {
    return (
      <div className="analysis-results__error">
        <p role="alert">{errorMessage}</p>
        <p><Link to="/espace/analyses">Check analysis status in history</Link></p>
      </div>
    );
  }
  if (!results) return <p role="status">Loading results…</p>;

  const resultPath = `/espace/analyses/${encodeURIComponent(results.analysisId)}/results`;
  const pagePath = (nextPage) => {
    const query = new URLSearchParams();
    if (filter !== 'all') query.set('filter', filter);
    if (nextPage > 0) query.set('page', String(nextPage));
    return query.size ? `${resultPath}?${query}` : resultPath;
  };
  return (
    <>
      <AnalysisSummary results={results} firstPagePath={pagePath(0)} returnState={returnState} />
      <ExplainabilityStatus />
      <section id="analysis-details" aria-labelledby="analysis-details-title">
        <h2 id="analysis-details-title">Detailed results</h2>
        <div className="analysis-results__controls">
          <label htmlFor="results-filter">Filter observations</label>
          <select id="results-filter" value={filter} onChange={onFilterChange}>
            <option value="all">All</option>
            <option value="normal">Normal</option>
            <option value="suspicious">Suspicious</option>
          </select>
          <button type="button" className="action-with-icon" onClick={exportCsv} disabled={exporting}>
            <WorkspaceIcon name="download" className="action-icon" />
            {exporting ? 'Preparing CSV…' : 'Export CSV'}
          </button>
        </div>
        <p>{results.totalElements.toLocaleString('en-US')} observations match this filter.</p>
        {exportError && <p role="alert">{exportError}</p>}
        {results.predictions.length === 0 ? (
          <p>{results.totalElements === 0
            ? filter === 'all' ? 'No observations were recorded.' : `No ${filter} observations were found.`
            : 'This page has no observations.'}</p>
        ) : (
          <>
            <p id="score-description">The model assigns the displayed class a score on a scale from 0 to 1. Treat it as an uncalibrated model output.</p>
            <div className="analysis-results__table" role="region" aria-label="Prediction rows" tabIndex={0}>
              <table aria-describedby="score-description">
                <thead>
                  <tr>
                    <th scope="col">Observation ID</th>
                    <th scope="col">Network flow</th>
                    <th scope="col">Classification</th>
                    <th scope="col">Predicted class</th>
                    <th scope="col">Model score</th>
                    <th scope="col">Suspicious probability</th>
                  </tr>
                </thead>
                <tbody>
                  {results.predictions.map((row) => {
                    const { observationId, canonicalLabel, predictedClass, confidence, maliciousProbability } = row;
                    const label = typeof predictedClass === 'string' ? predictedClass.trim() : '';
                    const hasScore = label && Number.isFinite(confidence) && confidence >= 0 && confidence <= 1;
                    return (
                      <tr key={observationId}>
                        <th scope="row">{observationId}</th>
                        <td>{formatFlowEndpoint(row)}</td>
                        <td>{canonicalLabel === 'BENIGN' ? 'Normal' : 'Suspicious'}</td>
                        <td>{label || 'Unavailable'}</td>
                        <td>{hasScore ? confidence.toString() : 'Unavailable'}</td>
                        <td>{formatProbability(maliciousProbability)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
        {results.totalPages > 1 && (
          <nav className="analysis-results__pagination" aria-label="Result pages">
            {page > 0 && <Link to={pagePath(page - 1)} state={returnState}>Previous</Link>}
            <span>Page {page + 1} of {results.totalPages}</span>
            {page + 1 < results.totalPages && (
              <Link to={pagePath(page + 1)} state={returnState}>Next</Link>
            )}
          </nav>
        )}
      </section>
    </>
  );
}

export default function AnalysisResultsPage() {
  const { analysisId, captureId } = useParams();
  const [search, setSearch] = useSearchParams();
  const { state } = useLocation();
  const historyPage = state?.historyPage;
  const fromHistory = analysisId && Number.isSafeInteger(historyPage) && historyPage >= 0;
  const pageParam = search.get('page') ?? '0';
  const page = /^\d+$/.test(pageParam) && Number.isSafeInteger(Number(pageParam))
    ? Number(pageParam)
    : null;
  const filter = search.get('filter') ?? 'all';
  const validFilter = ['all', 'normal', 'suspicious'].includes(filter);

  const changeFilter = (event) => {
    const next = new URLSearchParams();
    if (event.target.value !== 'all') next.set('filter', event.target.value);
    setSearch(next, { state });
  };

  return (
    <UserPageShell
      title="Analysis results"
      titleId="analysis-results-title"
      description="Inspect persisted flow classifications, filter predictions, and export CSV reports."
      action={{ href: '/espace/analyses', label: 'Analysis history', icon: 'history' }}
      fallbackClassName="analysis-results"
      backLink={fromHistory
        ? <Link to={`/espace/analyses?page=${historyPage}`}>Back to analysis history</Link>
        : <Link to="/espace/captures">Back to captures</Link>}
    >
      {validFilter ? <Results
        key={`${analysisId ? 'analysis' : 'capture'}:${analysisId ?? captureId}:${page}:${filter}`}
        analysisId={analysisId}
        captureId={captureId}
        page={page}
        filter={filter}
        onFilterChange={changeFilter}
        returnState={fromHistory ? { historyPage } : undefined}
      /> : <p role="alert">The requested results filter is invalid.</p>}
    </UserPageShell>
  );
}
