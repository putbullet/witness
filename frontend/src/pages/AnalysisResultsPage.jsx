import SearchField from '../components/SearchField.jsx';
import useServerSearch from '../components/useServerSearch.js';
import { PAGE_SIZE } from '../services/displayPages.js';
import Pagination from '../components/Pagination.jsx';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';
import { getAnalysisResults, getAnalysisResultsCsv } from '../services/analysisResultsService.js';
import ExplanationPanel from '../components/ExplanationPanel.jsx';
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
  if (!sourceIp && !destinationIp) return Number.isSafeInteger(protocolNumber)
    ? PROTOCOL_NAMES[protocolNumber] || `Proto ${protocolNumber}` : '—';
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

function AnalysisSummary({ results, firstPagePath, returnState, children }) {
  const { totalFlows, benignFlows, maliciousFlows, modelVersion } = results;
  const normalPercent = totalFlows === 0 ? 0 : (benignFlows / totalFlows) * 100;
  const suspiciousPercent = totalFlows === 0 ? 0 : (maliciousFlows / totalFlows) * 100;
  const percent = (value) => `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 }).format(value)}%`;

  return (
    <section className="analysis-results__summary" aria-labelledby="analysis-summary-title">
      <div className="summary-heading"><h2 id="analysis-summary-title">Analysis summary</h2>{children}</div>
      <div className="result-meta">
        <strong>{returnState?.captureName || 'Capture name unavailable'}</strong>
        <span>{returnState?.createdAt ? 'Requested ' + new Date(returnState.createdAt).toLocaleString() : 'Request time unavailable'}</span>
        {!modelVersion && <span>Model version unavailable</span>}
      </div>
      <p>
        <span className="account-status is-active">Completed analysis</span> <code>{results.analysisId}</code>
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
          <span>Entire analysis</span>
        </div>
        <div className="analysis-results__card">
          <span>Normal observations</span>
          <strong>{benignFlows.toLocaleString('en-US')}</strong>
          <span>{totalFlows ? percent(normalPercent) + ' of total' : 'Share unavailable'}</span>
        </div>
        <div className="analysis-results__card">
          <span>Suspicious observations</span>
          <strong>{maliciousFlows.toLocaleString('en-US')}</strong>
          <span>{totalFlows ? percent(suspiciousPercent) + ' of total' : 'Share unavailable'}</span>
        </div>
        <div className="analysis-results__card share">
          <span>Suspicious share</span>
          <strong>{totalFlows ? percent(suspiciousPercent) : '—'}</strong>
          <span>Entire analysis</span>
        </div>
      </div>
      {totalFlows > 0 && (
        <div className="flow-distribution">
        <div className="distribution-key"><span>Normal · {benignFlows.toLocaleString()}</span><span>Suspicious · {maliciousFlows.toLocaleString()}</span></div>
        <div className="analysis-results__distribution" role="img"
          aria-label={`${percent(normalPercent)} normal and ${percent(suspiciousPercent)} suspicious observations`}>
          <span style={{ width: `${normalPercent}%` }} />
        </div></div>
      )}
      <p>Suspicious observations are model predictions, not confirmed attacks.</p>
      <a href="#analysis-details">View detailed results</a>
      {results.page > 0 && <p><Link to={firstPagePath} state={returnState}>Go to the first page</Link></p>}
    </section>
  );
}


function Results({ blocks, analysisId, captureId, page, filter, term, returnState }) {
  const navigate = useNavigate();
  const panel = useRef(null);
  const [results, setResults] = useState(null);
  const [errorMessage, setErrorMessage] = useState('');
  const [exportError, setExportError] = useState('');
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    if (page === null) return undefined;

    getAnalysisResults({ analysisId, captureId, page, filter, term, tenRows: true, blocks, signal: controller.signal })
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
  }, [analysisId, captureId, page, filter, navigate, blocks, term]);

  async function exportCsv() {
    setExportError('');
    setExporting(true);
    try {
      const file = await getAnalysisResultsCsv({ analysisId: results.analysisId, filter, ...(term && { term }) });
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
      <AnalysisSummary results={results} firstPagePath={pagePath(0)} returnState={returnState}>
        <div className="export-filter">
          <span>Filter · {filter}</span>
          <button type="button" className="capture-button capture-button--primary" onClick={exportCsv} disabled={exporting}>
            <WorkspaceIcon name="download" className="action-icon" />
            {exporting ? 'Preparing CSV…' : 'Export CSV'}
          </button>
        </div>
      </AnalysisSummary>
      {exportError && <p role="alert">{exportError}</p>}
      <section id="analysis-details" aria-labelledby="analysis-details-title">
        <h2 id="analysis-details-title">Detailed results</h2>
        <div className="analysis-results__controls">
          <p>{results.totalElements.toLocaleString('en-US')} observations match this filter.</p>
        </div>

        {results.predictions.length === 0 ? (
          <p>{results.totalElements === 0
            ? term ? 'No observations match your search.' : filter === 'all' ? 'No observations were recorded.' : `No ${filter} observations were found.`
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
                    <th scope="col">Explanation</th>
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
                        <td><span className={canonicalLabel === 'BENIGN' ? 'verdict normal' : 'verdict suspicious'}>
                          {canonicalLabel === 'BENIGN' ? 'Normal' : 'Suspicious'}
                        </span></td>
                        <td>{label || 'Unavailable'}</td>
                        <td className="score">{hasScore && <span aria-hidden="true" style={{ width: `${confidence * 100}%` }} />}{hasScore ? confidence.toString() : 'Unavailable'}</td>
                        <td>{formatProbability(maliciousProbability)}</td>
                        <td><button type="button" className="capture-button capture-button--outline capture-button--compact"
                          aria-label={`Explain observation ${observationId}`} onClick={() => panel.current.select(observationId)}>
                          <WorkspaceIcon name="view" className="action-icon" />Explain
                        </button></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
        <Pagination label="Result pages" page={page} size={PAGE_SIZE} count={results.predictions.length}
          total={results.totalElements} path={pagePath} state={returnState} />
      </section>
      <details className="importance-note">
        <summary>Global feature importance</summary>
        <p>Unavailable. No aggregate SHAP ranking is supplied for this analysis. Local contributions describe one observation only.</p>
      </details>
      <ExplanationPanel ref={panel} key={`${results.analysisId}:${page}:${filter}`} results={results} />

    </>
  );
}

export default function AnalysisResultsPage() {
  const { analysisId, captureId } = useParams();
  const [search, setSearch] = useSearchParams();
  const { state } = useLocation();
  const query = useServerSearch();
  const historyPage = state?.historyPage;
  const fromHistory = analysisId && Number.isSafeInteger(historyPage) && historyPage >= 0;
  const pageParam = search.get('page') ?? '0';
  const page = /^\d+$/.test(pageParam) && Number.isSafeInteger(Number(pageParam))
    ? Number(pageParam)
    : null;
  const filter = search.get('filter') ?? 'all';
  const blocks = useMemo(() => {
    // Never cache a moving latest-results alias.
    if (captureId || !analysisId || !filter || query.term) return undefined;
    return new Map();
  }, [captureId, analysisId, filter, query.term]);
  const validFilter = ['all', 'normal', 'suspicious'].includes(filter);

  const changeFilter = (event) => {
    const next = new URLSearchParams();
    if (event.target.value !== 'all') next.set('filter', event.target.value);
    setSearch(next, { state: { ...state, term: query.value.trim() } });
  };

  return (
    <UserPageShell
      title="Analysis results"
      titleId="analysis-results-title"
      description="Flow classifications and observation-level explanations."
      action={{ href: '/espace/analyses', label: 'Analysis history', icon: 'history' }}
      fallbackClassName="analysis-results"
      backLink={fromHistory
        ? <Link className="action-link" state={{ term: state.historyTerm }} to={`/espace/analyses?page=${historyPage}`}><WorkspaceIcon name="back" className="action-icon" />Back to analysis history</Link>
        : <Link className="action-link" to="/espace/captures"><WorkspaceIcon name="back" className="action-icon" />Back to captures</Link>}
    >
      <div className="workspace-toolbar">
        <SearchField label="Search observations" placeholder="Observation ID or IP address" value={query.value} onChange={query.change} />
        <label>Filter observations<select id="results-filter" value={filter} onChange={changeFilter}>
          <option value="all">All</option>
          <option value="normal">Normal</option>
          <option value="suspicious">Suspicious</option>
        </select></label>
        {(query.value || filter !== 'all') && <button className="capture-button capture-button--secondary" onClick={query.reset}>Reset filters</button>}
      </div>
      {query.pending ? <p role="status">Searching…</p> : validFilter ? <Results
        key={`${analysisId ? 'analysis' : 'capture'}:${analysisId ?? captureId}:${page}:${filter}`}
        blocks={blocks}
        analysisId={analysisId}
        captureId={captureId}
        page={page}
        filter={filter}
        term={query.term}
        returnState={state}
      /> : <p role="alert">The requested results filter is invalid.</p>}
    </UserPageShell>
  );
}
