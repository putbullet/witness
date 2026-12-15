import { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router';
import { getAnalysisResults } from '../services/analysisResultsService.js';
import './AnalysisResultsPage.css';

function AnalysisSummary({ results, resultPath, returnState }) {
  const { totalFlows, benignFlows, maliciousFlows } = results;
  const normalPercent = totalFlows === 0 ? 0 : (benignFlows / totalFlows) * 100;
  const suspiciousPercent = totalFlows === 0 ? 0 : (maliciousFlows / totalFlows) * 100;
  const percent = (value) => `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 }).format(value)}%`;

  return (
    <section className="analysis-results__summary" aria-labelledby="analysis-summary-title">
      <h2 id="analysis-summary-title">Analysis summary</h2>
      <p>Completed analysis <code>{results.analysisId}</code></p>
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
      {results.page > 0 && <p><Link to={resultPath} state={returnState}>Go to the first page</Link></p>}
    </section>
  );
}

function Results({ analysisId, captureId, page, returnState }) {
  const navigate = useNavigate();
  const [results, setResults] = useState(null);
  const [errorMessage, setErrorMessage] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    if (page === null) return undefined;

    getAnalysisResults({ analysisId, captureId, page, signal: controller.signal })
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
  }, [analysisId, captureId, page, navigate]);

  if (page === null) return <p role="alert">The requested results page is invalid.</p>;
  if (errorMessage) return <p role="alert">{errorMessage}</p>;
  if (!results) return <p role="status">Loading results…</p>;

  const resultPath = `/espace/analyses/${encodeURIComponent(results.analysisId)}/results`;
  return (
    <>
      <AnalysisSummary results={results} resultPath={resultPath} returnState={returnState} />
      <section id="analysis-details" aria-labelledby="analysis-details-title">
        <h2 id="analysis-details-title">Detailed results</h2>
        {results.predictions.length === 0 ? (
          <p>{page === 0 ? 'No observations were recorded.' : 'This page has no observations.'}</p>
        ) : (
          <>
            <p id="score-description">The model assigns the displayed class a score on a scale from 0 to 1. Treat it as an uncalibrated model output.</p>
            <div className="analysis-results__table" role="region" aria-label="Prediction rows" tabIndex={0}>
              <table aria-describedby="score-description">
                <thead>
                  <tr>
                    <th scope="col">Observation</th>
                    <th scope="col">Classification</th>
                    <th scope="col">Predicted class</th>
                    <th scope="col">Model score</th>
                  </tr>
                </thead>
                <tbody>
                  {results.predictions.map(({ flowIndex, canonicalLabel, predictedClass, confidence }) => {
                    const label = typeof predictedClass === 'string' ? predictedClass.trim() : '';
                    const hasScore = label && Number.isFinite(confidence) && confidence >= 0 && confidence <= 1;
                    return (
                      <tr key={flowIndex}>
                        <th scope="row">{flowIndex + 1}</th>
                        <td>{canonicalLabel === 'BENIGN' ? 'Normal' : 'Suspicious'}</td>
                        <td>{label || 'Unavailable'}</td>
                        <td>{hasScore ? confidence.toString() : 'Unavailable'}</td>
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
            {page > 0 && <Link to={`${resultPath}?page=${page - 1}`} state={returnState}>Previous</Link>}
            <span>Page {page + 1} of {results.totalPages}</span>
            {page + 1 < results.totalPages && (
              <Link to={`${resultPath}?page=${page + 1}`} state={returnState}>Next</Link>
            )}
          </nav>
        )}
      </section>
    </>
  );
}

export default function AnalysisResultsPage() {
  const { analysisId, captureId } = useParams();
  const [search] = useSearchParams();
  const { state } = useLocation();
  const historyPage = state?.historyPage;
  const fromHistory = analysisId && Number.isSafeInteger(historyPage) && historyPage >= 0;
  const pageParam = search.get('page') ?? '0';
  const page = /^\d+$/.test(pageParam) && Number.isSafeInteger(Number(pageParam))
    ? Number(pageParam)
    : null;

  return (
    <main className="analysis-results" aria-labelledby="analysis-results-title">
      {fromHistory
        ? <Link to={`/espace/analyses?page=${historyPage}`}>Back to analysis history</Link>
        : <Link to="/espace#capture-library">Back to captures</Link>}
      <h1 id="analysis-results-title">Analysis results</h1>
      <Results
        key={`${analysisId ? 'analysis' : 'capture'}:${analysisId ?? captureId}:${page}`}
        analysisId={analysisId}
        captureId={captureId}
        page={page}
        returnState={fromHistory ? { historyPage } : undefined}
      />
    </main>
  );
}
