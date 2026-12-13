import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router';
import { getAnalysisResults } from '../services/analysisResultsService.js';
import './AnalysisResultsPage.css';

function Results({ analysisId, captureId, page }) {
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
  if (results.predictions.length === 0) {
    return page === 0 ? <p>No observations were recorded.</p> : (
      <p>This page has no observations. <Link to={resultPath}>Go to the first page</Link></p>
    );
  }

  return (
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
      {results.totalPages > 1 && (
        <nav className="analysis-results__pagination" aria-label="Result pages">
          {page > 0 && <Link to={`${resultPath}?page=${page - 1}`}>Previous</Link>}
          <span>Page {page + 1} of {results.totalPages}</span>
          {page + 1 < results.totalPages && <Link to={`${resultPath}?page=${page + 1}`}>Next</Link>}
        </nav>
      )}
    </>
  );
}

export default function AnalysisResultsPage() {
  const { analysisId, captureId } = useParams();
  const [search] = useSearchParams();
  const pageParam = search.get('page') ?? '0';
  const page = /^\d+$/.test(pageParam) && Number.isSafeInteger(Number(pageParam))
    ? Number(pageParam)
    : null;

  return (
    <main className="analysis-results" aria-labelledby="analysis-results-title">
      <Link to="/espace#capture-library">Back to captures</Link>
      <h1 id="analysis-results-title">Analysis results</h1>
      <Results
        key={`${analysisId ? 'analysis' : 'capture'}:${analysisId ?? captureId}:${page}`}
        analysisId={analysisId}
        captureId={captureId}
        page={page}
      />
    </main>
  );
}
