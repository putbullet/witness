import { apiRequest } from './sessionService.js';

export async function getAnalysisResults({ analysisId, captureId, page, signal }) {
  const path = analysisId
    ? `/analyses/${encodeURIComponent(analysisId)}/results`
    : `/analyses/captures/${encodeURIComponent(captureId)}/latest-results`;
  const response = await apiRequest(`${path}?page=${page}`, { signal });

  if (!response.ok) {
    const messages = {
      400: 'The requested results page is invalid.',
      403: 'Your account cannot view analysis results.',
      404: 'No completed analysis results were found.',
      409: 'Results are unavailable for this analysis. Check again after it completes.',
    };
    const error = new Error(messages[response.status] || 'Unable to load analysis results.');
    error.status = response.status;
    throw error;
  }

  const results = await response.json();
  if (!results || typeof results.analysisId !== 'string' || results.page !== page
    || !Number.isSafeInteger(results.totalPages) || results.totalPages < 0
    || !Array.isArray(results.predictions)
    || results.predictions.some((row) => !row || !Number.isSafeInteger(row.flowIndex)
      || row.flowIndex < 0 || !['BENIGN', 'MALICIOUS'].includes(row.canonicalLabel))) {
    throw new Error('The server returned unexpected analysis results.');
  }
  return results;
}
