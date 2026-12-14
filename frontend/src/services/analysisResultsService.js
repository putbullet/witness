import { apiRequest } from './sessionService.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isCount = (value) => Number.isSafeInteger(value) && value >= 0;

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
      409: 'Results are unavailable for this analysis. It may be unfinished or incomplete.',
    };
    const error = new Error(messages[response.status] || 'Unable to load analysis results.');
    error.status = response.status;
    throw error;
  }

  const results = await response.json();
  if (!results || !UUID_PATTERN.test(results.analysisId) || !UUID_PATTERN.test(results.captureId)
    || (analysisId && results.analysisId.toLowerCase() !== analysisId.toLowerCase())
    || (captureId && results.captureId.toLowerCase() !== captureId.toLowerCase())
    || results.page !== page
    || !Number.isSafeInteger(results.totalPages) || results.totalPages < 0
    || !isCount(results.totalFlows) || !isCount(results.benignFlows)
    || !isCount(results.maliciousFlows) || !isCount(results.totalElements)
    || results.benignFlows > results.totalFlows
    || results.totalFlows - results.benignFlows !== results.maliciousFlows
    || results.totalFlows !== results.totalElements
    || results.totalPages !== Math.ceil(results.totalElements / 50)
    || !Array.isArray(results.predictions)
    || results.predictions.length > 50
    || results.predictions.length !== (page < results.totalPages
      ? Math.min(50, results.totalElements - page * 50) : 0)
    || results.predictions.some((row) => !row || !Number.isSafeInteger(row.flowIndex)
      || row.flowIndex < 0 || !['BENIGN', 'MALICIOUS'].includes(row.canonicalLabel))) {
    throw new Error('The server returned unexpected analysis results.');
  }
  return results;
}
