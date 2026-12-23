import { displayPage } from './displayPages.js';
import { searchRequest } from './searchRequest.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const FILTERS = ['all', 'normal', 'suspicious'];

const resultsError = (status) => {
  const messages = {
    400: 'The requested results page or filter is invalid.',
    403: 'Your account cannot view analysis results.',
    404: 'No completed analysis results were found.',
    409: 'Results are unavailable for this analysis. It may be unfinished or incomplete.',
    413: 'Too many results to export. Apply a narrower filter.',
    503: 'The analysis results service is currently unavailable.',
  };
  const error = new Error(messages[status] || 'Unable to load analysis results.');
  error.status = status;
  return error;
};

const isOptionalString = (value) => value === undefined || value === null || typeof value === 'string';
const isOptionalPort = (value) =>
  value === undefined || value === null || (Number.isSafeInteger(value) && value >= 0 && value <= 65535);
const isOptionalProbability = (value) =>
  value === undefined || value === null || (Number.isFinite(value) && value >= 0 && value <= 1);

export async function getAnalysisResults({ analysisId, captureId, page, filter = 'all', signal, term, tenRows = false, blocks }) {
  if (tenRows) {
    return displayPage({
      page, serverSize: 50, field: 'predictions', signal,
      blocks,
      load: index => getAnalysisResults({ analysisId, captureId, filter, page: index, term, signal }),
    });
  }
  if (!FILTERS.includes(filter)) throw new Error('The requested results filter is invalid.');
  const path = analysisId
    ? `/analyses/${encodeURIComponent(analysisId)}/results`
    : `/analyses/captures/${encodeURIComponent(captureId)}/latest-results`;
  const query = new URLSearchParams({ page: String(page) });
  if (filter !== 'all') query.set('filter', filter);
  const response = await searchRequest(`${path}?${query}`, term, { signal });

  if (!response.ok) {
    throw resultsError(response.status);
  }

  const results = await response.json();
  const filteredCount = filter === 'normal' ? results?.benignFlows
    : filter === 'suspicious' ? results?.maliciousFlows : results?.totalFlows;
  if (!results || !UUID_PATTERN.test(results.analysisId) || !UUID_PATTERN.test(results.captureId)
    || (analysisId && results.analysisId.toLowerCase() !== analysisId.toLowerCase())
    || (captureId && results.captureId.toLowerCase() !== captureId.toLowerCase())
    || results.page !== page || results.filter !== filter
    || !Number.isSafeInteger(results.totalPages) || results.totalPages < 0
    || !isCount(results.totalFlows) || !isCount(results.benignFlows)
    || !isCount(results.maliciousFlows) || !isCount(results.totalElements)
    || results.benignFlows > results.totalFlows
    || results.totalFlows - results.benignFlows !== results.maliciousFlows
    || (term ? results.totalElements > filteredCount : results.totalElements !== filteredCount)
    || results.totalPages !== Math.ceil(results.totalElements / 50)
    || !isOptionalString(results.modelVersion)
    || !Array.isArray(results.predictions)
    || results.predictions.length > 50
    || results.predictions.length !== (page < results.totalPages
      ? Math.min(50, results.totalElements - page * 50) : 0)
    || results.predictions.some((row) => !row || !Number.isSafeInteger(row.flowIndex)
      || row.flowIndex < 0 || typeof row.observationId !== 'string'
      || !row.observationId || !['BENIGN', 'MALICIOUS'].includes(row.canonicalLabel)
      || !isOptionalProbability(row.maliciousProbability)
      || !isOptionalString(row.sourceIp)
      || !isOptionalString(row.destinationIp)
      || !isOptionalPort(row.sourcePort)
      || !isOptionalPort(row.destinationPort)
      || (row.protocolNumber !== undefined && row.protocolNumber !== null
        && (!Number.isSafeInteger(row.protocolNumber) || row.protocolNumber < 0 || row.protocolNumber > 255))
      || !isOptionalString(row.flowStartedAt)
      || (filter === 'normal' && row.canonicalLabel !== 'BENIGN')
      || (filter === 'suspicious' && row.canonicalLabel !== 'MALICIOUS'))) {
    throw new Error('The server returned unexpected analysis results.');
  }
  return results;
}

export async function getAnalysisResultsCsv({ analysisId, filter, signal, term }) {
  if (!UUID_PATTERN.test(analysisId) || !FILTERS.includes(filter)) {
    throw new Error('The requested results filter is invalid.');
  }
  const query = filter === 'all' ? '' : `?filter=${filter}`;
  const response = await searchRequest(
    `/analyses/${encodeURIComponent(analysisId)}/results/export.csv${query}`,
    term, { signal, headers: { Accept: 'text/csv' } },
  );
  if (!response.ok) throw resultsError(response.status);
  if (!response.headers?.get('content-type')?.toLowerCase().startsWith('text/csv')) {
    throw new Error('The server returned an unexpected CSV file.');
  }
  return response.blob();
}
