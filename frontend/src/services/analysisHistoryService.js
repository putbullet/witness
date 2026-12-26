import { displayPage } from './displayPages.js';
import { searchRequest } from './searchRequest.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function getAnalysisHistory({ page, signal, term, tenRows = false, admin = false }) {
  if (tenRows) {
    return displayPage({
      page, serverSize: 25, field: 'analyses', signal,
      load: index => getAnalysisHistory({ page: index, term, signal, admin }),
    });
  }
  const path = admin ? '/admin/analyses' : '/analyses';
  const response = await searchRequest(`${path}?page=${page}`, admin ? '' : term, { signal });
  if (!response.ok) {
    const messages = {
      400: 'The requested history page is invalid.',
      403: 'Your account cannot view analysis history.',
    };
    const error = new Error(messages[response.status] || 'Unable to load analysis history.');
    error.status = response.status;
    throw error;
  }

  const history = await response.json();
  if (!history || history.page !== page || typeof history.hasNext !== 'boolean'
      || !Array.isArray(history.analyses) || history.analyses.length > 25
      || (history.hasNext && history.analyses.length !== 25)
      || history.analyses.some((entry) => !entry
        || typeof entry.id !== 'string' || !UUID_PATTERN.test(entry.id)
        || (!admin && (typeof entry.captureId !== 'string' || !UUID_PATTERN.test(entry.captureId)
          || (entry.captureName !== null && typeof entry.captureName !== 'string')))
        || typeof entry.createdAt !== 'string' || !Number.isFinite(Date.parse(entry.createdAt))
        || !['PENDING', 'RUNNING', 'COMPLETED', 'FAILED'].includes(entry.status))) {
    throw new Error('The server returned unexpected analysis history.');
  }
  return history;
}
