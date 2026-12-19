import { apiRequest, getCsrfHeaders } from './sessionService.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ANALYSIS_STATUSES = ['PENDING', 'RUNNING', 'COMPLETED', 'FAILED'];

const SUBMISSION_ERROR_MESSAGES = {
  INVALID_CAPTURE_ID: 'A valid capture identifier is required.',
  INVALID_ANALYSIS_REQUEST: 'The analysis request is invalid.',
  ACCOUNT_INACTIVE: 'This account cannot submit analyses.',
  CAPTURE_NOT_FOUND: 'The requested capture was not found.',
  CAPTURE_NOT_AVAILABLE: 'This capture is not available for analysis yet.',
  DUPLICATE_ANALYSIS: 'An analysis is already queued or running for this capture.',
  QUEUE_FULL: 'The analysis queue is full. Try again later.',
  MODEL_UNAVAILABLE:
    'No validated ML model is active right now. An approved model must be registered before analyses can run.',
  MODEL_NOT_READY:
    'The ML engine does not have an approved model loaded right now.',
  ANALYSIS_UNAVAILABLE: 'The analysis service could not queue this request. Try again later.',
};

export class AnalysisApiError extends Error {
  constructor(status, message, code = '') {
    super(message);
    this.name = 'AnalysisApiError';
    this.status = status;
    this.code = code;
  }
}

async function readJsonSafe(response) {
  try {
    return await response.json();
  } catch (error) {
    if (error?.name === 'AbortError') throw error;
    return null;
  }
}

function fallbackMessageForStatus(status) {
  switch (status) {
    case 400:
      return SUBMISSION_ERROR_MESSAGES.INVALID_ANALYSIS_REQUEST;
    case 401:
      return 'Your session has expired. Sign in again to continue.';
    case 403:
      return 'This analysis request was denied. Refresh the page and try again.';
    case 404:
      return SUBMISSION_ERROR_MESSAGES.CAPTURE_NOT_FOUND;
    case 409:
      return 'This capture already has an open analysis or is not available for analysis.';
    case 429:
      return SUBMISSION_ERROR_MESSAGES.QUEUE_FULL;
    case 503:
      return SUBMISSION_ERROR_MESSAGES.MODEL_UNAVAILABLE;
    default:
      return 'Unable to submit the analysis request. Try again later.';
  }
}

function isAnalysisResponse(value) {
  return Boolean(
    value &&
      typeof value.id === 'string' &&
      UUID_PATTERN.test(value.id) &&
      typeof value.captureId === 'string' &&
      UUID_PATTERN.test(value.captureId) &&
      ANALYSIS_STATUSES.includes(value.status) &&
      typeof value.createdAt === 'string' &&
      Number.isFinite(Date.parse(value.createdAt)),
  );
}

/**
 * Queues an asynchronous intrusion analysis for an owned AVAILABLE capture.
 */
export async function submitAnalysis({ captureId }) {
  if (typeof captureId !== 'string' || !UUID_PATTERN.test(captureId)) {
    throw new AnalysisApiError(
      400,
      SUBMISSION_ERROR_MESSAGES.INVALID_CAPTURE_ID,
      'INVALID_CAPTURE_ID',
    );
  }

  const csrfHeaders = await getCsrfHeaders('Unable to prepare the analysis request.');
  const response = await apiRequest('/analyses', {
    method: 'POST',
    headers: {
      ...csrfHeaders,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ captureId }),
  });

  if (response.status !== 202) {
    const problem = await readJsonSafe(response);
    const code = typeof problem?.code === 'string' ? problem.code : '';
    const message = SUBMISSION_ERROR_MESSAGES[code] || fallbackMessageForStatus(response.status);
    throw new AnalysisApiError(response.status, message, code);
  }

  const analysis = await readJsonSafe(response);
  if (!isAnalysisResponse(analysis)) {
    throw new AnalysisApiError(
      response.status,
      'The server returned unexpected analysis confirmation data.',
    );
  }

  return analysis;
}
