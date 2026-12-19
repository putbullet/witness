import { apiRequest, getCsrfHeaders } from './sessionService.js';
import { validExplanation } from './explanationContract.js';

const messages = {
  400: 'Choose a valid observation and explanation method.',
  401: 'Your session has expired. Please sign in again.',
  403: 'Your account cannot request this explanation.',
  404: 'This analysis or observation was not found.',
  409: 'Verified explanation inputs are unavailable or incompatible for this prediction.',
  413: 'This explanation exceeds supported limits.',
  429: 'The explanation service is busy. Try again later.',
  502: 'The explanation service returned an invalid response.',
  503: 'This explanation is not available yet. Try again later.',
  504: 'The explanation took too long. Try again later.',
};
function failure(status) { return Object.assign(new Error(messages[status] || 'Unable to load this explanation.'), { status }); }

export async function requestExplanation(expected, { signal } = {}) {
  if (!['SHAP', 'LIME'].includes(expected.method) || typeof expected.observationId !== 'string'
    || !expected.observationId.trim() || [...expected.observationId].length > 255) throw failure(400);
  const headers = await getCsrfHeaders('Unable to prepare the explanation request.', { signal });
  signal?.throwIfAborted();
  const response = await apiRequest(`/analyses/${encodeURIComponent(expected.analysisId)}/explanations`, {
    method: 'POST', signal, headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ observationId: expected.observationId, method: expected.method }),
  });
  if (response.status !== 200) throw failure(response.status);
  if (!response.headers.get('Content-Type')?.toLowerCase().startsWith('application/json')) throw failure(502);
  const reader = response.body?.getReader();
  if (!reader) throw failure(502);
  let length = 0;
  const chunks = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > 256 * 1024) throw failure(502);
      chunks.push(value);
    }
  } finally { await reader.cancel(); reader.releaseLock(); }
  signal?.throwIfAborted();
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  try {
    const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (!validExplanation(result, expected)) throw failure(502);
    return result;
  } catch { throw failure(502); }
}
