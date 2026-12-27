import { apiRequest, getCsrfHeaders } from './sessionService.js';
import { validExplanation, validGlobalImportance } from './explanationContract.js';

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

export function requestExplanation(expected, options = {}) { return loadExplanation(expected, options, false); }
export function retrieveExplanation(expected, options = {}) { return loadExplanation(expected, options, true); }

export function requestGlobalImportance(expected, options = {}) { return loadGlobalImportance(expected, options, false); }
export function retrieveGlobalImportance(expected, options = {}) { return loadGlobalImportance(expected, options, true); }

async function readBoundedJson(response, signal) {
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
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}

async function loadExplanation(expected, { signal } = {}, storedOnly) {
  if (!['SHAP', 'LIME'].includes(expected.method) || typeof expected.observationId !== 'string'
    || !expected.observationId.trim() || [...expected.observationId].length > 255) throw failure(400);
  const headers = storedOnly ? {} : await getCsrfHeaders('Unable to prepare the explanation request.', { signal });
  signal?.throwIfAborted();
  const path = `/analyses/${encodeURIComponent(expected.analysisId)}/explanations`;
  const response = await apiRequest(storedOnly
    ? `${path}?${new URLSearchParams({ observationId: expected.observationId, method: expected.method })}` : path,
  storedOnly ? { method: 'GET', signal } : {
    method: 'POST', signal, headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ observationId: expected.observationId, method: expected.method }),
  });
  if (storedOnly && response.status === 204) return null;
  if (response.status === 409) {
    const data = await response.json().catch(() => null);
    if (data?.code === 'STORED_EXPLANATION_INVALID') throw Object.assign(new Error('The saved explanation is invalid or incomplete.'), { status: 409 });
  }
  if (response.status !== 200) throw failure(response.status);
  try {
    const result = await readBoundedJson(response, signal);
    if (!validExplanation(result, expected)) throw failure(502);
    return result;
  } catch (err) {
    if (err?.status) throw err;
    throw failure(502);
  }
}

async function loadGlobalImportance(expected, { signal } = {}, storedOnly) {
  const scope = expected.scope || 'ALL_FLOWS';
  const sampleSize = expected.sampleSize ?? 150;
  const headers = storedOnly ? {} : await getCsrfHeaders('Unable to prepare the global importance request.', { signal });
  signal?.throwIfAborted();
  const path = `/analyses/${encodeURIComponent(expected.analysisId)}/explanations/global`;
  const query = expected.scope ? `?${new URLSearchParams({ scope: expected.scope })}` : '';
  const response = await apiRequest(storedOnly ? `${path}${query}` : path,
    storedOnly ? { method: 'GET', signal } : {
      method: 'POST', signal, headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope, sampleSize }),
    });
  if (storedOnly && response.status === 204) return null;
  if (response.status === 409) {
    const data = await response.json().catch(() => null);
    if (data?.code === 'STORED_EXPLANATION_INVALID') throw Object.assign(new Error('The saved global importance is invalid or incomplete.'), { status: 409 });
  }
  if (response.status !== 200) throw failure(response.status);
  try {
    const result = await readBoundedJson(response, signal);
    if (!validGlobalImportance(result, expected)) throw failure(502);
    return result;
  } catch (err) {
    if (err?.status) throw err;
    throw failure(502);
  }
}
