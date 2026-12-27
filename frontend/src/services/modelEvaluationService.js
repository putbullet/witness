import { apiRequest } from './sessionService.js';

export async function getModelEvaluations({ modelVersionId = '', signal } = {}) {
  const query = modelVersionId ? `?${new URLSearchParams({ modelVersionId })}` : '';
  const response = await apiRequest(`/admin/models/evaluations${query}`, { signal });
  if (!response.ok) {
    const error = new Error(
      response.status === 401
        ? 'Your session has expired. Please sign in again.'
        : response.status === 403
          ? 'Administrator access is required to view model evaluations.'
          : response.status === 404
            ? 'The selected model version could not be found.'
            : 'Unable to load model evaluation metrics.',
    );
    error.status = response.status;
    throw error;
  }

  let body;
  try {
    body = await response.json();
  } catch (cause) {
    throw new Error('Unable to parse model evaluation metrics.', { cause });
  }
  if (!body || typeof body !== 'object' || !Array.isArray(body.evaluations)) {
    throw new Error('Model evaluation data is unavailable.');
  }
  return body;
}
