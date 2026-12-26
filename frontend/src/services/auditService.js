import { apiRequest } from './sessionService.js';

export async function getAuditHistory({ page, action, from, to }, signal) {
  const query = new URLSearchParams({ page });
  if (action) query.set('action', action);
  if (from) query.set('from', from);
  if (to) query.set('to', to);
  const response = await apiRequest(`/admin/audit?${query}`, { signal });
  if (!response.ok) {
    const error = new Error('Unable to load action history.');
    error.status = response.status;
    throw error;
  }
  const result = await response.json();
  if (!Array.isArray(result?.events) || typeof result.hasNext !== 'boolean') {
    throw new Error('Invalid history response.');
  }
  return result;
}
