import { apiRequest } from './sessionService.js';

const serviceNames = ['application', 'engine'];
const states = ['UP', 'DOWN', 'UNKNOWN'];
const reasons = ['HEALTHY', 'UNHEALTHY', 'TIMEOUT', 'CHECK_FAILED'];

export async function getServiceAvailability({ signal } = {}) {
  const response = await apiRequest('/admin/services/health', { signal });
  if (!response.ok) {
    const error = new Error(response.status === 401
      ? 'Your session has expired. Please sign in again.'
      : response.status === 403
        ? 'You do not have access to service status.'
        : 'Unable to check service availability.');
    error.status = response.status;
    throw error;
  }

  let body;
  try { body = await response.json(); } catch (cause) {
    throw new Error('Unable to read service status.', { cause });
  }
  if (!Array.isArray(body?.services) || body.services.length !== serviceNames.length
      || !serviceNames.every((name) => body.services.some((item) => item?.service === name))) {
    throw new Error('Service status is unavailable.');
  }
  for (const item of body.services) {
    if (!serviceNames.includes(item.service) || !states.includes(item.state)
        || !reasons.includes(item.reason) || !Number.isFinite(Date.parse(item.checkedAt))) {
      throw new Error('Service status is unavailable.');
    }
  }
  return body.services;
}
