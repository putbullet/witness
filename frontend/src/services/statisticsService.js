import { apiRequest } from './sessionService.js';

export async function getStatistics(signal) {
  const response = await apiRequest('/admin/statistics', { signal });
  if (!response.ok) {
    const error = new Error('Statistics unavailable');
    error.status = response.status;
    throw error;
  }
  return response.json();
}
