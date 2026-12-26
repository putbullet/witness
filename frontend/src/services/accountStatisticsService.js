import { apiRequest } from './sessionService.js';

const statisticsPath = '/admin/statistics/accounts';

function check(response, fallback) {
  if (response.ok) return response;
  const messages = {
    401: 'Your session has expired. Please sign in again.',
    403: 'You do not have permission to access account statistics.',
    409: 'Account statistics have changed. Refresh the dashboard before exporting.',
  };
  const error = new Error(messages[response.status] || fallback);
  error.status = response.status;
  throw error;
}

export async function getAccountStatistics(signal) {
  const response = check(await apiRequest(statisticsPath, { signal }), 'Unable to load account statistics.');
  return response.json();
}

export async function getAccountStatisticsCsv(snapshot) {
  const response = check(await apiRequest(
    `${statisticsPath}/export.csv?${new URLSearchParams({ snapshot })}`,
    { headers: { Accept: 'text/csv' } },
  ), 'Unable to export account statistics. Please try again.');
  if (!response.headers.get('content-type')?.toLowerCase().startsWith('text/csv')) {
    throw new Error('The server returned an unexpected CSV file.');
  }
  return response.blob();
}
