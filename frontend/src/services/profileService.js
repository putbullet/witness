import { apiRequest, getCsrfHeaders } from './sessionService.js';

export async function updateOwnProfile(fields) {
  const csrfHeaders = await getCsrfHeaders('Unable to prepare your profile update.');
  const response = await apiRequest('/auth/me', {
    method: 'PUT',
    headers: { ...csrfHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify(fields),
  });

  if (!response.ok) {
    let problem = {};
    try { problem = await response.json(); } catch { /* Security responses can be empty. */ }
    const messages = {
      400: 'Please check the submitted information.',
      401: 'Your session has expired. Please sign in again.',
      403: 'Your request expired. Refresh the page and try again.',
      409: 'This email address is already in use.',
    };
    const error = new Error(typeof problem.message === 'string' ? problem.message : messages[response.status] || 'Unable to update your profile. Please try again.');
    error.status = response.status;
    error.fieldErrors = problem.fieldErrors || {};
    throw error;
  }

  let account;
  try { account = await response.json(); } catch (cause) {
    throw new Error('The server returned invalid account information.', { cause });
  }
  if (typeof account?.email !== 'string' || typeof account?.firstName !== 'string' || typeof account?.lastName !== 'string' || !['ADMIN', 'USER'].includes(account?.role)) {
    throw new Error('The server returned invalid account information.');
  }
  return account;
}
