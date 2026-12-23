import { apiRequest, getCsrfHeaders } from './sessionService.js';

async function check(response, conflict) {
  if (response.status === 204) return;
  if (response.ok) return response.json();
  let problem = {};
  try { problem = await response.json(); } catch { /* Some security responses have no body. */ }
  const messages = {
    401: 'Your session has expired. Please sign in again.',
    403: 'You do not have permission to manage this account.',
    404: 'This account could not be found.',
    409: conflict || 'This email address is already in use.',
  };
  const error = new Error(messages[response.status] || problem.message || 'Unable to manage the account. Please try again.');
  error.status = response.status;
  error.fieldErrors = problem.fieldErrors || {};
  throw error;
}

export async function listUsers({ signal } = {}) {
  const users = await check(await apiRequest('/admin/users', { signal }));
  if (!Array.isArray(users)) throw new Error('The server returned invalid account information.');
  return users;
}

export async function updateUser(id, fields) {
  return check(await apiRequest(`/admin/users/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { ...await getCsrfHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify(fields),
  }));
}

export async function deactivateUser(id) {
  return check(await apiRequest(`/admin/users/${encodeURIComponent(id)}/deactivate`, {
    method: 'PATCH', headers: await getCsrfHeaders(),
  }));
}

export async function activateUser(id) {
  return check(await apiRequest(`/admin/users/${encodeURIComponent(id)}/activate`, {
    method: 'PATCH', headers: await getCsrfHeaders(),
  }));
}

export async function deleteUser(id) {
  return check(await apiRequest(`/admin/users/${encodeURIComponent(id)}`, {
    method: 'DELETE', headers: await getCsrfHeaders(),
  }), 'This account has retained security records. Deactivate it instead to preserve its history.');
}
