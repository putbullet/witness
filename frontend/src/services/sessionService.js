import { API_BASE_URL } from './apiConfig.js';

const baseUrl = API_BASE_URL.replace(/\/+$/, '');

export async function apiRequest(path, options = {}) {
  try {
    return await fetch(`${baseUrl}${path}`, {
      credentials: 'include',
      cache: 'no-store',
      redirect: 'error',
      ...options,
      headers: {
        Accept: 'application/json',
        ...options.headers,
      },
    });
  } catch (error) {
    if (error?.name === 'AbortError') {
      throw error;
    }

    throw new Error(
      'Unable to connect to the server. Please try again.',
      { cause: error },
    );
  }
}

async function readJson(response) {
  try {
    return await response.json();
  } catch (error) {
    if (error?.name === 'AbortError') {
      throw error;
    }

    throw new Error(
      'The server returned an unexpected response. Please try again.',
      { cause: error },
    );
  }
}

export async function getCsrfHeaders(
  failureMessage = 'Unable to prepare the request.',
  options = {},
) {
  const response = await apiRequest('/auth/csrf', options);

  if (!response.ok) {
    const error = new Error(failureMessage);
    error.status = response.status;
    throw error;
  }

  const csrf = await readJson(response);

  if (
    typeof csrf?.headerName !== 'string' ||
    typeof csrf?.token !== 'string'
  ) {
    throw new Error(failureMessage);
  }

  return { [csrf.headerName]: csrf.token };
}

function isAccountResponse(account) {
  const fields = ['id', 'email', 'firstName', 'lastName'];

  return Boolean(
    account &&
    fields.every((field) => typeof account[field] === 'string') &&
    ['ADMIN', 'USER'].includes(account.role),
  );
}

export async function getCurrentUser({ signal } = {}) {
  const response = await apiRequest('/auth/me', { signal });

  if (response.status === 401) {
    return null;
  }

  if (!response.ok) {
    throw new Error('Unable to verify your session.');
  }

  const account = await readJson(response);

  if (!isAccountResponse(account)) {
    throw new Error('Account information is invalid.');
  }

  return account;
}

export async function login({ email, password }) {
  const csrfHeaders = await getCsrfHeaders(
    'Unable to prepare sign-in.',
  );

  const response = await apiRequest('/auth/login', {
    method: 'POST',
    headers: {
      ...csrfHeaders,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      email: email.trim(),
      password,
    }),
  });

  if (response.status === 401) {
    throw new Error('Incorrect email address or password.');
  }

  if (response.status === 429) {
    throw new Error('Too many sign-in attempts. Please wait and try again.');
  }

  if (response.status === 403) {
    throw new Error('Your sign-in request expired. Please try again.');
  }

  if (response.status !== 204) {
    throw new Error('The sign-in service is unavailable.');
  }

  const account = await getCurrentUser();

  if (!account) {
    throw new Error('The session could not be verified.');
  }

  return account;
}

/**
 * Invalidates the current server session using a CSRF-protected POST.
 *
 * @returns {Promise<void>} Resolves only when the server confirms logout.
 */
export async function logout() {
  const csrfHeaders = await getCsrfHeaders(
    'Unable to prepare sign-out.',
  );
  const response = await apiRequest('/auth/logout', {
    method: 'POST',
    headers: csrfHeaders,
  });

  if (response.status === 403) {
    throw new Error('Your sign-out request expired. Please try again.');
  }

  if (response.status !== 204) {
    throw new Error('Sign-out failed. Please try again.');
  }
}

export async function createUser({ email, firstName, lastName, password }) {
  const csrfHeaders = await getCsrfHeaders();
  const response = await apiRequest('/admin/users', {
    method: 'POST',
    headers: {
      ...csrfHeaders,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ email, firstName, lastName, password }),
  });

  if (response.status === 400) {
    const problem = await readJson(response);
    const error = new Error(
      typeof problem.message === 'string'
        ? problem.message
        : 'Please check the submitted information.',
    );
    error.fieldErrors = problem.fieldErrors ?? {};
    throw error;
  }

  if (response.status === 401) {
    const error = new Error('Your session has expired. Please sign in again.');
    error.status = 401;
    throw error;
  }

  if (response.status === 403) {
    throw new Error(
      'Account creation was denied. Refresh the page and check your permissions.',
    );
  }

  if (response.status === 409) {
    const problem = await readJson(response);
    throw new Error(
      typeof problem.message === 'string'
        ? problem.message
        : 'This email address is already in use.',
    );
  }

  if (response.status !== 201) {
    throw new Error('Unable to create the account. Please try again.');
  }

  const account = await readJson(response);

  if (!isAccountResponse(account) || account.role !== 'USER') {
    throw new Error('The server returned invalid account information.');
  }

  return account;
}
