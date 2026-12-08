import { API_BASE_URL } from './apiConfig.js';

const baseUrl = API_BASE_URL.replace(/\/+$/, '');

async function apiRequest(path, options = {}) {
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
      'Impossible de joindre le serveur. Veuillez réessayer.',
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
      'Le serveur a renvoyé une réponse inattendue. Veuillez réessayer.',
      { cause: error },
    );
  }
}

async function getCsrfHeaders(
  failureMessage = 'Impossible de préparer la demande.',
) {
  const response = await apiRequest('/auth/csrf');

  if (!response.ok) {
    throw new Error(failureMessage);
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
    throw new Error('Impossible de vérifier votre session.');
  }

  const account = await readJson(response);

  if (!isAccountResponse(account)) {
    throw new Error('Les informations du compte sont invalides.');
  }

  return account;
}

export async function login({ email, password }) {
  const csrfHeaders = await getCsrfHeaders(
    'Impossible de préparer la connexion.',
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
    throw new Error('Adresse email ou mot de passe incorrect.');
  }

  if (response.status === 403) {
    throw new Error('La demande de connexion a expiré. Réessayez.');
  }

  if (response.status !== 204) {
    throw new Error('Le service de connexion est indisponible.');
  }

  const account = await getCurrentUser();

  if (!account) {
    throw new Error('La session n’a pas pu être vérifiée.');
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
    'Impossible de préparer la déconnexion.',
  );
  const response = await apiRequest('/auth/logout', {
    method: 'POST',
    headers: csrfHeaders,
  });

  if (response.status === 403) {
    throw new Error('La demande de déconnexion a expiré. Réessayez.');
  }

  if (response.status !== 204) {
    throw new Error('La déconnexion a échoué. Veuillez réessayer.');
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
        : 'Vérifiez les informations saisies.',
    );
    error.fieldErrors = problem.fieldErrors ?? {};
    throw error;
  }

  if (response.status === 401) {
    throw new Error('Votre session a expiré. Reconnectez-vous.');
  }

  if (response.status === 403) {
    throw new Error(
      'La création a été refusée. Actualisez la page et vérifiez vos droits.',
    );
  }

  if (response.status === 409) {
    const problem = await readJson(response);
    throw new Error(
      typeof problem.message === 'string'
        ? problem.message
        : 'Cette adresse email est déjà utilisée.',
    );
  }

  if (response.status !== 201) {
    throw new Error('Le compte n’a pas pu être créé. Réessayez.');
  }

  const account = await readJson(response);

  if (!isAccountResponse(account) || account.role !== 'USER') {
    throw new Error('Les informations du compte créé sont invalides.');
  }

  return account;
}
