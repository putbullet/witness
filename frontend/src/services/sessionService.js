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

export async function getCurrentUser({ signal } = {}) {
  const response = await apiRequest('/auth/me', { signal });

  if (response.status === 401) {
    return null;
  }

  if (!response.ok) {
    throw new Error('Impossible de vérifier votre session.');
  }

  const account = await readJson(response);
  const fields = ['id', 'email', 'firstName', 'lastName'];

  if (
    !account ||
    fields.some((field) => typeof account[field] !== 'string') ||
    !['ADMIN', 'USER'].includes(account.role)
  ) {
    throw new Error('Les informations du compte sont invalides.');
  }

  return account;
}

export async function login({ email, password }) {
  const csrfResponse = await apiRequest('/auth/csrf');

  if (!csrfResponse.ok) {
    throw new Error('Impossible de préparer la connexion.');
  }

  const csrf = await readJson(csrfResponse);

  if (
    typeof csrf?.headerName !== 'string' ||
    typeof csrf?.token !== 'string'
  ) {
    throw new Error('Impossible de préparer la connexion.');
  }

  const response = await apiRequest('/auth/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      [csrf.headerName]: csrf.token,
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
