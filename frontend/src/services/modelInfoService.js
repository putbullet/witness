function buildError(status, fallback) {
  if (status === 401) return Object.assign(new Error('Please log in again to inspect model information.'), { status });
  if (status === 403) return Object.assign(new Error('Administrator access is required to inspect model information.'), { status });
  return Object.assign(new Error(fallback), { status });
}

export async function getCurrentModelInfo({ signal } = {}) {
  let response;
  try {
    response = await fetch('/api/admin/models/current', {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      signal,
    });
  } catch (error) {
    if (error?.name === 'AbortError') throw error;
    throw new Error('Unable to reach the server to check model information.', { cause: error });
  }

  if (!response.ok) {
    throw buildError(response.status, 'Unable to load model information.');
  }

  return response.json();
}
