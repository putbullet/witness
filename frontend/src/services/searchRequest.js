import { apiRequest } from './sessionService.js';

export async function searchRequest(path, term, options) {
  if (!term) return apiRequest(path, options);
  const response = await apiRequest(path, {
    ...options,
    headers: { ...options.headers, 'X-Witness-Search': encodeURIComponent(term) },
  });
  if (response.ok && response.headers.get('X-Witness-Search-Applied') !== 'true') {
    throw new Error('Search is unavailable on this server. Reset filters to view all records.');
  }
  return response;
}
