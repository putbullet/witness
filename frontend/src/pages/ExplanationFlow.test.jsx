import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import { login } from '../services/sessionService.js';
import AnalysisResultsPage from './AnalysisResultsPage.jsx';
import shap from '../../../docs/api/xai/v1/fixtures/shap-success.json';
import lime from '../../../docs/api/xai/v1/fixtures/lime-success.json';

const analysisId = shap.identity.analysisId;
const results = {
  analysisId, captureId: '33333333-3333-4333-8333-333333333333',
  modelVersionId: shap.identity.modelVersionId, modelVersion: shap.identity.modelVersion,
  page: 0, totalPages: 1, filter: 'all', totalFlows: 1, benignFlows: 0,
  maliciousFlows: 1, totalElements: 1,
  predictions: [{ flowIndex: 0, observationId: 'flow-000000', canonicalLabel: 'MALICIOUS',
    predictedClass: 'ATTACK', confidence: 0.6224593312018546, maliciousProbability: 0.6224593312018546 }],
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status,
  headers: { 'Content-Type': 'application/json' } });

function mockHttp(shapStatus = 200) {
  const fetch = vi.fn(async (path, options) => {
    if (path === '/api/auth/csrf') return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-csrf' });
    if (path === '/api/auth/login') return new Response(null, { status: 204 });
    if (path === '/api/auth/me') return json({ id: '1', email: 'fixture@example.test', firstName: 'Fixture', lastName: 'User', role: 'USER' });
    if (path === `/api/analyses/${analysisId}/results?page=0`) return json(results);
    if (path.startsWith(`/api/analyses/${analysisId}/explanations/global`)) return new Response(null, { status: 204 });
    if (path.startsWith(`/api/analyses/${analysisId}/explanations?`)) return new Response(null, { status: 204 });
    if (path === `/api/analyses/${analysisId}/explanations`) {
      const { method } = JSON.parse(options.body);
      if (method === 'SHAP' && shapStatus !== 200) return json({ code: 'EXPLANATION_TIMEOUT' }, shapStatus);
      return json(method === 'SHAP' ? shap : lime);
    }
    throw new Error(`Unexpected fixture route: ${path}`);
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

async function signInAndOpenResults() {
  await login({ email: 'fixture@example.test', password: 'synthetic-password' });
  render(<MemoryRouter initialEntries={[`/espace/analyses/${analysisId}/results`]}><Routes>
    <Route path="/espace/analyses/:analysisId/results" element={<AnalysisResultsPage />} />
  </Routes></MemoryRouter>);
  await screen.findByRole('button', { name: 'Load both explanations' });
}

afterEach(() => vi.unstubAllGlobals());

it('follows a synthetic sign-in, saved result, secure requests and aligned UI path', async () => {
  const fetch = mockHttp();
  await signInAndOpenResults();
  fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
  const table = await screen.findByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ });
  const row = within(table).getByRole('rowheader', { name: 'Flow Duration' }).closest('tr');
  expect(row).toHaveTextContent('+1.2 · rank 1');
  expect(row).toHaveTextContent('+0.2 · rank 1 of 2');
  expect(screen.getByText(/Observation: flow-000000 · Target: ATTACK · Model:/)).toHaveTextContent(shap.identity.modelVersion);
  const explanationCalls = fetch.mock.calls.filter(([path]) => path.endsWith('/explanations'));
  expect(explanationCalls).toHaveLength(2);
  expect(explanationCalls.map(([, options]) => JSON.parse(options.body).method)).toEqual(['SHAP', 'LIME']);
  for (const [, options] of explanationCalls) {
    expect(options).toMatchObject({ credentials: 'include', cache: 'no-store',
      headers: expect.objectContaining({ 'X-CSRF-TOKEN': 'synthetic-csrf' }) });
    expect(Object.keys(JSON.parse(options.body)).sort()).toEqual(['method', 'observationId']);
  }
});

it('shows a real error state instead of a SHAP chart when the synthetic gateway times out', async () => {
  mockHttp(504);
  await signInAndOpenResults();
  fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('SHAP: The explanation took too long');
  expect(screen.getByText('LIME · PROBABILITY local surrogate')).toBeVisible();
  expect(screen.queryByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ })).toBeNull();
});
