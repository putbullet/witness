import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import { getAnalysisResults } from '../services/analysisResultsService.js';
import AnalysisResultsPage from './AnalysisResultsPage.jsx';

vi.mock('../services/analysisResultsService.js', () => ({ getAnalysisResults: vi.fn() }));

const analysisId = '11111111-1111-4111-8111-111111111111';
const captureId = '22222222-2222-4222-8222-222222222222';
const predictions = [
  { flowIndex: 0, canonicalLabel: 'BENIGN', predictedClass: 'BENIGN', confidence: 0 },
  { flowIndex: 1, canonicalLabel: 'MALICIOUS', predictedClass: 'DoS', confidence: null },
];
const result = (extra = {}) => ({ analysisId, captureId, page: 0, totalPages: 1,
  totalFlows: 2, benignFlows: 1, maliciousFlows: 1, totalElements: 2,
  predictions, ...extra });
const show = (path = `/espace/analyses/${analysisId}/results`) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/espace/analyses/:analysisId/results" element={<AnalysisResultsPage />} />
      <Route path="/espace/captures/:captureId/latest-results" element={<AnalysisResultsPage />} />
    </Routes>
  </MemoryRouter>,
);

beforeEach(() => { getAnalysisResults.mockReset(); });

it('keeps each model class and its score on the matching observation row', async () => {
  getAnalysisResults.mockResolvedValue(result());
  show();

  const table = await screen.findByRole('table');
  const [, first, second] = within(table).getAllByRole('row');
  expect(within(first).getByRole('cell', { name: 'BENIGN' })).toBeInTheDocument();
  expect(within(first).getByRole('cell', { name: '0' })).toBeInTheDocument();
  expect(within(second).getByRole('cell', { name: 'DoS' })).toBeInTheDocument();
  expect(within(second).getByRole('cell', { name: 'Unavailable' })).toBeInTheDocument();
  expect(table).toHaveAccessibleDescription(/scale from 0 to 1/i);
  expect(screen.getByText('Total observations').nextElementSibling).toHaveTextContent('2');
  expect(screen.getByText('Normal observations').nextElementSibling).toHaveTextContent('1');
  expect(screen.getByText('Suspicious observations').nextElementSibling).toHaveTextContent('1');
  expect(screen.getAllByText('50% of total')).toHaveLength(2);
});

it('shows zero counts and an explicit empty state', async () => {
  getAnalysisResults.mockResolvedValue(result({ totalFlows: 0, benignFlows: 0,
    maliciousFlows: 0, totalElements: 0, totalPages: 0, predictions: [] }));
  show();
  expect(await screen.findByText('No observations were recorded.')).toBeInTheDocument();
  expect(screen.getByText('Normal observations').nextElementSibling).toHaveTextContent('0');
  expect(screen.getByText('Suspicious observations').nextElementSibling).toHaveTextContent('0');
  expect(screen.getAllByText('0% of total')).toHaveLength(2);
});

it('keeps global counts across pages and names the completed analysis returned for a capture', async () => {
  const pageOne = result({ page: 1, totalPages: 2, totalFlows: 51,
    benignFlows: 50, maliciousFlows: 1, totalElements: 51,
    predictions: [{ flowIndex: 50, canonicalLabel: 'MALICIOUS' }] });
  getAnalysisResults.mockResolvedValueOnce(result({ totalPages: 2, totalFlows: 51, benignFlows: 50,
    maliciousFlows: 1, totalElements: 51 }));
  getAnalysisResults.mockResolvedValueOnce(pageOne);
  show(`/espace/captures/${captureId}/latest-results`);
  expect(await screen.findByText('Total observations')).toBeInTheDocument();
  expect(screen.getByText('Total observations').nextElementSibling).toHaveTextContent('51');
  expect(screen.getByText(analysisId)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('link', { name: 'Next' }));
  expect(await screen.findByText('Page 2 of 2')).toBeInTheDocument();
  expect(screen.getByText('Total observations').nextElementSibling).toHaveTextContent('51');
  expect(getAnalysisResults).toHaveBeenLastCalledWith(expect.objectContaining({ analysisId, page: 1 }));
});

it('shows loading without a final summary', () => {
  getAnalysisResults.mockImplementation(() => new Promise(() => {}));
  show();
  expect(screen.getByRole('status')).toHaveTextContent('Loading results');
  expect(screen.queryByText('Analysis summary')).not.toBeInTheDocument();
});

it('shows unavailable state without a final summary', async () => {
  getAnalysisResults.mockImplementation(() => Promise.reject(Object.assign(
    new Error('Results are unavailable for this analysis.'), { status: 409 })));
  show();
  expect(await screen.findByRole('alert')).toHaveTextContent('Results are unavailable');
  expect(screen.queryByText('Analysis summary')).not.toBeInTheDocument();
});
