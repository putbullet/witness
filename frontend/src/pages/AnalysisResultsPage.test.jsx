import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import { getAnalysisResults, getAnalysisResultsCsv } from '../services/analysisResultsService.js';
import AnalysisResultsPage from './AnalysisResultsPage.jsx';

vi.mock('../services/analysisResultsService.js', () => ({
  getAnalysisResults: vi.fn(), getAnalysisResultsCsv: vi.fn(),
}));

const analysisId = '11111111-1111-4111-8111-111111111111';
const captureId = '22222222-2222-4222-8222-222222222222';
const predictions = [
  { flowIndex: 0, observationId: 'obs-0', canonicalLabel: 'BENIGN', predictedClass: 'BENIGN', confidence: 0 },
  { flowIndex: 1, observationId: 'obs-1', canonicalLabel: 'MALICIOUS', predictedClass: 'DoS', confidence: null },
];
const result = (extra = {}) => ({ analysisId, captureId, page: 0, totalPages: 1, filter: 'all',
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

beforeEach(() => { getAnalysisResults.mockReset(); getAnalysisResultsCsv.mockReset(); });

it('keeps each model class and its score on the matching observation row', async () => {
  // A score of zero is a real score; a missing score is shown as unavailable.
  getAnalysisResults.mockResolvedValue(result());
  show();

  const table = await screen.findByRole('table');
  const [, first, second] = within(table).getAllByRole('row');
  expect(within(first).getByRole('cell', { name: 'BENIGN' })).toBeInTheDocument();
  expect(within(first).getByRole('cell', { name: '0' })).toBeInTheDocument();
  expect(within(second).getByRole('cell', { name: 'DoS' })).toBeInTheDocument();
  expect(within(second).getByRole('cell', { name: 'Unavailable' })).toBeInTheDocument();
  expect(table).toHaveAccessibleDescription(/scale from 0 to 1/i);
  expect(within(first).getByRole('rowheader')).toHaveTextContent('obs-0');
});

it('shows normal and suspicious percentages from the completed summary', async () => {
  // The visible counters must agree with the returned observation totals.
  getAnalysisResults.mockResolvedValue(result());
  show();

  await screen.findByText('Total observations');
  expect(screen.getByText('Total observations').nextElementSibling).toHaveTextContent('2');
  expect(screen.getByText('Normal observations').nextElementSibling).toHaveTextContent('1');
  expect(screen.getByText('Suspicious observations').nextElementSibling).toHaveTextContent('1');
  expect(screen.getAllByText('50% of total')).toHaveLength(2);
  fireEvent.click(screen.getByRole('button', { name: 'Explain observation obs-1' }));
  expect(screen.getByLabelText('Observation')).toHaveValue('obs-1');
  expect(screen.getByLabelText('Observation')).toHaveFocus();
});

it('shows zero counts and an explicit empty state', async () => {
  // Empty results still show zero counters instead of hiding the summary.
  getAnalysisResults.mockResolvedValue(result({ totalFlows: 0, benignFlows: 0,
    maliciousFlows: 0, totalElements: 0, totalPages: 0, predictions: [] }));
  show();
  expect(await screen.findByText('No observations were recorded.')).toBeInTheDocument();
  expect(screen.getByText('Normal observations').nextElementSibling).toHaveTextContent('0');
  expect(screen.getByText('Suspicious observations').nextElementSibling).toHaveTextContent('0');
  expect(screen.getAllByText('Share unavailable')).toHaveLength(2);
});

it('names the completed analysis returned for a capture', async () => {
  // The capture route must identify which completed analysis produced the results.
  getAnalysisResults.mockResolvedValue(result());
  show(`/espace/captures/${captureId}/latest-results`);

  expect(await screen.findByText(analysisId)).toBeInTheDocument();
});

it('keeps global counts while moving between result pages', async () => {
  // Pagination changes rows, while the summary remains for the whole analysis.
  const pageOne = result({ page: 1, totalPages: 6, totalFlows: 51,
    benignFlows: 50, maliciousFlows: 1, totalElements: 51,
    predictions: Array.from({ length: 10 }, (_, i) => ({
      flowIndex: i + 10, observationId: `obs-${i + 10}`, canonicalLabel: 'BENIGN',
    })) });
  getAnalysisResults.mockResolvedValueOnce(result({ totalPages: 6, totalFlows: 51, benignFlows: 50,
    maliciousFlows: 1, totalElements: 51 }));
  getAnalysisResults.mockResolvedValueOnce(pageOne);
  show();
  expect(await screen.findByText('Total observations')).toBeInTheDocument();
  expect(screen.getByText('Total observations').nextElementSibling).toHaveTextContent('51');
  fireEvent.click(screen.getByRole('link', { name: 'Next' }));
  expect(await screen.findByText('Page 2 of 6')).toBeInTheDocument();
  expect(screen.getByText('Total observations').nextElementSibling).toHaveTextContent('51');
  expect(screen.getByText('Showing 11–20 of 51')).toBeInTheDocument();
  expect(getAnalysisResults).toHaveBeenLastCalledWith(expect.objectContaining({ analysisId, page: 1 }));
});

it('filters from the history result page and resets pagination', async () => {
  getAnalysisResults.mockResolvedValueOnce(result({ page: 5, totalPages: 6,
    totalFlows: 51, benignFlows: 50, maliciousFlows: 1, totalElements: 51,
    predictions: [{ flowIndex: 50, observationId: 'obs-50', canonicalLabel: 'MALICIOUS' }] }));
  getAnalysisResults.mockResolvedValueOnce(result({ filter: 'normal', totalPages: 5, totalFlows: 51,
    benignFlows: 50, maliciousFlows: 1, totalElements: 50,
    predictions: [{ flowIndex: 0, observationId: 'obs-0', canonicalLabel: 'BENIGN' }] }));
  show({ pathname: `/espace/analyses/${analysisId}/results`, search: '?page=5',
    state: { historyPage: 2 } });
  await screen.findByText('Page 6 of 6');
  fireEvent.change(screen.getByRole('combobox', { name: 'Filter observations' }),
    { target: { value: 'normal' } });
  await screen.findByText('50 observations match this filter.');
  expect(getAnalysisResults).toHaveBeenLastCalledWith(expect.objectContaining({
    analysisId, page: 0, filter: 'normal',
  }));
  expect(screen.queryByText('Page 6 of 6')).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Back to analysis history' }))
    .toHaveAttribute('href', '/espace/analyses?page=2');
});

it('shows a clear empty state for a filter without matches', async () => {
  getAnalysisResults.mockResolvedValue(result({ filter: 'suspicious',
    totalFlows: 2, benignFlows: 2, maliciousFlows: 0, totalElements: 0,
    totalPages: 0, predictions: [] }));
  show(`/espace/analyses/${analysisId}/results?filter=suspicious`);
  expect(await screen.findByText('No suspicious observations were found.')).toBeInTheDocument();
  expect(screen.getByText('0 observations match this filter.')).toBeInTheDocument();
});

it('exports the current filter from the analysis returned by the server', async () => {
  const file = new Blob(['CSV'], { type: 'text/csv' });
  getAnalysisResults.mockResolvedValue(result({ filter: 'normal', totalElements: 1,
    predictions: [predictions[0]] }));
  getAnalysisResultsCsv.mockResolvedValue(file);
  URL.createObjectURL = vi.fn(() => 'blob:witness-test');
  URL.revokeObjectURL = vi.fn();
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  show(`/espace/analyses/${analysisId}/results?filter=normal`);
  fireEvent.click(await screen.findByRole('button', { name: 'Export CSV' }));
  await waitFor(() => expect(getAnalysisResultsCsv).toHaveBeenCalledWith({ analysisId, filter: 'normal' }));
  await waitFor(() => expect(URL.createObjectURL).toHaveBeenCalledWith(file));
  expect(click).toHaveBeenCalled();
  click.mockRestore();
});

it('shows loading without a final summary', () => {
  // In-progress data must not be presented as a completed summary.
  getAnalysisResults.mockImplementation(() => new Promise(() => {}));
  show();
  expect(screen.getByRole('status')).toHaveTextContent('Loading results');
  expect(screen.queryByText('Analysis summary')).not.toBeInTheDocument();
});

it('shows unavailable state without a final summary', async () => {
  // An unavailable result must remain an error state, without final counters.
  getAnalysisResults.mockImplementation(() => Promise.reject(Object.assign(
    new Error('Results are unavailable for this analysis.'), { status: 409 })));
  show();
  expect(await screen.findByRole('alert')).toHaveTextContent('Results are unavailable');
  expect(screen.getByRole('link', { name: 'Check analysis status in history' })).toHaveAttribute('href', '/espace/analyses');
  expect(screen.queryByText('Analysis summary')).not.toBeInTheDocument();
});

it('displays model version, network flow metadata, malicious probability, and the explanation interaction', async () => {
  getAnalysisResults.mockResolvedValue(result({
    modelVersion: 'cic-unsw-catboost-v1',
    predictions: [
      {
        flowIndex: 0,
        observationId: 'obs-0',
        canonicalLabel: 'MALICIOUS',
        predictedClass: 'DoS',
        confidence: 0.91,
        maliciousProbability: 0.914,
        sourceIp: '192.0.2.10',
        destinationIp: '198.51.100.20',
        sourcePort: 51422,
        destinationPort: 80,
        protocolNumber: 6,
      },
    ],
    totalFlows: 1,
    benignFlows: 0,
    maliciousFlows: 1,
    totalElements: 1,
  }));
  show();

  expect(await screen.findByText('cic-unsw-catboost-v1')).toBeInTheDocument();
  expect(screen.getByText('192.0.2.10:51422 → 198.51.100.20:80 (TCP)')).toBeInTheDocument();
  expect(screen.getByText('91.4%')).toBeInTheDocument();
  expect(screen.getByRole('heading', { name: 'Prediction explanation' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Explain prediction' })).toBeInTheDocument();
  expect(screen.getByText(/Explanations describe model behavior and do not establish causality/i)).toBeInTheDocument();
});
