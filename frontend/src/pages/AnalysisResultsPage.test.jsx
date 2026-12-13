import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { expect, it, vi } from 'vitest';
import { getAnalysisResults } from '../services/analysisResultsService.js';
import AnalysisResultsPage from './AnalysisResultsPage.jsx';

vi.mock('../services/analysisResultsService.js', () => ({ getAnalysisResults: vi.fn() }));

it('keeps each model class and its score on the matching observation row', async () => {
  getAnalysisResults.mockResolvedValue({
    analysisId: 'analysis-1',
    page: 0,
    totalPages: 1,
    predictions: [
      { flowIndex: 0, canonicalLabel: 'BENIGN', predictedClass: 'BENIGN', confidence: 0 },
      { flowIndex: 1, canonicalLabel: 'MALICIOUS', predictedClass: 'DoS', confidence: null },
    ],
  });

  render(
    <MemoryRouter initialEntries={['/espace/analyses/analysis-1/results']}>
      <Routes>
        <Route path="/espace/analyses/:analysisId/results" element={<AnalysisResultsPage />} />
      </Routes>
    </MemoryRouter>,
  );

  const table = await screen.findByRole('table');
  const [, first, second] = within(table).getAllByRole('row');
  expect(within(first).getByRole('cell', { name: 'BENIGN' })).toBeInTheDocument();
  expect(within(first).getByRole('cell', { name: '0' })).toBeInTheDocument();
  expect(within(second).getByRole('cell', { name: 'DoS' })).toBeInTheDocument();
  expect(within(second).getByRole('cell', { name: 'Unavailable' })).toBeInTheDocument();
  expect(table).toHaveAccessibleDescription(/scale from 0 to 1/i);
});
