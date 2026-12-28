import { fireEvent, render, screen, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import GlobalImportancePanel from './GlobalImportancePanel.jsx';
import { requestGlobalImportance, retrieveGlobalImportance } from '../services/explanationService.js';
import globalFixture from '../../../docs/api/xai/v1/fixtures/global-importance.json';

vi.mock('../services/explanationService.js', () => ({
  requestGlobalImportance: vi.fn(),
  retrieveGlobalImportance: vi.fn(),
}));

const results = {
  analysisId: globalFixture.analysisId,
  modelVersionId: globalFixture.modelVersionId,
  modelVersion: globalFixture.modelVersion,
  totalFlows: 10,
  benignFlows: 4,
  maliciousFlows: 6,
};

const show = () => render(
  <MemoryRouter>
    <Routes>
      <Route path="/" element={<GlobalImportancePanel results={results} />} />
      <Route path="/login" element={<p>Sign in again</p>} />
    </Routes>
  </MemoryRouter>,
);

beforeEach(() => {
  vi.resetAllMocks();
  retrieveGlobalImportance.mockResolvedValue(null);
});

describe('GlobalImportancePanel', () => {
  it('computes and renders global SHAP importance chart when requested', async () => {
    requestGlobalImportance.mockResolvedValue(globalFixture);
    show();

    const trigger = await screen.findByRole('button', { name: 'Analyze global importance' });
    fireEvent.click(trigger);

    expect(await screen.findByRole('heading', { name: 'Which features matter most overall?', level: 3 })).toBeVisible();
    const list = screen.getByRole('list', { name: 'Largest mean absolute SHAP feature importances' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(2);
    expect(requestGlobalImportance).toHaveBeenCalledWith(
      expect.objectContaining({
        analysisId: results.analysisId,
        scope: 'ALL_FLOWS',
        sampleSize: 150,
      }),
      expect.any(Object),
    );
  });

  it('loads persisted global importance automatically without recalculation', async () => {
    retrieveGlobalImportance.mockResolvedValue(globalFixture);
    show();

    expect(await screen.findByText('Saved global SHAP importance retrieved.')).toBeVisible();
    expect(screen.getByRole('heading', { name: 'Which features matter most overall?', level: 3 })).toBeVisible();
    expect(requestGlobalImportance).not.toHaveBeenCalled();
  });
});
