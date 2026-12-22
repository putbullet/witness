import { fireEvent, render, screen, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import ShapContributionChart from './ShapContributionChart.jsx';
import ExplanationComparison from './ExplanationComparison.jsx';
import { requestExplanation } from '../services/explanationService.js';
import { validExplanation } from '../services/explanationContract.js';
import { comparisonProblem, comparisonRows } from '../services/explanationComparison.js';
import shap from '../test/fixtures/wit16-real-model-shap.json';
import lime from '../test/fixtures/wit19-real-model-lime.json';

vi.mock('../services/explanationService.js', () => ({ requestExplanation: vi.fn() }));

const prediction = {
  analysisId: shap.identity.analysisId,
  observationId: shap.identity.observationId,
  flowIndex: shap.identity.flowIndex,
  predictedClass: shap.identity.predictedClass,
  modelVersionId: shap.identity.modelVersionId,
  modelVersion: shap.identity.modelVersion,
};
const results = { ...prediction, predictions: [prediction] };

beforeEach(() => vi.resetAllMocks());

describe('registered v1.2.0 model with the synthetic reference capture', () => {
  it('renders all signed SHAP contributions from the real model response', () => {
    expect(validExplanation(shap, { ...prediction, method: 'SHAP' })).toBe(true);
    expect(shap.shap.additivityValidated).toBe(true);
    expect(shap.shap.contributions).toHaveLength(58);
    expect(shap.shap.contributions.some((entry) => entry.value > 0)).toBe(true);
    expect(shap.shap.contributions.some((entry) => entry.value < 0)).toBe(true);
    expect(shap.shap.contributions.some((entry) => entry.value === 0)).toBe(true);

    render(<ShapContributionChart explanation={shap} />);
    expect(screen.getByText(shap.identity.modelVersion)).toBeVisible();
    expect(screen.getByText('SHAP · RAW')).toBeVisible();
    const ranked = screen.getByRole('list', { name: 'Largest absolute SHAP contributions' });
    expect(within(ranked).getAllByRole('listitem')).toHaveLength(8);
    const first = [...shap.shap.contributions].sort((a, b) => Math.abs(b.value) - Math.abs(a.value))[0];
    expect(within(ranked).getAllByRole('listitem')[0]).toHaveTextContent(first.featureName);
    fireEvent.click(screen.getByText('View all 58 contributions and feature inputs'));
    const table = screen.getByRole('table', { name: /All features in model order/ });
    expect(within(table).getAllByRole('row')).toHaveLength(59);
    const zero = shap.shap.contributions.find((entry) => entry.value === 0);
    expect(within(table).getByRole('rowheader', { name: zero.featureName }).closest('tr'))
      .toHaveTextContent('No change');
  });

  it('compares SHAP and LIME for the same real-model prediction without mixing their scales', async () => {
    expect(validExplanation(lime, { ...prediction, method: 'LIME' })).toBe(true);
    expect(comparisonProblem(shap, lime)).toBeNull();
    expect(comparisonRows(shap, lime)).toHaveLength(58);
    requestExplanation.mockImplementation(({ method }) => Promise.resolve(method === 'SHAP' ? shap : lime));
    render(<MemoryRouter><ExplanationComparison results={results} observationId={prediction.observationId} /></MemoryRouter>);
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    const table = await screen.findByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ });
    expect(requestExplanation.mock.calls.map(([expected]) => expected.method)).toEqual(['SHAP', 'LIME']);
    expect(screen.getByText('LIME · PROBABILITY local surrogate')).toBeVisible();
    expect(within(table).getAllByRole('row')).toHaveLength(59);
    expect(screen.getByText(/Compare feature presence, rank and direction for the same prediction/)).toBeVisible();
    expect(screen.queryByText(/Comparison unavailable/)).toBeNull();
  });
});
