import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import ExplanationComparison from './ExplanationComparison.jsx';
import { requestExplanation } from '../services/explanationService.js';
import shap from '../../../docs/api/xai/v1/fixtures/shap-success.json';
import lime from '../../../docs/api/xai/v1/fixtures/lime-success.json';

vi.mock('../services/explanationService.js', () => ({ requestExplanation: vi.fn() }));
const results = { analysisId: shap.identity.analysisId, modelVersionId: shap.identity.modelVersionId,
  modelVersion: shap.identity.modelVersion, predictions: [{ observationId: shap.identity.observationId,
    flowIndex: 0, predictedClass: 'ATTACK', confidence: 0.62 }] };
const show = () => render(<MemoryRouter><Routes><Route path="/" element={<ExplanationComparison results={results} observationId="flow-000000" />} />
  <Route path="/login" element={<p>Sign in again</p>} /></Routes></MemoryRouter>);

beforeEach(() => vi.resetAllMocks());

describe('SHAP and LIME comparison', () => {
  it('requests both methods and keeps their scales separate in the aligned table', async () => {
    requestExplanation.mockImplementation(({ method }) => Promise.resolve(method === 'SHAP' ? shap : lime));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    expect(requestExplanation).toHaveBeenCalledTimes(2);
    expect(requestExplanation.mock.calls.map(([expected]) => expected.method)).toEqual(['SHAP', 'LIME']);
    const table = await screen.findByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ });
    expect(screen.getByText(/different scales/)).toBeVisible();
    expect(screen.getAllByText('SHAP · RAW')).toHaveLength(2);
    expect(screen.getByText('LIME · PROBABILITY local surrogate')).toBeVisible();
    const firstRow = within(table).getByRole('rowheader', { name: 'Flow Duration' }).closest('tr');
    expect(firstRow).toHaveTextContent('+1.2 · rank 1');
    expect(firstRow).toHaveTextContent('+0.2 · rank 1 of 2');
    expect(firstRow).toHaveTextContent('Same direction');
    expect(within(table).getAllByRole('row')).toHaveLength(3);
  });

  it('keeps a successful method visible when the other fails and retries only the failed method', async () => {
    requestExplanation.mockImplementation(({ method }) => method === 'SHAP'
      ? Promise.reject(new Error('SHAP unavailable')) : Promise.resolve(lime));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('SHAP unavailable');
    expect(screen.getByText('LIME · PROBABILITY local surrogate')).toBeVisible();
    expect(screen.queryByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ })).toBeNull();
    requestExplanation.mockImplementation(({ method }) => Promise.resolve(method === 'SHAP' ? shap : lime));
    fireEvent.click(screen.getByRole('button', { name: 'Retry SHAP' }));
    await screen.findByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ });
    expect(requestExplanation.mock.calls.map(([expected]) => expected.method)).toEqual(['SHAP', 'LIME', 'SHAP']);
  });

  it('keeps every LIME condition accessible when SHAP is unavailable', async () => {
    const response = structuredClone(lime);
    response.lime.conditions = Array.from({ length: 9 }, (_, index) => ({
      featureName: `Feature ${index}`, condition: `Feature ${index} > ${index}`, weight: index / 10,
    }));
    requestExplanation.mockImplementation(({ method }) => method === 'SHAP'
      ? Promise.reject(new Error('SHAP unavailable')) : Promise.resolve(response));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('SHAP unavailable');
    fireEvent.click(screen.getByText('View all 9 LIME conditions'));
    expect(screen.getByText('Feature 0 > 0')).toBeVisible();
  });

  it('refuses an aligned comparison for a mismatched prediction', async () => {
    const other = structuredClone(lime);
    other.identity.predictionId = '43';
    requestExplanation.mockImplementation(({ method }) => Promise.resolve(method === 'SHAP' ? shap : other));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('different predictions');
    expect(screen.queryByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ })).toBeNull();
    expect(screen.getByText('SHAP · RAW')).toBeVisible();
    expect(screen.getByText('LIME · PROBABILITY local surrogate')).toBeVisible();
  });

  it('aborts both pending requests on unmount', async () => {
    requestExplanation.mockImplementation(() => new Promise(() => {}));
    const view = show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    const signals = requestExplanation.mock.calls.map(([, options]) => options.signal);
    expect(signals.every((signal) => !signal.aborted)).toBe(true);
    view.unmount();
    await waitFor(() => expect(signals.every((signal) => signal.aborted)).toBe(true));
  });

  it('redirects an expired session during either request', async () => {
    requestExplanation.mockImplementation(({ method }) => method === 'LIME'
      ? Promise.reject(Object.assign(new Error('Expired'), { status: 401 })) : new Promise(() => {}));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    await screen.findByText('Sign in again');
  });
});
