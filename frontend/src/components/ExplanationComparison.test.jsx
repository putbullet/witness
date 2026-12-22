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
    const table = await screen.findByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ });
    expect(requestExplanation.mock.calls.map(([expected]) => expected.method)).toEqual(['SHAP', 'LIME']);
    expect(screen.getByText(/Compare feature presence, rank and direction for the same prediction/)).toBeVisible();
    expect(screen.getAllByText('SHAP · RAW')).toHaveLength(2);
    expect(await screen.findByText('LIME · PROBABILITY local surrogate')).toBeVisible();
    const shapRegion = screen.getByRole('region', { name: 'SHAP' });
    const limeRegion = screen.getByRole('region', { name: 'LIME' });
    expect(within(shapRegion).getByRole('heading', { name: 'What moved this prediction?', level: 5 })).toBeVisible();
    expect(within(limeRegion).getByRole('heading', { name: 'Conditions around this prediction', level: 5 })).toBeVisible();
    const conditions = within(limeRegion).getByRole('list', { name: 'LIME local surrogate conditions' });
    expect(within(conditions).getByText('Increases target surrogate')).toBeVisible();
    expect(within(conditions).getByText('Decreases target surrogate')).toBeVisible();
    expect(screen.getByRole('region', { name: 'Aligned SHAP and LIME features' })).toHaveAttribute('tabindex', '0');
    expect(screen.getAllByText('Scroll the table sideways to read every column.')).toHaveLength(2);
    const firstRow = within(table).getByRole('rowheader', { name: 'Flow Duration' }).closest('tr');
    expect(firstRow).toHaveTextContent('+1.2 · rank 1');
    expect(firstRow).toHaveTextContent('+0.2 · rank 1 of 2');
    expect(firstRow).toHaveTextContent('Same direction');
    expect(within(table).getAllByRole('row')).toHaveLength(3);
  });

  it('waits for SHAP before requesting LIME because the engine accepts one calculation at a time', async () => {
    let finishShap;
    requestExplanation.mockImplementation(({ method }) => method === 'SHAP'
      ? new Promise((resolve) => { finishShap = resolve; }) : Promise.resolve(lime));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    expect(requestExplanation.mock.calls.map(([expected]) => expected.method)).toEqual(['SHAP']);
    expect(screen.getByText('Waiting for SHAP to finish…')).toBeVisible();
    finishShap(shap);
    await screen.findByRole('table', { name: /SHAP RAW contributions and LIME probability-space/ });
    expect(requestExplanation.mock.calls.map(([expected]) => expected.method)).toEqual(['SHAP', 'LIME']);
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
    fireEvent.click(await screen.findByText('View all 9 LIME conditions'));
    expect(screen.getByText('Feature 0 > 0')).toBeVisible();
    expect(screen.getByText('No local effect')).toBeVisible();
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

  it('aborts the active request on unmount and does not start the queued one', async () => {
    requestExplanation.mockImplementation(() => new Promise(() => {}));
    const view = show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    const signals = requestExplanation.mock.calls.map(([, options]) => options.signal);
    expect(signals).toHaveLength(1);
    expect(signals.every((signal) => !signal.aborted)).toBe(true);
    view.unmount();
    await waitFor(() => expect(signals.every((signal) => signal.aborted)).toBe(true));
    expect(requestExplanation).toHaveBeenCalledTimes(1);
  });

  it('does not start LIME while a cancelled SHAP calculation may still be running', async () => {
    requestExplanation.mockImplementation((_, { signal }) => new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => reject(Object.assign(new Error('Aborted'), { name: 'AbortError' })), { once: true });
    }));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel SHAP' }));
    expect(await screen.findByText('LIME: Comparison stopped. Retry LIME when ready.')).toBeVisible();
    expect(requestExplanation).toHaveBeenCalledTimes(1);
  });

  it('redirects an expired session and does not start the queued method', async () => {
    requestExplanation.mockImplementation(() => Promise.reject(Object.assign(new Error('Expired'), { status: 401 })));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    await screen.findByText('Sign in again');
    expect(requestExplanation).toHaveBeenCalledTimes(1);
  });
});
