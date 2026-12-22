import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { MemoryRouter, Routes, Route } from 'react-router';
import ExplanationPanel from './ExplanationPanel.jsx';
import { requestExplanation, retrieveExplanation } from '../services/explanationService.js';
import shap from '../../../docs/api/xai/v1/fixtures/shap-success.json';
import lime from '../../../docs/api/xai/v1/fixtures/lime-success.json';
vi.mock('../services/explanationService.js', () => ({ requestExplanation: vi.fn(), retrieveExplanation: vi.fn() }));
const results = { analysisId: shap.identity.analysisId, modelVersion: shap.identity.modelVersion,
  modelVersionId: shap.identity.modelVersionId,
  predictions: [{ observationId: 'flow-000000', flowIndex: 0, predictedClass: 'ATTACK', confidence: 0.6224593312018546 },
    { observationId: 'other-flow', flowIndex: 1, predictedClass: 'BENIGN', confidence: 0.8 }] };
const show = () => render(<MemoryRouter><Routes><Route path="/" element={<ExplanationPanel results={results} />} />
  <Route path="/login" element={<p>Sign in again</p>} /></Routes></MemoryRouter>);
beforeEach(() => { vi.resetAllMocks(); retrieveExplanation.mockResolvedValue(null); });
afterEach(() => vi.useRealTimers());

describe('minimal explanation interaction', () => {
  it('renders explicit loading then SHAP RAW values and provenance', async () => {
    requestExplanation.mockResolvedValue(shap); show();
    fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    expect(screen.getByRole('status')).toHaveTextContent('Calculating explanation');
    expect(screen.getByRole('button', { name: 'Explain prediction' })).toBeDisabled();
    await screen.findByText(/Actual model output:/);
    expect(screen.getByRole('list', { name: 'Largest absolute SHAP contributions' })).toBeVisible();
    expect(screen.getByText('SHAP · RAW')).toBeVisible();
    expect(screen.getByText(/RAW margin, not a probability/)).toBeVisible();
    expect(screen.getByText(/Explanations describe model behavior and do not establish causality/)).toBeVisible();
    expect(requestExplanation).toHaveBeenCalledTimes(1);
  });

  it('renders LIME conditions as text and unavailable fidelity', async () => {
    const response = structuredClone(lime); response.lime.localFidelityR2 = null;
    response.lime.conditions[0].condition = '<img src=x onerror=alert(1)>';
    requestExplanation.mockResolvedValue(response); show();
    fireEvent.change(screen.getByLabelText('Explanation method'), { target: { value: 'LIME' } });
    fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    await screen.findByText(/Local fidelity R²: Unavailable/);
    expect(screen.getByText(/<img src=x onerror=alert\(1\)>/)).toBeVisible();
    const conditions = screen.getByRole('list', { name: 'LIME local surrogate conditions' });
    expect(conditions).toHaveTextContent('Increases target surrogate');
    expect(conditions).toHaveTextContent('Decreases target surrogate');
    expect(document.querySelector('img')).toBeNull();
    expect(screen.queryByText(/Baseline:/)).toBeNull();
  });

  it('discards a stale response after selection changes and aborts on unmount', async () => {
    let complete; requestExplanation.mockImplementation(() => new Promise((resolve) => { complete = resolve; }));
    const view = show(); fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    const signal = requestExplanation.mock.calls[0][1].signal;
    fireEvent.change(screen.getByLabelText('Observation'), { target: { value: 'other-flow' } });
    expect(signal.aborted).toBe(true);
    complete(shap);
    await waitFor(() => expect(screen.queryByText(/Actual model output:/)).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    const nextSignal = requestExplanation.mock.calls[1][1].signal;
    view.unmount(); expect(nextSignal.aborted).toBe(true);
  });

  it('offers explicit retry for unavailable explanations without polling', async () => {
    requestExplanation.mockRejectedValue(new Error('This explanation is not available yet. Try again later.')); show();
    fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    await screen.findByRole('alert');
    expect(screen.queryByRole('list', { name: 'Largest absolute SHAP contributions' })).toBeNull();
    expect(requestExplanation).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Explain prediction' })).toBeEnabled();
  });

  it('ends loading after the UI deadline even when a transport ignores cancellation', async () => {
    vi.useFakeTimers(); requestExplanation.mockImplementation(() => new Promise(() => {})); show();
    fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    const signal = requestExplanation.mock.calls[0][1].signal;
    await act(async () => vi.advanceTimersByTime(16000));
    expect(signal.aborted).toBe(true);
    expect(screen.getByRole('alert')).toHaveTextContent('took too long');
    expect(screen.getByRole('button', { name: 'Explain prediction' })).toBeEnabled();
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('uses the existing expired-session navigation', async () => {
    requestExplanation.mockRejectedValue(Object.assign(new Error('Expired'), { status: 401 })); show();
    fireEvent.click(screen.getByRole('button', { name: 'Explain prediction' }));
    await screen.findByText('Sign in again');
  });

  it('aborts the active comparison request and skips the queued one when the observation changes', async () => {
    requestExplanation.mockImplementation(() => new Promise(() => {}));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Load both explanations' }));
    const signals = requestExplanation.mock.calls.map(([, options]) => options.signal);
    expect(signals).toHaveLength(1);
    fireEvent.change(screen.getByLabelText('Observation'), { target: { value: 'other-flow' } });
    expect(signals.every((signal) => signal.aborted)).toBe(true);
    expect(requestExplanation).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Load both explanations' })).toBeVisible();
    expect(screen.queryByText(/Feature-by-feature view/)).toBeNull();
    await waitFor(() => expect(screen.queryByRole('status')).toBeNull());
  });

  it('retrieves SHAP and LIME when reopening without calculation and preserves stored provenance', async () => {
    retrieveExplanation.mockImplementation(({ method }) => Promise.resolve(method === 'SHAP' ? shap : lime));
    const view = show();
    expect(screen.getByRole('status')).toHaveTextContent('Loading saved explanation');
    await screen.findByText('Saved explanation retrieved.');
    expect(screen.getByText(/Calculated:/)).toHaveTextContent(shap.calculation.computedAt);
    expect(requestExplanation).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText('Explanation method'), { target: { value: 'LIME' } });
    await screen.findByText(/Local fidelity R²:/);
    expect(screen.getByText(/Calculated:/)).toHaveTextContent(lime.calculation.computedAt);
    expect(requestExplanation).not.toHaveBeenCalled();
    view.unmount(); show();
    await screen.findByText('Saved explanation retrieved.');
    expect(retrieveExplanation).toHaveBeenCalledTimes(3);
    expect(requestExplanation).not.toHaveBeenCalled();
  });

  it('distinguishes absent and invalid saved explanations without calculating', async () => {
    show();
    await screen.findByText(/No saved explanation is available/);
    retrieveExplanation.mockRejectedValue(new Error('The saved explanation is invalid or incomplete.'));
    fireEvent.change(screen.getByLabelText('Explanation method'), { target: { value: 'LIME' } });
    expect(await screen.findByRole('alert')).toHaveTextContent('invalid or incomplete');
    expect(screen.queryByText('Saved explanation retrieved.')).toBeNull();
    expect(requestExplanation).not.toHaveBeenCalled();
  });

  it('does not claim a saved explanation is absent after cancelling an unresolved retrieval', () => {
    retrieveExplanation.mockImplementation(() => new Promise(() => {}));
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel explanation' }));
    expect(retrieveExplanation.mock.calls[0][1].signal.aborted).toBe(true);
    expect(screen.getByRole('alert')).toHaveTextContent('cancelled');
    expect(screen.queryByText(/No saved explanation is available/)).toBeNull();
    expect(requestExplanation).not.toHaveBeenCalled();
  });

  it('explains the absence of observations without requesting a response', () => {
    render(<MemoryRouter><ExplanationPanel results={{ ...results, predictions: [] }} /></MemoryRouter>);
    expect(screen.getByText('No observations are available on this page to explain.')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Explain prediction' })).toBeNull();
    expect(requestExplanation).not.toHaveBeenCalled();
  });
});
