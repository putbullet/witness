import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import ExplanationContext from './ExplanationContext.jsx';
import { featureDefinition } from '../services/explanationFeatureGlossary.js';
import shap from '../test/fixtures/wit16-real-model-shap.json';
import lime from '../test/fixtures/wit19-real-model-lime.json';
import global from '../../../docs/api/xai/v1/fixtures/global-importance.json';

function openContext(name) {
  const summary = screen.getByText(name, { selector: 'summary' });
  summary.focus();
  expect(summary).toHaveFocus();
  fireEvent.click(summary);
  const details = summary.closest('details');
  expect(details.open).toBe(true);
  return within(details);
}

describe('explanation provenance and limitations', () => {
  it('uses the real-model SHAP metadata and the correct input glossary', () => {
    render(<ExplanationContext explanation={shap} />);
    const panel = openContext('SHAP context and interpretation');
    expect(panel.getByText(`Method: SHAP · Version: ${shap.methodVersion}`)).toBeVisible();
    expect(panel.getByText(`Model: ${shap.identity.modelVersion}`)).toBeVisible();
    expect(panel.getByText(/Explained class:/)).toHaveTextContent(shap.identity.targetClass);
    expect(panel.getByText(/Calculated:/)).toHaveTextContent(shap.calculation.computedAt);
    expect(panel.getByText('Reference data: No separate reference dataset')).toBeVisible();
    expect(panel.getByText(/Output space: RAW/)).toHaveTextContent('model margin');
    expect(panel.getByText(/baseline, the reference model output/)).toHaveTextContent('not percentages or probabilities');
    expect(panel.getByText(/do not establish causality/)).toBeVisible();
    expect(panel.getByRole('link', { name: 'Feature definitions and units' })).toHaveAttribute('href', `#${panel.getByRole('heading', { name: 'Feature glossary' }).id}`);
    expect(panel.getByText('TCP SYN flag count divided by the ACK flag count (at least 1 in the denominator).')).toBeVisible();
    expect(panel.getByText('View 50 more feature definitions')).toBeVisible();
    for (const feature of shap.features) {
      expect(featureDefinition(shap.identity, feature.name)?.unit, feature.name).toBe(feature.unit);
    }
  });

  it('shows LIME reference, sampling and fidelity with a warning for poor or unavailable fit', () => {
    const response = structuredClone(lime);
    response.lime.localFidelityR2 = 0.3;
    response.lime.surrogateOutput = 1.2;
    const view = render(<ExplanationContext explanation={response} />);
    let panel = openContext('LIME context and interpretation');
    expect(panel.getByText(/Reference data:/)).toHaveTextContent(lime.calculation.referenceData.id);
    expect(panel.getByText(/Seed:/)).toHaveTextContent(`Local R²: 0.3`);
    expect(panel.getByText(/Low local fidelity/)).toBeVisible();
    expect(panel.getByText(/surrogate can fall outside/)).toBeVisible();
    response.lime.localFidelityR2 = null;
    view.rerender(<ExplanationContext explanation={response} />);
    panel = within(view.container);
    expect(panel.getByText(/Local fidelity is unavailable/)).toBeVisible();
    expect(panel.getByText(/Seed:/)).toHaveTextContent('Local R²: Unavailable');
  });

  it('does not substitute current catalog definitions for an unknown model or unit', () => {
    const response = structuredClone(shap);
    response.identity.modelVersion = 'historical-model';
    response.identity.featureSchemaVersion = 'historical-schema';
    response.methodVersion = null;
    response.calculation = {};
    response.features = [{ name: 'Flow Duration', value: 0, unit: null }];
    response.shap.contributions = [{ featureName: 'Flow Duration', value: 1 }];
    render(<ExplanationContext explanation={response} />);
    const panel = openContext('SHAP context and interpretation');
    expect(panel.getByText('Method: SHAP · Version: Unavailable')).toBeVisible();
    expect(panel.getByText(/Calculated: Unavailable/)).toBeVisible();
    expect(panel.getByText('Reference data: Unavailable')).toBeVisible();
    expect(panel.getByText('Definition unknown for this feature and unit.')).toBeVisible();
    expect(panel.getByText('Unit: Unavailable · Input: 0')).toBeVisible();
  });

  it('interprets global importance as sampled magnitude without borrowing individual values', () => {
    render(<ExplanationContext globalImportance={global} />);
    const panel = openContext('Global importance context and interpretation');
    expect(panel.getByText(/Mean absolute SHAP summarizes/)).toHaveTextContent('drops direction');
    expect(panel.getByText(/Scope: ALL_FLOWS/)).toHaveTextContent('Sample: 2 of 2');
    expect(panel.getByText(/Explained class:/)).toHaveTextContent(global.targetClass);
    expect(panel.getAllByText('Catalog unit: Unavailable')).toHaveLength(2);
    expect(panel.queryByText(/Input:/)).toBeNull();
  });
});
