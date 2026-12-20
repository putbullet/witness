import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import ShapContributionChart from './ShapContributionChart.jsx';
import fixture from '../../../docs/api/xai/v1/fixtures/shap-success.json';

describe('SHAP contribution display', () => {
  it('keeps the API signs and precision, and labels the observation and output space', () => {
    const explanation = structuredClone(fixture);
    explanation.shap.contributions[0].value = 1.23456789;
    explanation.shap.contributions[1].value = -0.00000012;
    render(<ShapContributionChart explanation={explanation} />);

    expect(screen.getByText('flow-000000').closest('p')).toHaveTextContent('ATTACK');
    expect(screen.getByText(/synthetic-contract-model-v1/)).toBeVisible();
    expect(screen.getByText('SHAP · RAW')).toBeVisible();
    const ranked = screen.getByRole('list', { name: 'Largest absolute SHAP contributions' });
    expect(within(ranked).getByText('+1.23456789')).toBeVisible();
    expect(within(ranked).getByText('−1.2e-7')).toBeVisible();
    expect(within(ranked).getByText('Increases target output')).toBeVisible();
    expect(within(ranked).getByText('Decreases target output')).toBeVisible();
  });

  it('ranks the strongest eight and exposes every value, including zero, in a keyboard accessible table', () => {
    const explanation = structuredClone(fixture);
    const values = [0, -0.5, 0.8, -1.5, 0.2, 0.6, -0.7, 0.4, 1.1, -0.3];
    explanation.features = values.map((value, index) => ({ name: `Feature ${index}`, value: index, unit: 'packet' }));
    explanation.shap.contributions = values.map((value, index) => ({ featureName: `Feature ${index}`, value }));
    render(<ShapContributionChart explanation={explanation} />);

    const ranked = screen.getByRole('list', { name: 'Largest absolute SHAP contributions' });
    const items = within(ranked).getAllByRole('listitem');
    expect(items).toHaveLength(8);
    expect(items[0]).toHaveTextContent('Feature 3');
    expect(items[1]).toHaveTextContent('Feature 8');
    expect(items[7]).toHaveTextContent('Feature 9');
    expect(within(ranked).queryByText('Feature 0')).toBeNull();
    expect(screen.getByText('Showing 8 of 10 features, ordered by absolute contribution.')).toBeVisible();

    fireEvent.click(screen.getByText('View all 10 contributions and feature inputs'));
    const table = screen.getByRole('table', { name: /All features in model order/ });
    expect(within(table).getAllByRole('row')).toHaveLength(11);
    const zeroRow = within(table).getByRole('rowheader', { name: 'Feature 0' }).closest('tr');
    expect(zeroRow).toHaveTextContent('0 packet');
    expect(zeroRow).toHaveTextContent('No change');
    const negativeRow = within(table).getByRole('rowheader', { name: 'Feature 3' }).closest('tr');
    expect(negativeRow).toHaveTextContent('−1.5');
    expect(negativeRow).toHaveTextContent('Decreases target output');
  });

  it('shows an empty state when no contributions are available', () => {
    const explanation = structuredClone(fixture);
    explanation.shap.contributions = [];
    render(<ShapContributionChart explanation={explanation} />);
    expect(screen.getByText('No feature contributions were returned for this prediction.')).toBeVisible();
    expect(screen.queryByRole('list', { name: 'Largest absolute SHAP contributions' })).toBeNull();
  });
});
