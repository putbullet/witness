import { describe, expect, it } from 'vitest';
import shap from '../../../docs/api/xai/v1/fixtures/shap-success.json';
import lime from '../../../docs/api/xai/v1/fixtures/lime-success.json';
import { comparisonProblem, comparisonRows } from './explanationComparison.js';

describe('explanation comparison rules', () => {
  it('requires the same prediction, model artifacts, feature values and units', () => {
    expect(comparisonProblem(shap, lime)).toBeNull();
    const differentPrediction = structuredClone(lime);
    differentPrediction.identity.predictionId = '43';
    expect(comparisonProblem(shap, differentPrediction)).toMatch(/different predictions/);
    const differentModel = structuredClone(lime);
    differentModel.provenance.artifactSha256 = 'f'.repeat(64);
    expect(comparisonProblem(shap, differentModel)).toMatch(/different model/);
    const differentUnit = structuredClone(lime);
    differentUnit.features[0].unit = 'second';
    expect(comparisonProblem(shap, differentUnit)).toMatch(/different feature inputs or units/);
  });

  it('ranks each method separately and reports absent, neutral and opposite directions', () => {
    const shapResponse = structuredClone(shap);
    const limeResponse = structuredClone(lime);
    limeResponse.lime.conditions = [{ featureName: 'Flow Duration', condition: 'Flow Duration > 500 microsecond', weight: -0.2 }];
    const rows = comparisonRows(shapResponse, limeResponse);
    expect(rows[0]).toMatchObject({ featureName: 'Flow Duration', shapRank: 1, limeRank: 1, direction: 'Different directions' });
    expect(rows[1]).toMatchObject({ featureName: 'Total Fwd Packet', shapRank: 2, direction: 'Not listed by one method' });
    shapResponse.shap.contributions[0].value = 0;
    expect(comparisonRows(shapResponse, limeResponse)[1]).toMatchObject({ featureName: 'Flow Duration', direction: 'Neutral in at least one method' });
  });
});
