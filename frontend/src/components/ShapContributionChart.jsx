import { useId } from 'react';
import ExplanationContext from './ExplanationContext.jsx';
import './ShapContributionChart.css';

const VISIBLE_FEATURES = 8;
function signedValue(value) {
  if (value === 0) return '0';
  return `${value > 0 ? '+' : '−'}${String(Math.abs(value))}`;
}

function direction(value) {
  if (value > 0) return 'Increases target output';
  if (value < 0) return 'Decreases target output';
  return 'No change';
}

function GlobalImportanceView({ globalImportance, compact, titleId }) {
  const Heading = compact ? 'h5' : 'h3';
  const rawEntries = Array.isArray(globalImportance.importance) ? globalImportance.importance : [];
  const valid = rawEntries.every((entry) => Number.isFinite(entry.value) && entry.value >= 0);
  const ranked = valid
    ? rawEntries
      .map((entry, index) => ({ ...entry, index }))
      .sort((a, b) => b.value - a.value || a.index - b.index)
    : [];
  const visible = ranked.slice(0, VISIBLE_FEATURES);
  const maxMagnitude = Math.max(0, ...ranked.map(({ value }) => value));
  const sampling = globalImportance.samplingDetails || {};
  const seedText = sampling.seed === null || sampling.seed === undefined ? '' : `, seed ${sampling.seed}`;

  return (
    <section className={`shap-chart${compact ? ' shap-chart--compact' : ''}`} aria-labelledby={titleId}>
      <div className="shap-chart__heading">
        <div>
          <p className="shap-chart__eyebrow">Global feature importance</p>
          <Heading id={titleId}>Which features matter most overall?</Heading>
        </div>
        <span className="shap-chart__space">
          SHAP · {globalImportance.outputSpace} · {globalImportance.aggregation}
        </span>
      </div>
      <p className="shap-chart__context">
        Scope <strong>{globalImportance.scope}</strong> · Sample{' '}
        <strong>{globalImportance.sampleSize} of {sampling.populationSize}</strong>{' '}
        ({sampling.strategy}{seedText}) · Target class{' '}
        <strong>{globalImportance.targetClass}</strong> · Model{' '}
        <strong>{globalImportance.modelVersion}</strong>
      </p>
      <p className="shap-chart__intro">
        Mean absolute SHAP values summarize feature magnitude across the sampled population in{' '}
        {globalImportance.outputSpace} units without direction. They are descriptive, not causal evidence,
        and do not explain any individual flow.
      </p>
      {ranked.length === 0 ? (
        <p className="shap-chart__empty">
          {valid ? 'No global feature importance values were returned for this analysis.'
            : 'Global feature importance contained invalid negative or non-finite values.'}
        </p>
      ) : (
        <>
          <div className="shap-chart__axis shap-chart__axis--global" aria-hidden="true">
            <span>0 (no mean magnitude)</span>
            <span>Higher mean |SHAP|</span>
          </div>
          <ol className="shap-chart__list" aria-label="Largest mean absolute SHAP feature importances">
            {visible.map(({ featureName, value }) => {
              const width = maxMagnitude === 0 ? 0 : (value / maxMagnitude) * 100;
              return (
                <li className="shap-chart__row" key={featureName}>
                  <span className="shap-chart__feature">{featureName}</span>
                  <span className="shap-chart__track shap-chart__track--global" aria-hidden="true">
                    {value === 0 ? <span className="shap-chart__zero shap-chart__zero--global" /> : (
                      <span
                        className="shap-chart__bar shap-chart__bar--positive"
                        style={{ left: '0%', width: `${width}%` }}
                      />
                    )}
                  </span>
                  <span className="shap-chart__reading">
                    <strong>{String(value)}</strong>
                    <small>Mean |SHAP|</small>
                  </span>
                </li>
              );
            })}
          </ol>
          <p className="shap-chart__count">
            Showing {visible.length} of {ranked.length} features, ordered by mean absolute SHAP importance.
          </p>
          <details className="shap-chart__details">
            <summary>View all {ranked.length} global feature importances</summary>
            <p className="shap-chart__table-hint">Scroll the table sideways to read every column.</p>
            <div
              className="shap-chart__table-scroll"
              role="region"
              aria-label="All global SHAP feature importances"
              tabIndex={0}
            >
              <table>
                <caption>
                  Mean absolute SHAP ranking across {globalImportance.sampleSize} flows ({globalImportance.scope}) in{' '}
                  {globalImportance.outputSpace} units.
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Rank</th>
                    <th scope="col">Feature</th>
                    <th scope="col">Mean |SHAP|</th>
                  </tr>
                </thead>
                <tbody>
                  {ranked.map(({ featureName, value }, idx) => (
                    <tr key={featureName}>
                      <td>{idx + 1}</td>
                      <th scope="row">{featureName}</th>
                      <td>{String(value)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
          <ExplanationContext globalImportance={globalImportance} />
        </>
      )}
    </section>
  );
}

export default function ShapContributionChart({ explanation, globalImportance = null, compact = false }) {
  const titleId = useId();
  const Heading = compact ? 'h5' : 'h3';
  if (globalImportance) {
    return <GlobalImportanceView globalImportance={globalImportance} compact={compact} titleId={titleId} />;
  }
  const contributions = explanation.shap.contributions;
  const ranked = contributions.map((entry, index) => ({ ...entry, index }))
    .sort((a, b) => Math.abs(b.value) - Math.abs(a.value) || a.index - b.index);
  const visible = ranked.slice(0, VISIBLE_FEATURES);
  const maxMagnitude = Math.max(0, ...ranked.map(({ value }) => Math.abs(value)));
  const featureInputs = new Map(explanation.features.map((feature) => [feature.name, feature]));
  const outputSpace = explanation.outputSpace;

  return (
    <section className={`shap-chart${compact ? ' shap-chart--compact' : ''}`} aria-labelledby={titleId}>
      <div className="shap-chart__heading">
        <div>
          <p className="shap-chart__eyebrow">Local feature influence</p>
          <Heading id={titleId}>What moved this prediction?</Heading>
        </div>
        <span className="shap-chart__space">SHAP · {outputSpace}</span>
      </div>
      <p className="shap-chart__context">
        Observation <strong>{explanation.identity.observationId}</strong> · Target class{' '}
        <strong>{explanation.identity.targetClass}</strong> · Model{' '}
        <strong>{explanation.identity.modelVersion}</strong>
      </p>
      <p className="shap-chart__intro">
        Signed contributions change the explained class&apos;s {outputSpace} model output from the baseline.
        They are not probabilities or proof of causation.
      </p>
      {ranked.length === 0 ? (
        <p className="shap-chart__empty">No feature contributions were returned for this prediction.</p>
      ) : (
        <>
          <p className="scale-caption">Zero at center · contribution range ±{maxMagnitude} {outputSpace}</p>
          <div className="shap-chart__axis" aria-hidden="true">
            <span>Decreases target output</span>
            <span>Increases target output</span>
          </div>
          <ol className="shap-chart__list" aria-label="Largest absolute SHAP contributions">
            {visible.map(({ featureName, value }) => {
              const width = maxMagnitude === 0 ? 0 : Math.abs(value) / maxMagnitude * 50;
              return (
                <li className="shap-chart__row" key={featureName}>
                  <span className="shap-chart__feature">{featureName}</span>
                  <span className="shap-chart__track" aria-hidden="true">
                    {value === 0 ? <span className="shap-chart__zero" /> : (
                      <span className={`shap-chart__bar shap-chart__bar--${value > 0 ? 'positive' : 'negative'}`}
                        style={{ left: `${value > 0 ? 50 : 50 - width}%`, width: `${width}%` }} />
                    )}
                  </span>
                  <span className="shap-chart__reading">
                    <strong>{signedValue(value)}</strong>
                    <small>{direction(value)}</small>
                  </span>
                </li>
              );
            })}
          </ol>
          <p className="shap-chart__count">
            Showing {visible.length} of {ranked.length} features, ordered by absolute contribution.
          </p>
          <details className="shap-chart__details">
            <summary>View all {contributions.length} contributions and feature inputs</summary>
            <p className="shap-chart__table-hint">Scroll the table sideways to read every column.</p>
            <div className="shap-chart__table-scroll" role="region" aria-label="All SHAP feature contributions" tabIndex={0}>
              <table>
                <caption>All features in model order; contributions are in {outputSpace} units.</caption>
                <thead>
                  <tr>
                    <th scope="col">Feature</th>
                    <th scope="col">Input value</th>
                    <th scope="col">Contribution</th>
                    <th scope="col">Direction</th>
                  </tr>
                </thead>
                <tbody>
                  {contributions.map(({ featureName, value }) => {
                    const input = featureInputs.get(featureName);
                    return (
                      <tr key={featureName}>
                        <th scope="row">{featureName}</th>
                        <td>{input ? `${String(input.value)} ${input.unit}` : 'Unavailable'}</td>
                        <td>{signedValue(value)}</td>
                        <td>{direction(value)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </section>
  );
}
