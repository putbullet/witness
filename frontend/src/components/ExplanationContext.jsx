import { useId } from 'react';
import { featureDefinition } from '../services/explanationFeatureGlossary.js';
import './ExplanationContext.css';

// User-facing wording from the WIT-62 scientific limitations note.
const general = 'Explanations describe how the model used the available features. They do not establish causality or confirm an attack. Related features may share attribution, and the model can make mistakes.';
const interpretations = {
  SHAP: 'SHAP shows how features move the explained class’s RAW score away from a baseline, the reference model output. RAW values are log-odds or logits, not percentages or probabilities. Contributions add up to the model’s RAW output; a valid sum does not prove that the prediction is correct.',
  LIME: 'LIME approximates the model’s target-class probability score near one observation. Its weights depend on the reference data, sampling seed and feature conditions. Local R² describes how well the approximation fits nearby model outputs. A low or unavailable R² warrants caution. The surrogate can fall outside the probability range; the model score is shown separately.',
  GLOBAL: 'Mean absolute SHAP summarizes feature importance over the selected analysis and sample. It drops direction and depends on the sampled population and target class.',
};
const comparison = 'SHAP and LIME use different scales and may disagree about rankings or directions. Compare feature presence, rank and direction for the same model and target; their numerical weights are not directly comparable.';
const unavailable = 'Unavailable';

function shown(value) {
  if (typeof value === 'string' && value.trim()) return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return unavailable;
}

function outputDescription(space) {
  if (space === 'RAW') return 'RAW (model margin, log-odds or logits)';
  if (space === 'PROBABILITY') return 'PROBABILITY (target-class model score)';
  return shown(space);
}

function featureRows(data, global, identity) {
  const inputs = new Map((data.features ?? []).map((feature) => [feature.name, feature]));
  const entries = global ? data.importance : data.method === 'SHAP' ? data.shap?.contributions : data.lime?.conditions;
  const rankedNames = [...(entries ?? [])]
    .sort((a, b) => Math.abs(b.value ?? b.weight) - Math.abs(a.value ?? a.weight))
    .map((entry) => entry.featureName);
  return [...new Set([...rankedNames, ...inputs.keys()])].map((name) => {
    const input = inputs.get(name);
    const known = featureDefinition(identity, name);
    const reportedUnit = shown(input?.unit);
    // A definition for a known schema cannot override a different reported unit.
    const definition = known && (global || reportedUnit === known.unit) ? known.definition : 'Definition unknown for this feature and unit.';
    return { name, value: shown(input?.value), unit: global ? known?.unit ?? unavailable : reportedUnit, definition };
  });
}

function FeatureList({ rows, global }) {
  return <dl className="explanation-context__features">
    {rows.map((feature) => <div key={feature.name}>
      <dt>{feature.name}</dt>
      <dd>{feature.definition}</dd>
      <dd className="explanation-context__feature-unit">{global ? 'Catalog unit' : 'Unit'}: {feature.unit}
        {!global && <> · Input: {feature.value}</>}</dd>
    </div>)}
  </dl>;
}

export default function ExplanationContext({ explanation, globalImportance }) {
  const glossaryId = useId();
  const global = Boolean(globalImportance);
  const data = globalImportance ?? explanation;
  if (!data) return null;
  const identity = global ? data : data.identity;
  const calculation = data.calculation ?? {};
  const provenance = data.provenance ?? {};
  const reference = calculation.referenceData;
  const referenceText = reference === null && data.method === 'SHAP' ? 'No separate reference dataset' : shown(reference?.id);
  const rows = featureRows(data, global, identity);
  const interpretation = global ? interpretations.GLOBAL : Object.hasOwn(interpretations, data.method) ? interpretations[data.method] : null;

  return <details className="explanation-context">
    <summary>{global ? 'Global importance' : shown(data.method)} context and interpretation</summary>
    <div className="explanation-context__content">
      <h4>How to interpret this result</h4>
      <p>{general}</p>
      <p>{interpretation ?? 'Method interpretation unavailable.'}</p>
      {!global && <>
        <p>{comparison}</p>
        <p>Global importance: {interpretations.GLOBAL}</p>
      </>}
      {identity?.modelVersion === 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0' &&
        <p>The evaluated model’s probability scores are uncalibrated. A score does not establish the real-world likelihood of an attack.</p>}
      {!global && data.method === 'LIME' && <p className="explanation-context__fidelity">
        {Number.isFinite(data.lime?.localFidelityR2)
          ? data.lime.localFidelityR2 < 0.5 ? 'Low local fidelity (R² below 0.5); interpret these weights with particular caution.' : 'Local fidelity describes the sampled approximation; it does not guarantee correctness.'
          : 'Local fidelity is unavailable; interpret these weights with caution.'}
        {' '}The 0.5 warning threshold is an interpretation guide.
      </p>}
      <h4>Calculation provenance</h4>
      <div className="explanation-context__metadata">
        <p>Method: {shown(data.method)} · Version: {shown(data.methodVersion)}</p>
        <p>Implementation: {shown(calculation.implementationVersion)} · Contract: {shown(data.contractVersion)}</p>
        {!global && <p>Observation: {shown(identity?.observationId)}</p>}
        <p>Explained class: {shown(identity?.targetClass)} · Class index: {shown(identity?.targetClassIndex)}</p>
        <p>Model: {shown(identity?.modelVersion)}</p>
        <p>Feature schema: {shown(identity?.featureSchemaVersion)}</p>
        <p>Output space: {outputDescription(data.outputSpace)}</p>
        <p>Calculated: {shown(calculation.computedAt)} · Duration: {shown(calculation.durationMs)} ms</p>
        <p>Reference data: {referenceText}{reference && <> · Rows: {shown(reference.rowCount)}</>}</p>
        {global && <p>Scope: {shown(data.scope)} · Sample: {shown(data.sampleSize)} of {shown(data.samplingDetails?.populationSize)}</p>}
        {global && <p>Sampling strategy: {shown(data.samplingDetails?.strategy)} · Seed: {shown(data.samplingDetails?.seed)}</p>}
        {!global && data.method === 'SHAP' && <p>Reference convention: {shown(data.shap?.featurePerturbation)}</p>}
        {!global && data.method === 'LIME' && <p>Seed: {shown(data.lime?.randomSeed)} · Samples: {shown(data.lime?.numSamples)} · Local R²: {shown(data.lime?.localFidelityR2)}</p>}
        <p>Pipeline: <code>{shown(provenance.pipelineRevision)}</code></p>
        <p>Manifest SHA-256: <code>{shown(provenance.manifestSha256)}</code></p>
        <p>Artifact SHA-256: <code>{shown(provenance.artifactSha256)}</code></p>
        <p>Feature catalog SHA-256: <code>{shown(provenance.featureCatalogSha256)}</code></p>
      </div>
      <a href={`#${glossaryId}`}>Feature definitions and units</a>
      <h4 id={glossaryId}>Feature glossary</h4>
      <p>Features are listed by absolute explanation magnitude. Units refer to feature inputs, not explanation weights.</p>
      {rows.length ? <>
        <FeatureList rows={rows.slice(0, 8)} global={global} />
        {rows.length > 8 && <details className="explanation-context__remaining">
          <summary>View {rows.length - 8} more feature definitions</summary>
          <FeatureList rows={rows.slice(8)} global={global} />
        </details>}
      </> : <p>Feature definitions are unavailable.</p>}
    </div>
  </details>;
}
