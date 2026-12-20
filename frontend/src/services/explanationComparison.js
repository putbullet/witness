const identityFields = ['analysisId', 'predictionId', 'observationId', 'flowIndex',
  'modelVersionId', 'modelVersion', 'featureSchemaVersion', 'predictedClass',
  'targetClass', 'targetClassIndex'];
const provenanceFields = ['manifestSha256', 'artifactSha256', 'preprocessingSha256',
  'preprocessingVersion', 'featureSchemaSha256', 'featureCatalogSha256', 'pipelineRevision'];

export function comparisonProblem(shap, lime) {
  if (shap.method !== 'SHAP' || lime.method !== 'LIME') return 'The requested methods do not match the returned explanations.';
  if (identityFields.some((field) => shap.identity[field] !== lime.identity[field])) {
    return 'The explanations refer to different predictions, target classes, or model versions.';
  }
  if (provenanceFields.some((field) => shap.provenance[field] !== lime.provenance[field])) {
    return 'The explanations use different model or feature processing artifacts.';
  }
  if (shap.features.length !== lime.features.length || shap.features.some((feature, index) => {
    const other = lime.features[index];
    return feature.name !== other.name || feature.value !== other.value || feature.unit !== other.unit;
  })) return 'The explanations use different feature inputs or units.';
  return null;
}

function rankByMagnitude(entries, valueKey, nameKey) {
  return new Map(entries.map((entry, index) => ({ ...entry, index }))
    .sort((a, b) => Math.abs(b[valueKey]) - Math.abs(a[valueKey]) || a.index - b.index)
    .map((entry, index) => [entry[nameKey], index + 1]));
}

export function comparisonRows(shap, lime) {
  const shapRanks = rankByMagnitude(shap.shap.contributions, 'value', 'featureName');
  const limeRanks = rankByMagnitude(lime.lime.conditions, 'weight', 'featureName');
  const shapValues = new Map(shap.shap.contributions.map((entry) => [entry.featureName, entry]));
  const limeValues = new Map(lime.lime.conditions.map((entry) => [entry.featureName, entry]));
  return [...new Set([...shapRanks.keys(), ...limeRanks.keys()])].map((featureName) => {
    const shapEntry = shapValues.get(featureName);
    const limeEntry = limeValues.get(featureName);
    let direction = 'Not listed by one method';
    if (shapEntry && limeEntry) {
      if (shapEntry.value === 0 || limeEntry.weight === 0) direction = 'Neutral in at least one method';
      else direction = Math.sign(shapEntry.value) === Math.sign(limeEntry.weight)
        ? 'Same direction' : 'Different directions';
    }
    return { featureName, shapEntry, limeEntry, shapRank: shapRanks.get(featureName),
      limeRank: limeRanks.get(featureName), direction };
  });
}
