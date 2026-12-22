import schema from '../../../docs/api/xai/v1/schemas.json';

// Interpret the reviewed contract without runtime code generation (the application CSP disallows eval).
function matches(rule, value, depth = 0) {
  if (!rule || depth > 32 || value === undefined) return false;
  if (rule.$ref) return matches(schema.definitions[rule.$ref.split('/').at(-1)], value, depth + 1);
  for (const kind of ['anyOf', 'oneOf', 'allOf']) {
    if (!rule[kind]) continue;
    const count = rule[kind].filter((item) => matches(item, value, depth + 1)).length;
    if ((kind === 'anyOf' && !count) || (kind === 'oneOf' && count !== 1)
      || (kind === 'allOf' && count !== rule[kind].length)) return false;
  }
  if (rule.if && matches(rule.if, value, depth + 1) && rule.then && !matches(rule.then, value, depth + 1)) return false;
  if (Object.hasOwn(rule, 'const') && value !== rule.const) return false;
  if (rule.enum && !rule.enum.includes(value)) return false;
  const object = value !== null && typeof value === 'object' && !Array.isArray(value);
  const types = {
    object, array: Array.isArray(value), string: typeof value === 'string',
    number: typeof value === 'number' && Number.isFinite(value),
    integer: Number.isSafeInteger(value), boolean: typeof value === 'boolean', null: value === null,
  };
  if (rule.type && !types[rule.type]) return false;
  if (object) {
    if (rule.required?.some((key) => !Object.hasOwn(value, key))) return false;
    for (const [key, entry] of Object.entries(value)) {
      if (Object.hasOwn(rule.properties || {}, key)) {
        if (!matches(rule.properties[key], entry, depth + 1)) return false;
      } else if (rule.additionalProperties === false) return false;
    }
  }
  if (Array.isArray(value)) {
    if (value.length < (rule.minItems ?? 0) || value.length > (rule.maxItems ?? Infinity)) return false;
    if (rule.items && value.some((item) => !matches(rule.items, item, depth + 1))) return false;
  }
  if (typeof value === 'string') {
    const length = [...value].length;
    if (length < (rule.minLength ?? 0) || length > (rule.maxLength ?? Infinity)
      || (rule.pattern && !new RegExp(rule.pattern).test(value))) return false;
    if (rule.format === 'uuid' && !/^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i.test(value)) return false;
    if (rule.format === 'date-time' && !Number.isFinite(Date.parse(value))) return false;
  }
  if (typeof value === 'number' && (!Number.isFinite(value) || value < (rule.minimum ?? -Infinity)
    || value > (rule.maximum ?? Infinity) || (rule.exclusiveMinimum !== undefined && value <= rule.exclusiveMinimum))) return false;
  return true;
}

export function validContractShape(definition, value) {
  return Object.hasOwn(schema.definitions, definition) && matches(schema.definitions[definition], value);
}

export function validExplanation(value, expected) {
  if (!validContractShape('ExplanationResponse', value)) return false;
  const id = value.identity;
  if (id.analysisId !== expected.analysisId || id.observationId !== expected.observationId
    || id.flowIndex !== expected.flowIndex || id.predictedClass !== expected.predictedClass
    || id.targetClass !== id.predictedClass || value.method !== expected.method
    || id.modelVersion !== expected.modelVersion || id.modelVersionId !== expected.modelVersionId
    || BigInt(id.predictionId) > 9223372036854775807n) return false;
  const names = value.features.map((f) => f.name);
  if (new Set(names).size !== names.length) return false;
  if (value.method === 'SHAP') {
    const s = value.shap;
    if (s.contributions.length !== names.length
      || s.contributions.some((f, i) => f.featureName !== names[i])) return false;
    const sum = s.baseline + s.contributions.reduce((total, f) => total + f.value, 0);
    const residual = s.modelOutput - sum;
    return Number.isFinite(sum) && Number.isFinite(residual)
      && Math.abs(residual) <= s.absoluteTolerance + s.relativeTolerance * Math.abs(s.modelOutput)
      && Math.abs(residual - s.additivityResidual) <= 1e-12;
  }
  const l = value.lime;
  return value.calculation.referenceData !== null && l.conditions.length === l.numFeatures
    && l.conditions.length <= names.length && l.conditions.every((f) => names.includes(f.featureName))
    && new Set(l.conditions.map((f) => f.featureName)).size === l.conditions.length;
}

export function validGlobalImportance(value, expected = {}) {
  if (!validContractShape('GlobalImportance', value)) return false;
  if (expected.analysisId && value.analysisId !== expected.analysisId) return false;
  if (expected.modelVersion && value.modelVersion !== expected.modelVersion) return false;
  if (expected.modelVersionId && value.modelVersionId !== expected.modelVersionId) return false;
  if (value.sampleSize > value.samplingDetails.populationSize) return false;
  const seen = new Set();
  for (const entry of value.importance) {
    if (!Number.isFinite(entry.value) || entry.value < 0 || seen.has(entry.featureName)) return false;
    seen.add(entry.featureName);
  }
  return true;
}
