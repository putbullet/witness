export default function WeightBar({ value, maximum }) {
  const width = maximum ? 50 * Math.abs(value) / maximum : 0;
  return <span aria-hidden="true" className="weight-track">
    <i style={{ left: `${value < 0 ? 50 - width : 50}%`, width: `${width}%`,
      background: value < 0 ? 'var(--negative)' : 'var(--color-brand)' }} />
  </span>;
}
