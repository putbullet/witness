export default function Distribution({ title, scope, segments, children }) {
  const total = segments.reduce((sum, [, count]) => sum + count, 0);
  return <section className="insight">
    <h2>{title}</h2><p>{scope}</p>
    {total ? <div className="composition">
      <div className="segments" aria-hidden="true">{segments.map(([label, count, color]) =>
        <span key={label} style={{ flex: count, background: color }} />)}</div>
      <dl>{segments.map(([label, count, color]) => <div key={label}>
        <dt><i style={{ background: color }} />{label}</dt>
        <dd>{count.toLocaleString()} <small>{(100 * count / total).toLocaleString(undefined, { maximumFractionDigits: 2 })}%</small></dd>
      </div>)}</dl>
    </div> : <p>No records to summarize.</p>}
    {children}
  </section>;
}
