import { useEffect, useRef } from 'react';
import { Link } from 'react-router';

export default function Pagination({ label, page, size, count, total, hasNext, path, state, onPage, previous = 'Previous', next = 'Next' }) {
  const pager = useRef(null);
  const pages = total == null ? null : Math.ceil(total / size);
  const start = page * size;
  const first = Math.max(0, Math.min(page - 2, (pages ?? 0) - 5));
  const numbers = Array.from({ length: Math.min(5, pages ?? 0) }, (_, i) => first + i);
  const control = (text, target, enabled, direction) => enabled && path
    ? <Link data-direction={direction} to={path(target)} state={state}>{text}</Link>
    : <button data-direction={direction} type="button" disabled={!enabled} onClick={() => onPage(target)}>{text}</button>;

  useEffect(() => {
    const nav = pager.current;
    const area = nav.closest('.capture-library, .workspace-panel, #analysis-details, .analysis-history') || nav.parentElement;
    let origin;
    function begin(event) {
      origin = null;
      if (event.touches.length !== 1 || event.target.closest('a, button, input, select, textarea, summary, dialog, [contenteditable]')) return;
      for (let el = event.target; el && el !== area; el = el.parentElement) {
        if (el.scrollWidth > el.clientWidth && /auto|scroll/.test(getComputedStyle(el).overflowX)) return;
      }
      origin = event.touches[0];
    }
    function cancel() { origin = null; }
    function move(event) {
      if (event.touches.length !== 1 || (origin && Math.abs(event.touches[0].clientY - origin.clientY) > 32)) cancel();
    }
    function end(event) {
      if (!origin || !window.getSelection()?.isCollapsed) return;
      const dx = event.changedTouches[0].clientX - origin.clientX;
      const dy = event.changedTouches[0].clientY - origin.clientY;
      cancel();
      if (Math.abs(dx) < 70 || Math.abs(dx) < 2 * Math.abs(dy)) return;
      nav.querySelector(dx < 0 ? '[data-direction="next"]' : '[data-direction="previous"]')?.click();
    }
    const handlers = { touchstart: begin, touchmove: move, touchend: end, touchcancel: cancel };
    for (const [name, handler] of Object.entries(handlers)) area.addEventListener(name, handler, { passive: true });
    return () => {
      for (const [name, handler] of Object.entries(handlers)) area.removeEventListener(name, handler);
    };
  }, []);

  return <nav className="pager" aria-label={label} ref={pager}>
    <span aria-live="polite">{count ? `Showing ${start + 1}–${start + count}` : 'Showing 0'}{pages !== null && ` of ${total.toLocaleString('en-US')}`}</span>
    {control(previous, page - 1, page > 0, 'previous')}
    {pages > 1 && page < pages && <div className="page-numbers">{numbers.map(index =>
      index === page ? <strong key={index} aria-current="page">{index + 1}</strong> :
        <span key={index}>{control(index + 1, index, true)}</span>)}</div>}
    <strong className={pages > 1 && page < pages ? 'mobile-page' : ''}>Page {page + 1}{pages && page < pages ? ` of ${pages}` : ''}</strong>
    {control(next, page + 1, hasNext ?? (page + 1 < pages), 'next')}
  </nav>;
}
