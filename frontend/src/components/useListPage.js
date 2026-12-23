import { PAGE_SIZE } from '../services/displayPages.js';
import { useSearchParams } from 'react-router';

export default function useListPage(items) {
  const [search, setSearch] = useSearchParams();
  const requested = Number(search.get('page'));
  const size = PAGE_SIZE;
  const page = Math.min(Number.isSafeInteger(requested) && requested > 0 ? requested : 0,
    Math.max(0, Math.ceil(items.length / size) - 1));
  const rows = items.slice(page * size, (page + 1) * size);
  function change(target, replace = false) {
    const params = new URLSearchParams(search);
    if (target) params.set('page', String(target));
    else params.delete('page');
    setSearch(params, { replace });
  }
  return { rows, afterDelete: () => {
    if (page > 0 && rows.length === 1) change(page - 1, true);
  }, reset: () => { if (requested) change(0, true); }, pagination: {
    page, size, count: rows.length, total: items.length, onPage: target => change(target),
  } };
}
