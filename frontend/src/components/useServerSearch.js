import { useEffect, useState } from 'react';
import { useLocation, useSearchParams } from 'react-router';

// Keep search terms in navigation state, out of URLs and server access logs.
export default function useServerSearch() {
  const location = useLocation();
  const [params, setParams] = useSearchParams();
  const term = location.state?.term || '';
  const [draft, setDraft] = useState(null);
  const value = draft?.key === location.key ? draft.value : term;
  const pending = value.trim() !== term;

  useEffect(() => {
    if (!pending) return;
    const timer = setTimeout(() => {
      const next = new URLSearchParams(params);
      next.delete('page');
      setParams(next, { replace: true, state: { ...location.state, term: value.trim() } });
    }, 300);
    return () => clearTimeout(timer);
  }, [pending, params, setParams, location.state, value]);

  return {
    term, pending, value,
    change: text => setDraft({ key: location.key, value: text }),
    reset: () => setParams({}, { state: { ...location.state, term: '' } }),
  };
}
