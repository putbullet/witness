import { useState } from 'react';

export default function ThemeSelect() {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme || 'system');
  function change(event) {
    const value = event.target.value;
    setTheme(value);
    if (value === 'system') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = value;
    try { localStorage.setItem('witness.theme', value); }
    catch { /* Continue with an in-memory preference. */ }
  }
  return <select className="theme-select" aria-label="Color theme" value={theme} onChange={change}>
    <option value="light">Light</option><option value="dark">Dark</option><option value="system">System</option>
  </select>;
}
