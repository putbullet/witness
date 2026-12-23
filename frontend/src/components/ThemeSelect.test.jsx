import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import ThemeSelect from './ThemeSelect.jsx';

it('persists an explicit theme and restores system color tracking', () => {
  render(<ThemeSelect />);
  const select = screen.getByLabelText('Color theme');
  for (const value of ['dark', 'light', 'system']) {
    fireEvent.change(select, { target: { value } });
    expect(localStorage.getItem('witness.theme')).toBe(value);
    expect(document.documentElement.dataset.theme).toBe(value === 'system' ? undefined : value);
  }
  localStorage.removeItem('witness.theme');
});
