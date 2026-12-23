import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import Pagination from './Pagination.jsx';

it('supports horizontal swipes but ignores scrolling, selections, controls and vertical motion', () => {
  const onPage = vi.fn();
  render(<section>
    <div data-testid="table" style={{ overflowX: 'auto' }}>Scrollable</div>
    <Pagination page={1} count={10} size={10} total={30} onPage={onPage} label="Pages" />
  </section>);
  const nav = screen.getByRole('navigation');
  const swipe = (node, x, y = 0) => {
    fireEvent.touchStart(node, { touches: [{ clientX: 150, clientY: 0 }] });
    fireEvent.touchEnd(node, { changedTouches: [{ clientX: x, clientY: y }] });
  };
  swipe(nav, 20);
  swipe(nav, 250);
  expect(onPage.mock.calls).toEqual([[2], [0]]);
  swipe(nav, 110, 160);
  swipe(screen.getByText('Next'), 20);
  const table = screen.getByTestId('table');
  Object.defineProperty(table, 'scrollWidth', { value: 900 });
  swipe(table, 20);
  window.getSelection().selectAllChildren(table);
  swipe(nav, 20);
  window.getSelection().removeAllRanges();
  expect(onPage).toHaveBeenCalledTimes(2);
});
