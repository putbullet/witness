import { expect, it, vi } from 'vitest';
import { displayPage } from './displayPages.js';

const range = (start, count) => Array.from({ length: count }, (_, i) => start + i);

it('joins history at the 25-row boundary without dropping or repeating items', async () => {
  const load = vi.fn(async index => index === 0
    ? { analyses: range(0, 25), hasNext: true }
    : { analyses: range(25, 6), hasNext: false });
  const read = page => displayPage({ page, load, serverSize: 25, field: 'analyses' });
  expect(await read(1)).toMatchObject({ analyses: range(10, 10), hasNext: true });
  expect(load).toHaveBeenCalledTimes(1);
  expect(await read(2)).toMatchObject({ analyses: range(20, 10), hasNext: true });
  expect(await read(3)).toMatchObject({ analyses: [30], hasNext: false });
});

it('reuses a bounded block of completed predictions and preserves filtered totals', async () => {
  const blocks = new Map();
  const load = vi.fn(async index => ({ predictions: range(index * 50, index ? 1 : 50), totalElements: 51, totalFlows: 90 }));
  const read = page => displayPage({ page, load, blocks, serverSize: 50, field: 'predictions' });
  expect((await read(0)).predictions).toEqual(range(0, 10));
  expect((await read(4)).predictions).toEqual(range(40, 10));
  expect(load).toHaveBeenCalledTimes(1);
  expect(await read(5)).toMatchObject({ predictions: [50], totalPages: 6, totalElements: 51, totalFlows: 90 });
});

it('does not start a request when the view is immediately superseded', async () => {
  const controller = new AbortController();
  const load = vi.fn();
  const request = displayPage({ page: 0, serverSize: 25, field: 'analyses', load, signal: controller.signal });
  controller.abort();
  await expect(request).rejects.toMatchObject({ name: 'AbortError' });
  expect(load).not.toHaveBeenCalled();
});
