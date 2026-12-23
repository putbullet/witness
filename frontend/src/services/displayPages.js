// The API pages are fixed. Only request the windows intersecting the ten visible rows.
export const PAGE_SIZE = 10;

export async function displayPage({ page, serverSize, field, load, blocks, signal }) {
  const offset = page * PAGE_SIZE;
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 2147483647) throw new Error('Invalid page number.');
  const index = Math.floor(offset / serverSize);
  const start = offset % serverSize;
  // Let an immediately superseded render abort before starting network I/O.
  await Promise.resolve();
  signal?.throwIfAborted();
  const first = blocks?.get(index) ?? await load(index);
  if (blocks && !signal?.aborted && !blocks.has(index)) {
    if (blocks.size >= 2) blocks.delete(blocks.keys().next().value);
    blocks.set(index, first);
  }
  let rows = first[field].slice(start, start + PAGE_SIZE);
  let hasNext = first.hasNext || first[field].length > start + PAGE_SIZE;
  if (rows.length < PAGE_SIZE && first.hasNext && !signal?.aborted) {
    const second = await load(index + 1);
    const remaining = PAGE_SIZE - rows.length;
    rows = rows.concat(second[field].slice(0, remaining));
    hasNext = second.hasNext || second[field].length > remaining;
  }
  const result = { ...first, page, [field]: rows };
  if (first.totalElements != null) result.totalPages = Math.ceil(first.totalElements / PAGE_SIZE);
  else result.hasNext = hasNext;
  return result;
}
