import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import { getAnalysisHistory } from '../services/analysisHistoryService.js';
import { getAnalysisResults } from '../services/analysisResultsService.js';
import AnalysisHistoryPage from './AnalysisHistoryPage.jsx';
import AnalysisResultsPage from './AnalysisResultsPage.jsx';

vi.mock('../services/analysisHistoryService.js', () => ({ getAnalysisHistory: vi.fn() }));
vi.mock('../services/analysisResultsService.js', () => ({ getAnalysisResults: vi.fn() }));

const entry = (index, status = 'COMPLETED') => ({
  id: `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
  captureId: '22222222-2222-4222-8222-222222222222',
  captureName: `capture-${index}.pcap`,
  createdAt: '2026-12-15T10:00:00Z',
  status,
});

function show(path = '/espace/analyses') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/espace/analyses" element={<AnalysisHistoryPage />} />
        <Route path="/espace/analyses/:analysisId/results" element={<AnalysisResultsPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  getAnalysisHistory.mockReset();
  getAnalysisResults.mockReset();
});

it('shows each capture, date, and status and opens only completed analyses', async () => {
  const entries = [entry(3, 'RUNNING'), entry(2, 'FAILED'), entry(1), entry(0, 'PENDING')];
  getAnalysisHistory.mockResolvedValue({ page: 0, hasNext: false, analyses: entries });
  getAnalysisResults.mockResolvedValue({
    analysisId: entries[2].id, captureId: entries[2].captureId, page: 0, totalPages: 0,
    totalFlows: 0, benignFlows: 0, maliciousFlows: 0, totalElements: 0, predictions: [],
  });
  show();

  const table = await screen.findByRole('table');
  expect(within(table).getAllByRole('rowheader').map((cell) => cell.textContent))
    .toEqual(entries.map(({ captureName }) => captureName));
  expect(table.querySelector('time')).toHaveAttribute('datetime', entries[0].createdAt);
  ['Running', 'Failed', 'Completed', 'Queued'].forEach((status) => {
    expect(within(table).getByText(status)).toBeInTheDocument();
  });
  const [resultsLink] = within(table).getAllByRole('link');
  expect(within(table).getAllByRole('link')).toHaveLength(1);
  expect(resultsLink).toHaveAttribute('href', `/espace/analyses/${entries[2].id}/results`);
  fireEvent.click(resultsLink);
  expect(await screen.findByRole('heading', { name: 'Analysis summary' })).toBeInTheDocument();
  fireEvent.click(screen.getByRole('link', { name: 'Back to analysis history' }));
  expect(await screen.findByRole('table')).toBeInTheDocument();
});

it('shows an empty state for a new account', async () => {
  getAnalysisHistory.mockResolvedValue({ page: 0, hasNext: false, analyses: [] });
  show();
  expect(await screen.findByText(/No analyses yet/)).toBeInTheDocument();
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
});

it('loads the next page when the user chooses older analyses', async () => {
  getAnalysisHistory.mockResolvedValueOnce({
    page: 0, hasNext: true, analyses: Array.from({ length: 10 }, (_, index) => entry(index)),
  }).mockResolvedValueOnce({ page: 1, hasNext: false, analyses: [entry(10)] });
  show();
  fireEvent.click(await screen.findByRole('link', { name: 'Older analyses' }));
  expect(await screen.findByRole('rowheader', { name: 'capture-10.pcap' })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Newer analyses' })).toHaveAttribute('href', '/espace/analyses?page=0');
  expect(getAnalysisHistory).toHaveBeenLastCalledWith(expect.objectContaining({ page: 1 }));
});

it('polls open analyses until they complete', async () => {
  vi.useFakeTimers();
  try {
    getAnalysisHistory
      .mockResolvedValueOnce({ page: 0, hasNext: false, analyses: [entry(1, 'RUNNING')] })
      .mockResolvedValueOnce({ page: 0, hasNext: false, analyses: [entry(1, 'COMPLETED')] });
    show();

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText('Running')).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2500);
      await Promise.resolve();
    });
    expect(screen.getByText('Completed')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /View results/i })).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

it('renders inside the Witness dashboard shell when account context is present', async () => {
  getAnalysisHistory.mockResolvedValue({ page: 0, hasNext: false, analyses: [] });
  render(
    <MemoryRouter initialEntries={['/espace/analyses']}>
      <Routes>
        <Route
          path="/espace"
          element={
            <Outlet
              context={{
                id: 'account-01',
                email: 'analyst@witness.test',
                firstName: 'Mina',
                lastName: 'El Amrani',
                role: 'USER',
              }}
            />
          }
        >
          <Route path="analyses" element={<AnalysisHistoryPage />} />
        </Route>
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByText(/No analyses yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Account menu for Mina El Amrani' }));
  expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Analysis history' }))
    .toHaveAttribute('aria-current', 'page');
});

it('debounces global filename search, cancels stale requests and resets the page', async () => {
  vi.useFakeTimers();
  try {
    getAnalysisHistory.mockResolvedValue({ analyses: [], hasNext: false });
    show('/espace/analyses?page=2');
    await act(async () => { await Promise.resolve(); });
    const input = screen.getByRole('searchbox');
    fireEvent.change(input, { target: { value: 'tra' } });
    fireEvent.change(input, { target: { value: ' trace ' } });
    expect(getAnalysisHistory.mock.calls[0][0].signal.aborted).toBe(true);
    await act(async () => { await vi.advanceTimersByTimeAsync(299); });
    expect(getAnalysisHistory).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(getAnalysisHistory).toHaveBeenCalledTimes(2);
    expect(getAnalysisHistory).toHaveBeenLastCalledWith(expect.objectContaining({ page: 0, term: 'trace' }));
    expect(screen.getByText('No analyses match this capture name.')).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});
