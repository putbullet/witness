import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import CaptureWorkspace from './CaptureWorkspace.jsx';
import {
  CaptureApiError,
  getCapture,
  listCaptures,
  uploadCapture,
} from '../../services/captureService.js';

vi.mock('../../services/captureService.js', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getCapture: vi.fn(),
    listCaptures: vi.fn(),
    uploadCapture: vi.fn(),
  };
});

const capture = {
  id: 'capture-01',
  originalFilename: 'sample.pcap',
  format: 'PCAP',
  sizeBytes: 128,
  sha256: 'a'.repeat(64),
  status: 'PENDING_VALIDATION',
  createdAt: '2026-12-08T12:00:00Z',
};

function renderWorkspace() {
  return render(
    <MemoryRouter initialEntries={['/espace']}>
      <Routes>
        <Route path="/espace" element={<CaptureWorkspace />} />
        <Route path="/login" element={<h1>Sign in</h1>} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('CaptureWorkspace', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    listCaptures.mockResolvedValue([]);
  });

  it('shows a loading state before the initial list response', async () => {
    let completeList;
    listCaptures.mockReturnValue(
      new Promise((resolve) => {
        completeList = resolve;
      }),
    );
    renderWorkspace();

    expect(screen.getByRole('status')).toHaveTextContent('Loading captures…');

    completeList([]);
    expect(await screen.findByText('No captures imported yet.')).toBeInTheDocument();
  });

  it('shows an empty state when the USER has no captures', async () => {
    renderWorkspace();

    expect(await screen.findByText('No captures imported yet.')).toBeInTheDocument();
    expect(screen.getByLabelText('Capture file')).toBeInTheDocument();
  });

  it('renders capture metadata and a readable pending-validation status', async () => {
    listCaptures.mockResolvedValue([capture]);
    const { container } = renderWorkspace();

    expect(await screen.findByText('sample.pcap')).toBeInTheDocument();
    expect(screen.getByText('Pending validation')).toBeInTheDocument();
    expect(screen.getByText('PCAP')).toBeInTheDocument();
    expect(screen.getByText('128 bytes')).toBeInTheDocument();
    expect(container.querySelector('time')).toHaveAttribute(
      'dateTime',
      capture.createdAt,
    );
    expect(screen.queryByRole('button', { name: /analy[sz]e|preview/i }))
      .not.toBeInTheDocument();
  });

  it('uses the detail endpoint when the owner opens capture metadata', async () => {
    listCaptures.mockResolvedValue([capture]);
    getCapture.mockResolvedValue(capture);
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Show metadata' }));

    expect(await screen.findByText(capture.sha256)).toBeInTheDocument();
    expect(getCapture).toHaveBeenCalledWith(capture.id);
    expect(screen.getByRole('button', { name: 'Hide metadata' }))
      .toHaveAttribute('aria-expanded', 'true');
  });

  it('keeps the latest metadata selection when detail responses arrive out of order', async () => {
    const secondCapture = {
      ...capture,
      id: 'capture-02',
      originalFilename: 'second.pcap',
      sha256: 'b'.repeat(64),
    };
    let resolveFirst;
    let resolveSecond;
    listCaptures.mockResolvedValue([capture, secondCapture]);
    getCapture.mockImplementation((id) => new Promise((resolve) => {
      if (id === capture.id) resolveFirst = resolve;
      else resolveSecond = resolve;
    }));
    renderWorkspace();

    const buttons = await screen.findAllByRole('button', { name: 'Show metadata' });
    fireEvent.click(buttons[0]);
    fireEvent.click(buttons[1]);
    resolveSecond(secondCapture);
    expect(await screen.findByText(secondCapture.sha256)).toBeInTheDocument();

    resolveFirst(capture);
    await waitFor(() => {
      expect(screen.queryByText(capture.sha256)).not.toBeInTheDocument();
    });
  });

  it('refreshes the list after a successful import', async () => {
    listCaptures
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([capture]);
    uploadCapture.mockResolvedValue(capture);
    renderWorkspace();

    await screen.findByText('No captures imported yet.');
    fireEvent.change(screen.getByLabelText('Capture file'), {
      target: { files: [new File(['synthetic packet'], 'sample.pcap')] },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Import capture' }));

    expect(await screen.findByText('Pending validation')).toBeInTheDocument();
    expect(screen.getByText(
      'Capture imported successfully. Detailed validation is pending.',
    )).toBeInTheDocument();
    expect(listCaptures).toHaveBeenCalledTimes(2);
  });

  it('redirects to sign-in when the session expires', async () => {
    listCaptures.mockRejectedValue(
      new CaptureApiError(401, 'Your session has expired. Sign in again to continue.'),
    );
    renderWorkspace();

    expect(await screen.findByRole('heading', { name: 'Sign in' }))
      .toBeInTheDocument();
  });

  it('shows safe list errors for backend and network failures', async () => {
    listCaptures.mockRejectedValue(
      new Error('Unable to connect to the server. Please try again.'),
    );
    renderWorkspace();

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Unable to connect to the server. Please try again.',
    );
    expect(screen.queryByText(/private network detail/i)).not.toBeInTheDocument();
  });

  it('allows retry after a list error', async () => {
    listCaptures
      .mockRejectedValueOnce(new Error('Capture service unavailable.'))
      .mockResolvedValueOnce([capture]);
    renderWorkspace();

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Capture service unavailable.',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Refresh list' }));

    expect(await screen.findByText('sample.pcap')).toBeInTheDocument();
    await waitFor(() => expect(listCaptures).toHaveBeenCalledTimes(2));
  });
});
