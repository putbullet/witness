import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import CaptureWorkspace from './CaptureWorkspace.jsx';
import {
  CaptureApiError,
  getCapture,
  getCapturePreview,
  listCaptures,
  uploadCapture,
} from '../../services/captureService.js';
import { AnalysisApiError, submitAnalysis } from '../../services/analysisService.js';

vi.mock('../../services/captureService.js', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getCapture: vi.fn(),
    getCapturePreview: vi.fn(),
    listCaptures: vi.fn(),
    uploadCapture: vi.fn(),
  };
});

vi.mock('../../services/analysisService.js', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    submitAnalysis: vi.fn(),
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
  validation: {
    attemptCount: 0,
    completedAt: null,
    parserVersion: null,
    packetCount: null,
    errorCode: null,
    retryable: null,
  },
};
const preview = {
  summary: {
    totalObservations: 2,
    totalColumns: 6,
    missingValues: 1,
    totalCapturedBytes: 86,
    protocolDistribution: { UDP: 2 },
    packetLength: {
      minimum: 42,
      maximum: 44,
      mean: 43,
      standardDeviation: 1,
    },
  },
  columns: ['Packet', 'Timestamp (UTC)', 'Source IP', 'Destination IP', 'Protocol', 'Length'],
  rows: [{
    packetNumber: 1,
    timestamp: '2026-12-08T12:00:00Z',
    sourceIp: '192.0.2.1',
    destinationIp: '198.51.100.2',
    protocol: 'UDP',
    length: 42,
  }],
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
    getCapturePreview.mockResolvedValue(preview);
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
    fireEvent.click(screen.getByRole('button', { name: 'Import capture' }));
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

  it('renders validating, rejected, and validation-failed states safely', async () => {
    listCaptures.mockResolvedValue([
      { ...capture, id: 'validating', originalFilename: 'validating.pcap', status: 'VALIDATING' },
      {
        ...capture,
        id: 'rejected',
        originalFilename: 'rejected.pcap',
        status: 'REJECTED',
        validation: { ...capture.validation, errorCode: 'MALFORMED_CAPTURE' },
      },
      {
        ...capture,
        id: 'failed',
        originalFilename: 'failed.pcap',
        status: 'VALIDATION_FAILED',
        validation: { ...capture.validation, errorCode: 'ENGINE_UNAVAILABLE', retryable: true },
      },
    ]);
    renderWorkspace();

    expect(await screen.findByText('Validation in progress')).toBeInTheDocument();
    expect(screen.getByText('Rejected')).toBeInTheDocument();
    expect(screen.getByText('Validation failed')).toBeInTheDocument();
    expect(screen.getByText('This PCAP/PCAPNG file is malformed or truncated.'))
      .toBeInTheDocument();
    expect(screen.getByText(/could not complete its checks/i)).toBeInTheDocument();
  });

  it('polls pending validation and stops polling after the capture becomes available', async () => {
    vi.useFakeTimers();
    try {
      listCaptures
        .mockResolvedValueOnce([capture])
        .mockResolvedValueOnce([{
          ...capture,
          status: 'AVAILABLE',
          validation: {
            attemptCount: 1,
            completedAt: '2026-12-08T12:01:00Z',
            parserVersion: 'scapy-2.6.1',
            packetCount: 1,
            errorCode: null,
            retryable: false,
          },
        }]);
      renderWorkspace();

      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByText('Pending validation')).toBeInTheDocument();

      await act(async () => {
        await vi.advanceTimersByTimeAsync(1500);
        await Promise.resolve();
      });
      expect(listCaptures).toHaveBeenCalledTimes(2);
      expect(screen.getByText('Available')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Preview dataset' })).toBeInTheDocument();

      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(listCaptures).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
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

  it('renders full-capture statistics and the packet table for an available capture', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Preview dataset' }));

    expect(await screen.findByText('Packet dataset preview')).toBeInTheDocument();
    expect(screen.getByText('Observations (packets)').parentElement)
      .toHaveTextContent('2');
    expect(screen.getByText('43')).toBeInTheDocument();
    expect(screen.getByText('192.0.2.1')).toBeInTheDocument();
    expect(screen.getByRole('table')).toHaveAccessibleName('First 1 packets');
    expect(getCapturePreview).toHaveBeenCalledWith(capture.id);
  });

  it('shows a loading state while the packet preview is being generated', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    let finishPreview;
    getCapturePreview.mockReturnValue(new Promise((resolve) => {
      finishPreview = resolve;
    }));
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Preview dataset' }));

    expect(screen.getByRole('button', { name: 'Loading preview…' })).toBeDisabled();
    finishPreview(preview);
    expect(await screen.findByText('Packet dataset preview')).toBeInTheDocument();
  });

  it('shows an empty preview state and null numeric statistics', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    getCapturePreview.mockResolvedValue({
      summary: {
        totalObservations: 0,
        totalColumns: 6,
        missingValues: 0,
        totalCapturedBytes: 0,
        protocolDistribution: {},
        packetLength: {
          minimum: null,
          maximum: null,
          mean: null,
          standardDeviation: null,
        },
      },
      columns: preview.columns,
      rows: [],
    });
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Preview dataset' }));

    expect(await screen.findByText('No numeric packet lengths are available.'))
      .toBeInTheDocument();
    expect(screen.getByText('No packets are available to preview.'))
      .toBeInTheDocument();
  });

  it('shows a safe preview error and leaves metadata available', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    getCapturePreview.mockRejectedValue(new Error('Preview service unavailable.'));
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Preview dataset' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Preview service unavailable.',
    );
    expect(screen.getByRole('button', { name: 'Show metadata' })).toBeInTheDocument();
  });

  it('shows access denied for a preview without redirecting the signed-in user', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    getCapturePreview.mockRejectedValue(
      new CaptureApiError(403, 'This capture request was denied. Refresh and try again.'),
    );
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Preview dataset' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'This capture request was denied. Refresh and try again.',
    );
    expect(screen.queryByRole('heading', { name: 'Sign in' })).not.toBeInTheDocument();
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
    fireEvent.click(screen.getByRole('button', { name: 'Import capture' }));
    fireEvent.change(screen.getByLabelText('Capture file'), {
      target: { files: [new File(['synthetic packet'], 'sample.pcap')] },
    });
    fireEvent.click(screen.getAllByRole('button', { name: 'Import capture' }).at(-1));

    expect(await screen.findByText('Pending validation')).toBeInTheDocument();
    expect(screen.getByText(
      'Capture imported. Validation is pending.',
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

  it('queues an analysis for an AVAILABLE capture and shows the queued ID', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    submitAnalysis.mockResolvedValue({
      id: '11111111-1111-4111-8111-111111111111',
      captureId: capture.id,
      status: 'PENDING',
      createdAt: '2026-12-15T12:00:00Z',
    });
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Analyze capture' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm analysis' }));

    expect(await screen.findByText('Analysis queued')).toBeInTheDocument();
    expect(screen.getByText('11111111-1111-4111-8111-111111111111')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Track progress in analysis history' }))
      .toHaveAttribute('href', '/espace/analyses');
    expect(submitAnalysis).toHaveBeenCalledWith({ captureId: capture.id });
  });

  it('prevents duplicate analysis submissions while the request is pending', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    let resolveSubmit;
    submitAnalysis.mockReturnValue(new Promise((resolve) => {
      resolveSubmit = resolve;
    }));
    renderWorkspace();

    const button = await screen.findByRole('button', { name: 'Analyze capture' });
    fireEvent.click(button);
    expect(submitAnalysis).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm analysis' }));

    const pendingButton = screen.getByRole('button', { name: 'Starting analysis…' });
    expect(pendingButton).toBeDisabled();
    fireEvent.click(pendingButton);
    expect(submitAnalysis).toHaveBeenCalledTimes(1);

    resolveSubmit({
      id: '11111111-1111-4111-8111-111111111111',
      captureId: capture.id,
      status: 'PENDING',
      createdAt: '2026-12-15T12:00:00Z',
    });
    expect(await screen.findByText('Analysis queued')).toBeInTheDocument();
  });

  it('shows a clear 503 error when no validated ML model is active', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    submitAnalysis.mockRejectedValue(
      new AnalysisApiError(
        503,
        'No validated ML model is active right now. An approved model must be registered before analyses can run.',
        'MODEL_UNAVAILABLE',
      ),
    );
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Analyze capture' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm analysis' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /No validated ML model is active right now/i,
    );
  });

  it('shows duplicate-analysis feedback with a link to analysis history', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    submitAnalysis.mockRejectedValue(
      new AnalysisApiError(
        409,
        'An analysis is already queued or running for this capture.',
        'DUPLICATE_ANALYSIS',
      ),
    );
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Analyze capture' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm analysis' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'An analysis is already queued or running for this capture.',
    );
    expect(screen.getByRole('link', { name: 'Check open analysis in history' }))
      .toHaveAttribute('href', '/espace/analyses');
  });

  it('redirects to sign-in when analysis submission returns 401', async () => {
    listCaptures.mockResolvedValue([{ ...capture, status: 'AVAILABLE' }]);
    submitAnalysis.mockRejectedValue(
      new AnalysisApiError(401, 'Your session has expired. Sign in again to continue.'),
    );
    renderWorkspace();

    fireEvent.click(await screen.findByRole('button', { name: 'Analyze capture' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm analysis' }));

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });
});
