import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import CaptureImportForm from './CaptureImportForm.jsx';
import { uploadCapture } from '../../services/captureService.js';

vi.mock('../../services/captureService.js', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    uploadCapture: vi.fn(),
  };
});

describe('CaptureImportForm', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it.each(['sample.pcap', 'sample.pcapng'])(
    'shows selected file details for %s',
    (filename) => {
      render(<CaptureImportForm />);
      const file = new File(['synthetic packet data'], filename);

      fireEvent.change(screen.getByLabelText('Capture file'), {
        target: { files: [file] },
      });

      expect(screen.getByText(filename)).toBeInTheDocument();
      expect(screen.getByText('21 bytes')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Import capture' })).toBeEnabled();
    },
  );

  it.each([
    [new File(['csv'], 'flows.csv'), /\.pcap or \.pcapng/],
    [new File([], 'empty.pcap'), /file is empty/i],
    [{ name: 'too-large.pcap', size: 50 * 1024 * 1024 + 1 }, /maximum capture file size/i],
  ])('blocks invalid selection and displays a clear message', (file, message) => {
    render(<CaptureImportForm />);

    fireEvent.change(screen.getByLabelText('Capture file'), {
      target: { files: [file] },
    });

    expect(screen.getByRole('alert')).toHaveTextContent(message);
    expect(screen.getByRole('button', { name: 'Import capture' })).toBeDisabled();
    expect(uploadCapture).not.toHaveBeenCalled();
  });

  it('clears the selected file so another file can be chosen', () => {
    render(<CaptureImportForm />);
    const input = screen.getByLabelText('Capture file');

    fireEvent.change(input, {
      target: { files: [new File(['capture'], 'first.pcap')] },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Clear selection' }));

    expect(screen.queryByText('first.pcap')).not.toBeInTheDocument();
    expect(input.value).toBe('');
    expect(screen.getByRole('button', { name: 'Import capture' })).toBeDisabled();
  });

  it('shows the pending-validation confirmation only after upload succeeds', async () => {
    uploadCapture.mockResolvedValue({ id: 'capture-01' });
    const onImported = vi.fn();
    render(<CaptureImportForm onImported={onImported} />);
    fireEvent.change(screen.getByLabelText('Capture file'), {
      target: { files: [new File(['capture'], 'sample.pcap')] },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Import capture' }));

    expect(await screen.findByRole('status')).toHaveTextContent(
      'Capture imported successfully. Detailed validation is pending.',
    );
    expect(onImported).toHaveBeenCalledWith({ id: 'capture-01' });
    expect(screen.queryByText('sample.pcap')).not.toBeInTheDocument();
  });

  it('prevents duplicate submissions while an upload is pending', async () => {
    let completeUpload;
    uploadCapture.mockReturnValue(
      new Promise((resolve) => {
        completeUpload = resolve;
      }),
    );
    render(<CaptureImportForm />);
    fireEvent.change(screen.getByLabelText('Capture file'), {
      target: { files: [new File(['capture'], 'sample.pcap')] },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Import capture' }));
    expect(screen.getByRole('button', { name: 'Importing…' })).toBeDisabled();
    expect(screen.getByRole('form', { name: 'Import a capture' }))
      .toHaveAttribute('aria-busy', 'true');

    completeUpload({ id: 'capture-01' });
    await waitFor(() => expect(uploadCapture).toHaveBeenCalledTimes(1));
  });

  it('shows a safe backend error and does not report success', async () => {
    uploadCapture.mockRejectedValue(new Error('The server could not store this capture. Try again later.'));
    render(<CaptureImportForm />);
    fireEvent.change(screen.getByLabelText('Capture file'), {
      target: { files: [new File(['capture'], 'sample.pcap')] },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Import capture' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The server could not store this capture. Try again later.',
    );
    expect(screen.queryByText(/imported successfully/i)).not.toBeInTheDocument();
  });
});
