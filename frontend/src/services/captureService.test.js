import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  CaptureApiError,
  getCapture,
  listCaptures,
  MAX_CAPTURE_FILE_SIZE_BYTES,
  uploadCapture,
  validateCaptureFile,
} from './captureService.js';

const capture = {
  id: 'capture-01',
  originalFilename: 'sample.pcap',
  format: 'PCAP',
  sizeBytes: 8,
  sha256: 'a'.repeat(64),
  status: 'PENDING_VALIDATION',
  createdAt: '2026-12-08T12:00:00Z',
};

function jsonResponse(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    json: vi.fn().mockResolvedValue(body),
  };
}

function csrfResponse(status = 200) {
  return jsonResponse(status, {
    headerName: 'X-CSRF-TOKEN',
    token: 'csrf-test-token',
  });
}

describe('captureService', () => {
  let fetchMock;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('posts a multipart file with session credentials and a fresh CSRF token', async () => {
    const file = new File(['synthetic capture'], 'sample.pcap');
    const createdCapture = { ...capture, sizeBytes: file.size };
    fetchMock
      .mockResolvedValueOnce(csrfResponse())
      .mockResolvedValueOnce(jsonResponse(201, createdCapture));

    await expect(uploadCapture(file)).resolves.toEqual(createdCapture);

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      '/api/auth/csrf',
      expect.objectContaining({ credentials: 'include', cache: 'no-store' }),
    );
    const [, uploadOptions] = fetchMock.mock.calls[1];
    expect(fetchMock.mock.calls[1][0]).toBe('/api/captures');
    expect(uploadOptions).toEqual(expect.objectContaining({
      method: 'POST',
      credentials: 'include',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        'X-CSRF-TOKEN': 'csrf-test-token',
      },
    }));
    expect(uploadOptions.body).toBeInstanceOf(FormData);
    expect(uploadOptions.body.get('file')).toBe(file);
    expect(uploadOptions.headers).not.toHaveProperty('Content-Type');
  });

  it('lists captures and retrieves one capture by its encoded identifier', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, [capture]))
      .mockResolvedValueOnce(jsonResponse(200, capture));

    await expect(listCaptures()).resolves.toEqual([capture]);
    await expect(getCapture('capture with space')).resolves.toEqual(capture);

    expect(fetchMock.mock.calls[0][0]).toBe('/api/captures');
    expect(fetchMock.mock.calls[1][0]).toBe('/api/captures/capture%20with%20space');
    expect(fetchMock.mock.calls[0][1]).toEqual(expect.objectContaining({
      credentials: 'include',
      cache: 'no-store',
    }));
  });

  it('maps backend upload limits and errors to safe messages', async () => {
    fetchMock.mockResolvedValueOnce(csrfResponse()).mockResolvedValueOnce(
      jsonResponse(413, {
        code: 'FILE_TOO_LARGE',
        message: 'Internal server message',
      }),
    );

    await expect(uploadCapture(new File(['capture'], 'sample.pcap')))
      .rejects.toMatchObject({
        name: 'CaptureApiError',
        status: 413,
        message: 'The file or upload request is too large. The maximum file size is 50 MiB.',
      });
  });

  it('does not upload when CSRF preparation fails', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(403, {}));

    await expect(uploadCapture(new File(['capture'], 'sample.pcap')))
      .rejects.toMatchObject({
        status: 403,
        message: 'Unable to prepare the capture upload.',
      });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('returns safe validation messages for unsupported and oversized files', () => {
    expect(validateCaptureFile(new File(['csv'], 'flows.csv')))
      .toMatch(/\.pcap or \.pcapng/);
    expect(validateCaptureFile({ name: 'large.pcap', size: MAX_CAPTURE_FILE_SIZE_BYTES + 1 }))
      .toMatch(/maximum capture file size/i);
    expect(validateCaptureFile(new File([], 'empty.pcap')))
      .toBe('The selected capture file is empty.');
  });

  it('converts network failures into a safe message', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('private network detail'));

    await expect(listCaptures()).rejects.toThrow(
      'Unable to connect to the server. Please try again.',
    );
  });

  it('rejects unexpected capture response structures', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, [{ ...capture, format: 'CSV' }]));
    await expect(listCaptures()).rejects.toBeInstanceOf(CaptureApiError);
  });
});
