import { apiRequest, getCsrfHeaders } from './sessionService.js';

const DEFAULT_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024;
const SIZE_UNITS = {
  B: 1,
  KB: 1024,
  MB: 1024 ** 2,
  GB: 1024 ** 3,
};

const CAPTURE_ERROR_MESSAGES = {
  FILE_REQUIRED: 'Choose a capture file to import.',
  EMPTY_FILE: 'The selected capture file is empty.',
  INVALID_FILENAME: 'The capture filename is invalid.',
  UNSUPPORTED_FORMAT:
    'Choose a .pcap or .pcapng file with a matching capture signature.',
  FILE_TOO_LARGE: 'The capture exceeds the configured upload limit.',
  CAPTURE_NOT_FOUND: 'This capture is no longer available.',
  STORAGE_FAILURE: 'The server could not store this capture. Try again later.',
  PERSISTENCE_FAILURE:
    'The server could not save this capture. Try again later.',
  INVALID_CAPTURE_ID: 'The requested capture is unavailable.',
  INVALID_MULTIPART_REQUEST: 'The upload request could not be read.',
  AUTHENTICATION_REQUIRED:
    'Your session has expired. Sign in again to continue.',
  ACCESS_DENIED: 'This capture request was denied. Refresh and try again.',
  CAPTURE_NOT_READY: 'This capture is not available for preview.',
  PREVIEW_UNAVAILABLE: 'A preview cannot be generated for this capture right now.',
};

const VALIDATION_ERROR_MESSAGES = {
  EMPTY_CAPTURE: 'No packets were found in this capture.',
  MALFORMED_CAPTURE: 'This PCAP/PCAPNG file is malformed or truncated.',
  PACKET_LIMIT_EXCEEDED: 'This capture exceeds the configured packet processing limit.',
  FILE_SIZE_MISMATCH: 'The stored capture did not pass its integrity check.',
  SHA256_MISMATCH: 'The stored capture did not pass its integrity check.',
};

const CAPTURE_STATUSES = [
  'PENDING_VALIDATION',
  'VALIDATING',
  'AVAILABLE',
  'REJECTED',
  'VALIDATION_FAILED',
  'DELETED',
];

function isCaptureValidation(value) {
  return Boolean(
    value &&
      Number.isSafeInteger(value.attemptCount) &&
      value.attemptCount >= 0 &&
      (value.completedAt === null ||
        (typeof value.completedAt === 'string' &&
          Number.isFinite(Date.parse(value.completedAt)))) &&
      (value.parserVersion === null || typeof value.parserVersion === 'string') &&
      (value.packetCount === null ||
        (Number.isSafeInteger(value.packetCount) && value.packetCount >= 0)) &&
      (value.errorCode === null || typeof value.errorCode === 'string') &&
      (value.retryable === null || typeof value.retryable === 'boolean'),
  );
}

export function validationMessageForCapture(capture) {
  if (capture.status === 'REJECTED') {
    return VALIDATION_ERROR_MESSAGES[capture.validation.errorCode] ||
      'This capture could not be validated. Import a valid PCAP/PCAPNG file.';
  }
  if (capture.status === 'VALIDATION_FAILED') {
    return 'The validation service could not complete its checks. Please try importing the capture again later.';
  }
  return '';
}

function configuredMaxFileSize() {
  const configuredValue = import.meta.env.VITE_CAPTURE_MAX_FILE_SIZE?.trim();
  if (!configuredValue) return DEFAULT_MAX_FILE_SIZE_BYTES;

  const match = /^(\d+)\s*(B|KB|MB|GB)?$/i.exec(configuredValue);
  if (!match) return DEFAULT_MAX_FILE_SIZE_BYTES;

  const size = Number(match[1]) * SIZE_UNITS[(match[2] || 'B').toUpperCase()];
  return Number.isSafeInteger(size) && size > 0
    ? size
    : DEFAULT_MAX_FILE_SIZE_BYTES;
}

export const MAX_CAPTURE_FILE_SIZE_BYTES = configuredMaxFileSize();

export class CaptureApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'CaptureApiError';
    this.status = status;
  }
}

export function formatFileSize(sizeBytes) {
  if (!Number.isFinite(sizeBytes) || sizeBytes < 0) return 'Unknown size';
  if (sizeBytes < 1024) {
    return `${sizeBytes} ${sizeBytes === 1 ? 'byte' : 'bytes'}`;
  }

  const units = ['KiB', 'MiB', 'GiB'];
  let size = sizeBytes;
  let unitIndex = -1;
  do {
    size /= 1024;
    unitIndex += 1;
  } while (size >= 1024 && unitIndex < units.length - 1);

  return `${new Intl.NumberFormat('en-US', {
    maximumFractionDigits: 1,
  }).format(size)} ${units[unitIndex]}`;
}

export function validateCaptureFile(file) {
  if (!file) return 'Choose a PCAP or PCAPNG file.';
  if (file.size === 0) return 'The selected capture file is empty.';
  if (file.size > MAX_CAPTURE_FILE_SIZE_BYTES) {
    return `The maximum capture file size is ${formatFileSize(MAX_CAPTURE_FILE_SIZE_BYTES)}.`;
  }
  if (!/\.(pcap|pcapng)$/i.test(file.name || '')) {
    return 'Choose a file with a .pcap or .pcapng extension.';
  }
  return '';
}

function isCaptureResponse(value) {
  return Boolean(
    value &&
      typeof value.id === 'string' &&
      typeof value.originalFilename === 'string' &&
      ['PCAP', 'PCAPNG'].includes(value.format) &&
      Number.isSafeInteger(value.sizeBytes) &&
      value.sizeBytes > 0 &&
      typeof value.sha256 === 'string' &&
      /^[a-f\d]{64}$/i.test(value.sha256) &&
      CAPTURE_STATUSES.includes(value.status) &&
      typeof value.createdAt === 'string' &&
      Number.isFinite(Date.parse(value.createdAt)) &&
      isCaptureValidation(value.validation),
  );
}

async function readJson(response) {
  try {
    return await response.json();
  } catch (error) {
    if (error?.name === 'AbortError') throw error;
    return null;
  }
}

function errorMessageForStatus(status) {
  switch (status) {
    case 400:
      return 'The selected file could not be imported. Check the file and try again.';
    case 401:
      return 'Your session has expired. Sign in again to continue.';
    case 403:
      return 'This capture request was denied. Refresh the page and try again.';
    case 404:
      return 'This capture is no longer available.';
    case 409:
      return CAPTURE_ERROR_MESSAGES.CAPTURE_NOT_READY;
    case 503:
      return CAPTURE_ERROR_MESSAGES.PREVIEW_UNAVAILABLE;
    case 413:
      return `The file or upload request is too large. The maximum file size is ${formatFileSize(MAX_CAPTURE_FILE_SIZE_BYTES)}.`;
    case 500:
      return 'The server could not complete the capture request. Try again later.';
    default:
      return 'The capture service returned an unexpected response. Try again.';
  }
}

async function throwResponseError(response) {
  const problem = await readJson(response);
  const message = problem?.code === 'FILE_TOO_LARGE'
    ? `The file or upload request is too large. The maximum file size is ${formatFileSize(MAX_CAPTURE_FILE_SIZE_BYTES)}.`
    : CAPTURE_ERROR_MESSAGES[problem?.code] || errorMessageForStatus(response.status);
  throw new CaptureApiError(response.status, message);
}

async function readCaptureResponse(response) {
  const capture = await readJson(response);
  if (!isCaptureResponse(capture)) {
    throw new CaptureApiError(
      response.status,
      'The server returned unexpected capture information. Try again.',
    );
  }
  return capture;
}

export async function uploadCapture(file) {
  const validationMessage = validateCaptureFile(file);
  if (validationMessage) {
    throw new CaptureApiError(400, validationMessage);
  }

  const csrfHeaders = await getCsrfHeaders('Unable to prepare the capture upload.');
  const formData = new FormData();
  formData.append('file', file);

  const response = await apiRequest('/captures', {
    method: 'POST',
    headers: csrfHeaders,
    body: formData,
  });

  if (response.status !== 201) {
    await throwResponseError(response);
  }
  return readCaptureResponse(response);
}

export async function listCaptures({ signal } = {}) {
  const response = await apiRequest('/captures', { signal });
  if (response.status !== 200) {
    await throwResponseError(response);
  }

  const captures = await readJson(response);
  if (!Array.isArray(captures) || !captures.every(isCaptureResponse)) {
    throw new CaptureApiError(
      response.status,
      'The server returned unexpected capture information. Try again.',
    );
  }
  return captures;
}

export async function getCapture(captureId) {
  const response = await apiRequest(`/captures/${encodeURIComponent(captureId)}`);
  if (response.status !== 200) {
    await throwResponseError(response);
  }
  return readCaptureResponse(response);
}

function isCapturePreview(value) {
  const { summary } = value || {};
  const isNullableNumber = (number) => number === null || Number.isFinite(number);
  const packetLength = summary?.packetLength;

  return Boolean(
    value &&
      summary &&
      Number.isSafeInteger(summary.totalObservations) &&
      summary.totalObservations >= 0 &&
      Number.isSafeInteger(summary.totalColumns) &&
      summary.totalColumns > 0 &&
      Number.isSafeInteger(summary.missingValues) &&
      summary.missingValues >= 0 &&
      Number.isSafeInteger(summary.totalCapturedBytes) &&
      summary.totalCapturedBytes >= 0 &&
      summary.protocolDistribution &&
      typeof summary.protocolDistribution === 'object' &&
      !Array.isArray(summary.protocolDistribution) &&
      Object.values(summary.protocolDistribution)
        .every((count) => Number.isSafeInteger(count) && count >= 0) &&
      packetLength &&
      isNullableNumber(packetLength.minimum) &&
      isNullableNumber(packetLength.maximum) &&
      isNullableNumber(packetLength.mean) &&
      isNullableNumber(packetLength.standardDeviation) &&
      Array.isArray(value.columns) &&
      value.columns.length === summary.totalColumns &&
      value.columns.every((column) => typeof column === 'string') &&
      Array.isArray(value.rows) &&
      value.rows.length <= 50 &&
      value.rows.every((row) =>
        row &&
        Number.isSafeInteger(row.packetNumber) &&
        Number.isSafeInteger(row.length) &&
        ['timestamp', 'sourceIp', 'destinationIp', 'protocol']
          .every((field) => row[field] === null || typeof row[field] === 'string')),
  );
}

export async function getCapturePreview(captureId, { signal } = {}) {
  const response = await apiRequest(
    `/captures/${encodeURIComponent(captureId)}/preview`,
    { signal },
  );
  if (response.status !== 200) {
    await throwResponseError(response);
  }

  const preview = await readJson(response);
  if (!isCapturePreview(preview)) {
    throw new CaptureApiError(
      response.status,
      'The server returned unexpected preview information.',
    );
  }
  return preview;
}
