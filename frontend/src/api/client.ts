import type {
  AnalystVerdict,
  AnalystVerdictResponse,
  AttachmentList,
  EmailListResponse,
  EmailStatus,
  IntegrityStatus,
  InvestigationBundle,
  MailboxConnectRequest,
  MailboxStatus,
  ParsedMetadata,
  PdfDownload,
  Report,
} from './types';
import { safeApiMessage } from '../utils/api-messages';
import { resolveApiBaseUrl } from '../config/api-url';
import { parseContentDispositionFilename, safePdfFilename } from '../utils/pdf-download';

// Production builds fail before this point if the URL is missing or insecure.
export const API_BASE = resolveApiBaseUrl(
  import.meta.env.VITE_API_BASE_URL,
  import.meta.env.MODE === 'production',
);

export type ApiErrorKind =
  | 'auth'
  | 'not-found'
  | 'not-analyzed'
  | 'validation'
  | 'network'
  | 'server';

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number | null;

  constructor(kind: ApiErrorKind, status: number | null, message: string) {
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = status;
  }
}

function detailFromBody(body: unknown, fallback: string): string {
  if (typeof body === 'string' && body.trim()) return body;
  if (body && typeof body === 'object') {
    const detail = (body as { detail?: unknown }).detail;
    if (typeof detail === 'string' && detail.trim()) return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((item) =>
          item && typeof item === 'object' && 'msg' in item ? String((item as { msg: unknown }).msg) : '',
        )
        .filter(Boolean);
      if (messages.length) return messages.join(' ');
    }
  }
  return fallback;
}

export function kindForStatus(status: number): ApiErrorKind {
  switch (status) {
    case 401:
      return 'auth';
    case 404:
      return 'not-found';
    case 409:
      return 'not-analyzed';
    case 422:
      return 'validation';
    default:
      return 'server';
  }
}

async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      signal,
    });
  } catch (error) {
    if (signal?.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
      throw error;
    }
    throw new ApiError('network', null, 'Network error. Confirm the local API is running and retry.');
  }

  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = detailFromBody(body, `Request failed (HTTP ${response.status}).`);
    throw new ApiError(kindForStatus(response.status), response.status, detail);
  }
  return body as T;
}

function endpoint(path: string, uuid: string): string {
  return `/api/v1/emails/${encodeURIComponent(uuid)}${path}`;
}

async function sendJson<T>(
  method: 'POST' | 'PUT',
  path: string,
  body: unknown,
  signal?: AbortSignal,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      credentials: 'omit',
      body: JSON.stringify(body),
      signal,
    });
  } catch (error) {
    if (signal?.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
      throw error;
    }
    throw new ApiError('network', null, 'Network error. Confirm the local API is running and retry.');
  }

  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new ApiError(
      kindForStatus(response.status),
      response.status,
      detailFromBody(payload, `Request failed (HTTP ${response.status}).`),
    );
  }
  return payload as T;
}

function postJson<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  return sendJson<T>('POST', path, body, signal);
}

export function setAnalystVerdict(
  uuid: string,
  verdict: AnalystVerdict | null,
  signal?: AbortSignal,
): Promise<AnalystVerdictResponse> {
  // The verdict is a human decision on the evidence row. The backend never
  // passes it to the scoring engine, so the automated score stays the same.
  return sendJson<AnalystVerdictResponse>('PUT', endpoint('/verdict', uuid), { verdict }, signal);
}

export function fetchMailboxStatus(signal?: AbortSignal): Promise<MailboxStatus> {
  return getJson<MailboxStatus>('/api/v1/mailbox/status', signal);
}

export function connectMailbox(
  request: MailboxConnectRequest,
  signal?: AbortSignal,
): Promise<MailboxStatus> {
  return postJson<MailboxStatus>('/api/v1/mailbox/connect', request, signal);
}

export function disconnectMailbox(signal?: AbortSignal): Promise<{ connected: boolean }> {
  return postJson<{ connected: boolean }>('/api/v1/mailbox/disconnect', {}, signal);
}

export function fetchEmailList(
  options: { limit?: number; offset?: number; source?: 'upload' | 'mailbox' } = {},
  signal?: AbortSignal,
): Promise<EmailListResponse> {
  const params = new URLSearchParams({
    limit: String(options.limit ?? 25),
    offset: String(options.offset ?? 0),
  });
  // The mailbox inbox and the report history each own one origin; without this
  // filter both panels would list the same messages.
  if (options.source) params.set('source', options.source);
  return getJson<EmailListResponse>(`/api/v1/emails?${params.toString()}`, signal);
}

export function fetchReport(uuid: string, signal?: AbortSignal): Promise<Report> {
  return getJson<Report>(endpoint('/report', uuid), signal);
}

export function fetchAttachments(uuid: string, signal?: AbortSignal): Promise<AttachmentList> {
  return getJson<AttachmentList>(endpoint('/attachments', uuid), signal);
}

export function fetchMetadata(uuid: string, signal?: AbortSignal): Promise<ParsedMetadata> {
  return getJson<ParsedMetadata>(endpoint('/metadata', uuid), signal);
}

export function fetchEmailStatus(uuid: string, signal?: AbortSignal): Promise<EmailStatus> {
  return getJson<EmailStatus>(endpoint('', uuid), signal);
}

export function fetchIntegrity(uuid: string, signal?: AbortSignal): Promise<IntegrityStatus> {
  return getJson<IntegrityStatus>(endpoint('/integrity', uuid), signal);
}

const PDF_ERROR_MESSAGE = 'PDF export failed. The report is still available on screen.';

export async function fetchReportPdf(uuid: string, signal?: AbortSignal): Promise<PdfDownload> {
  const fallbackName = safePdfFilename(uuid);
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${endpoint('/report.pdf', uuid)}`, {
      method: 'GET',
      headers: { Accept: 'application/pdf' },
      credentials: 'omit',
      signal,
    });
  } catch (error) {
    if (signal?.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
      throw error;
    }
    throw new ApiError('network', null, PDF_ERROR_MESSAGE);
  }

  if (!response.ok) {
    throw new ApiError(kindForStatus(response.status), response.status, PDF_ERROR_MESSAGE);
  }

  const contentType = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/pdf') {
    throw new ApiError('server', response.status, PDF_ERROR_MESSAGE);
  }

  const blob = await response.blob();
  if (blob.size === 0) throw new ApiError('server', response.status, PDF_ERROR_MESSAGE);
  const header = new TextDecoder().decode(await blob.slice(0, 5).arrayBuffer());
  if (header !== '%PDF-') throw new ApiError('server', response.status, PDF_ERROR_MESSAGE);

  const filename = parseContentDispositionFilename(
    response.headers.get('content-disposition'),
    uuid,
  );
  return { blob, filename: filename || fallbackName };
}

function warningFor(label: string, error: unknown): string {
  if (error instanceof ApiError) {
    return `${label} unavailable: ${safeApiMessage(error.status, error.kind)}`;
  }
  return `${label} unavailable: ${safeApiMessage(null, 'server')}`;
}

/**
 * Ask the backend to investigate one stored message, then load its report.
 *
 * Collection and detection are separate now: a mailbox message arrives parsed
 * but unscored, so this POST is what produces the deterministic result. The
 * report fetch that follows returns it in the same shape the upload flow uses.
 */
export async function analyseThenFetchInvestigation(
  uuid: string,
  signal?: AbortSignal,
): Promise<InvestigationBundle> {
  await postJson<{ id: string }>(`/api/v1/emails/${encodeURIComponent(uuid)}/analyze`, {}, signal);
  return fetchInvestigation(uuid, signal);
}

export async function fetchInvestigation(
  uuid: string,
  signal?: AbortSignal,
): Promise<InvestigationBundle> {
  const report = await fetchReport(uuid, signal);
  const warnings: string[] = [];

  const [attachmentsResult, metadataResult] = await Promise.allSettled([
    fetchAttachments(uuid, signal),
    fetchMetadata(uuid, signal),
  ]);

  let attachments: AttachmentList = { items: [] };
  let metadata: ParsedMetadata = { links: [] };

  if (attachmentsResult.status === 'fulfilled') {
    attachments = attachmentsResult.value;
  } else if (!signal?.aborted) {
    warnings.push(warningFor('Attachment metadata', attachmentsResult.reason));
  }

  if (metadataResult.status === 'fulfilled') {
    metadata = metadataResult.value;
  } else if (!signal?.aborted) {
    warnings.push(warningFor('Parsed metadata', metadataResult.reason));
  }

  return { report, attachments, metadata, warnings };
}

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  return new ApiError('server', null, 'The request could not be completed.');
}
