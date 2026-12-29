import { isInvestigationStage } from './types';
import type {
  AIConfigRequest,
  AIProbeRequest,
  AIProbeResponse,
  AnalystVerdict,
  AnalystVerdictResponse,
  AttachmentList,
  EmailListResponse,
  EmailStatus,
  IntegrityStatus,
  InvestigationBundle,
  InvestigationStage,
  MailboxConnectRequest,
  MailboxFolders,
  MailboxStatus,
  MailboxTestResult,
  ParsedMetadata,
  PdfDownload,
  ProviderKeyName,
  Report,
  SettingsView,
  WebsiteListResponse,
  WebsiteReport,
  WebsiteScanCreated,
  WebsiteVerdictResponse,
} from './types';
import { logTechnicalError, safeApiMessage } from '../utils/api-messages';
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
  /** Raw server detail. Never render it without safeApiMessage(). */
  readonly detail: string | null;

  constructor(kind: ApiErrorKind, status: number | null, message: string, detail: string | null = null) {
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = status;
    this.detail = detail;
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

/**
 * Build the error the UI sees, and send raw server text to the console only.
 * ApiError.message is always a plain, approved sentence, so a caller cannot
 * show a backend detail or stack trace on the page by accident.
 */
function apiErrorFor(status: number, path: string, body: unknown): ApiError {
  const kind = kindForStatus(status);
  const detail = detailFromBody(body, '');
  logTechnicalError(`${path} returned status ${status}`, detail || undefined);
  return new ApiError(kind, status, safeApiMessage(status, kind, detail), detail || null);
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
    logTechnicalError(`GET ${path} failed: network error`, error);
    throw new ApiError('network', null, safeApiMessage(null, 'network'));
  }

  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw apiErrorFor(response.status, path, body);
  }
  return body as T;
}

function endpoint(path: string, uuid: string): string {
  return `/api/v1/emails/${encodeURIComponent(uuid)}${path}`;
}

async function sendJson<T>(
  method: 'POST' | 'PUT' | 'DELETE',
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
    logTechnicalError(`${method} ${path} failed: network error`, error);
    throw new ApiError('network', null, safeApiMessage(null, 'network'));
  }

  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw apiErrorFor(response.status, path, payload);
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

/**
 * Try one IMAPS login and throw the credentials away. The backend never writes
 * the credential file for this call, so a wrong password stays out of disk.
 */
export function testMailboxConnection(
  request: MailboxConnectRequest,
  signal?: AbortSignal,
): Promise<MailboxTestResult> {
  return postJson<MailboxTestResult>('/api/v1/mailbox/test', request, signal);
}

/**
 * Folders of the connected mailbox. Uses the stored credential, so this only
 * answers once a mailbox is actually connected.
 */
export function fetchMailboxFolders(signal?: AbortSignal): Promise<MailboxFolders> {
  return getJson<MailboxFolders>('/api/v1/mailbox/folders', signal);
}

/** Point the poller at another folder, keeping the stored login. */
export function setMailboxFolder(folder: string, signal?: AbortSignal): Promise<MailboxStatus> {
  return postJson<MailboxStatus>('/api/v1/mailbox/folder', { folder }, signal);
}

export function disconnectMailbox(signal?: AbortSignal): Promise<{ connected: boolean }> {
  return postJson<{ connected: boolean }>('/api/v1/mailbox/disconnect', {}, signal);
}

export function fetchSettings(signal?: AbortSignal): Promise<SettingsView> {
  return getJson<SettingsView>('/api/v1/settings', signal);
}

/** Send one provider key to be checked, then stored. The key is never returned. */
export function connectProviderKey(
  provider: ProviderKeyName,
  apiKey: string,
  signal?: AbortSignal,
): Promise<SettingsView> {
  return postJson<SettingsView>(`/api/v1/settings/keys/${provider}`, { api_key: apiKey }, signal);
}

/** Forget one provider key. */
export function disconnectProviderKey(
  provider: ProviderKeyName,
  signal?: AbortSignal,
): Promise<SettingsView> {
  return sendJson<SettingsView>('DELETE', `/api/v1/settings/keys/${provider}`, {}, signal);
}

/** Check one AI endpoint and return the models it offers. */
export function probeAIProvider(
  request: AIProbeRequest,
  signal?: AbortSignal,
): Promise<AIProbeResponse> {
  return postJson<AIProbeResponse>('/api/v1/settings/ai/probe', request, signal);
}

/** Check and store one AI provider. The key is never returned. */
export function saveAIProvider(
  request: AIConfigRequest,
  signal?: AbortSignal,
): Promise<SettingsView> {
  return sendJson<SettingsView>('PUT', '/api/v1/settings/ai', request, signal);
}

/** Remove one saved AI provider. */
export function removeAIProvider(
  providerId: string,
  signal?: AbortSignal,
): Promise<SettingsView> {
  return sendJson<SettingsView>(
    'DELETE',
    `/api/v1/settings/ai/${encodeURIComponent(providerId)}`,
    {},
    signal,
  );
}

/** Store a new provider order. Position 1 is active. */
export function reorderAIProviders(
  ids: string[],
  signal?: AbortSignal,
): Promise<SettingsView> {
  return sendJson<SettingsView>('PUT', '/api/v1/settings/ai/order', { ids }, signal);
}

export function fetchEmailList(
  options: {
    limit?: number;
    offset?: number;
    source?: 'upload' | 'mailbox';
    folder?: string;
    investigated?: boolean;
    verdict?: 'malicious' | 'safe' | 'none';
  } = {},
  signal?: AbortSignal,
): Promise<EmailListResponse> {
  const params = new URLSearchParams({
    limit: String(options.limit ?? 25),
    offset: String(options.offset ?? 0),
  });
  if (options.folder) params.set('folder', options.folder);
  if (typeof options.investigated === 'boolean') {
    params.set('investigated', String(options.investigated));
  }
  if (options.verdict) params.set('verdict', options.verdict);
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

async function fetchPdfFrom(
  path: string,
  uuid: string,
  signal?: AbortSignal,
): Promise<PdfDownload> {
  const fallbackName = safePdfFilename(uuid);
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: 'GET',
      headers: { Accept: 'application/pdf' },
      credentials: 'omit',
      signal,
    });
  } catch (error) {
    if (signal?.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
      throw error;
    }
    logTechnicalError(`GET report PDF (${uuid}) failed: network error`, error);
    throw new ApiError('network', null, PDF_ERROR_MESSAGE);
  }

  if (!response.ok) {
    logTechnicalError(`report PDF export returned status ${response.status}`);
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

export function fetchReportPdf(uuid: string, signal?: AbortSignal): Promise<PdfDownload> {
  return fetchPdfFrom(endpoint('/report.pdf', uuid), uuid, signal);
}

function websiteEndpoint(path: string, uuid: string): string {
  return `/api/v1/websites/${encodeURIComponent(uuid)}${path}`;
}

/** Submit one URL. The request returns after the scan and its result are stored. */
export function createWebsiteScan(
  url: string,
  signal?: AbortSignal,
): Promise<WebsiteScanCreated> {
  return postJson<WebsiteScanCreated>('/api/v1/websites', { url }, signal);
}

export function fetchWebsiteList(
  options: { limit?: number; offset?: number; verdict?: AnalystVerdict | 'none' } = {},
  signal?: AbortSignal,
): Promise<WebsiteListResponse> {
  const params = new URLSearchParams({
    limit: String(options.limit ?? 25),
    offset: String(options.offset ?? 0),
  });
  if (options.verdict) params.set('verdict', options.verdict);
  return getJson<WebsiteListResponse>(`/api/v1/websites?${params.toString()}`, signal);
}

export function fetchWebsiteReport(uuid: string, signal?: AbortSignal): Promise<WebsiteReport> {
  return getJson<WebsiteReport>(websiteEndpoint('/report', uuid), signal);
}

export function setWebsiteVerdict(
  uuid: string,
  verdict: AnalystVerdict | null,
  signal?: AbortSignal,
): Promise<WebsiteVerdictResponse> {
  return sendJson<WebsiteVerdictResponse>('PUT', websiteEndpoint('/verdict', uuid), { verdict }, signal);
}

export function deleteWebsiteScan(
  uuid: string,
  signal?: AbortSignal,
): Promise<{ id: string; status: string }> {
  return sendJson<{ id: string; status: string }>('DELETE', websiteEndpoint('', uuid), {}, signal);
}

export function fetchWebsiteReportPdf(uuid: string, signal?: AbortSignal): Promise<PdfDownload> {
  return fetchPdfFrom(websiteEndpoint('/report.pdf', uuid), uuid, signal);
}

function warningFor(label: string, error: unknown): string {
  if (error instanceof ApiError) {
    return `${label} unavailable: ${safeApiMessage(error.status, error.kind, error.detail)}`;
  }
  logTechnicalError(`${label} fetch failed`, error);
  return `${label} unavailable: ${safeApiMessage(null, 'server')}`;
}

/**
 * Ask the backend to investigate one stored message.
 *
 * Collection and detection are separate now: a mailbox message arrives parsed
 * but unscored, so this POST is what produces the deterministic result. The
 * caller fetches the report after it returns.
 */
export async function analyzeEmail(uuid: string, signal?: AbortSignal): Promise<void> {
  await postJson<{ id: string }>(endpoint('/analyze', uuid), {}, signal);
}

/** Best-effort stage read for the report card loading text. */
export async function fetchInvestigationStage(
  key: string,
  signal?: AbortSignal,
): Promise<InvestigationStage | null> {
  try {
    const response = await fetch(
      `${API_BASE}/api/v1/investigation-progress/${encodeURIComponent(key)}`,
      {
        method: 'GET',
        headers: { Accept: 'application/json' },
        credentials: 'omit',
        signal,
      },
    );
    if (!response.ok) return null;
    const payload: unknown = await response.json().catch(() => null);
    if (!payload || typeof payload !== 'object') return null;
    const stage = (payload as { stage?: unknown }).stage;
    return isInvestigationStage(stage) ? stage : null;
  } catch (error) {
    if (signal?.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
      throw error;
    }
    return null;
  }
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
