import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchReportPdf } from './client';

const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
const PDF = new Uint8Array([37, 80, 68, 70, 45, 49, 46, 52]); // %PDF-1.4

function pdfResponse(
  bytes: Uint8Array = PDF,
  headers: Record<string, string> = {},
  status = 200,
): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({
      'Content-Type': 'application/pdf',
      'Content-Disposition': `attachment; filename="PHISHGUARD-Investigation-${UUID}.pdf"`,
      ...headers,
    }),
    blob: async () => new Blob([bytes as BlobPart], { type: 'application/pdf' }),
  } as Response;
}

afterEach(() => vi.unstubAllGlobals());

describe('fetchReportPdf', () => {
  it('requests the correct UUID-encoded PDF endpoint with existing security conventions', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => pdfResponse());
    vi.stubGlobal('fetch', fetchMock);

    await fetchReportPdf(UUID);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain(`/api/v1/emails/${encodeURIComponent(UUID)}/report.pdf`);
    expect(init?.method).toBe('GET');
    expect(init?.headers).toEqual({ Accept: 'application/pdf' });
    expect(init?.credentials).toBe('omit');
  });

  it('returns binary data and a safe filename', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => pdfResponse()));
    const result = await fetchReportPdf(UUID);
    expect(result.blob.size).toBeGreaterThan(0);
    expect(result.filename).toBe(`PHISHGUARD-Investigation-${UUID}.pdf`);
  });

  it('handles JSON error responses safely without leaking detail', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({
      ok: false,
      status: 500,
      headers: new Headers({ 'Content-Type': 'application/json' }),
      json: async () => ({ detail: 'secret internal stack trace' }),
    } as Response)));

    await expect(fetchReportPdf(UUID)).rejects.toMatchObject({
      name: 'ApiError',
      message: 'PDF export failed. The report is still available on screen.',
    });
  });

  it('handles network failure safely', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('boom'); }));
    await expect(fetchReportPdf(UUID)).rejects.toMatchObject({ kind: 'network' });
  });

  it('rejects a non-PDF success response', async () => {
    vi.stubGlobal('fetch', vi.fn(async () =>
      pdfResponse(PDF, { 'Content-Type': 'application/json' }),
    ));
    await expect(fetchReportPdf(UUID)).rejects.toMatchObject({ name: 'ApiError' });
  });



  it('rejects a non-empty response with an incorrect PDF signature', async () => {
    // Successful HTTP + non-empty body, but not `%PDF-`.
    vi.stubGlobal('fetch', vi.fn(async () => pdfResponse(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]))));
    await expect(fetchReportPdf(UUID)).rejects.toMatchObject({
      name: 'ApiError',
      message: 'PDF export failed. The report is still available on screen.',
    });
  });

  it('rejects an empty or malformed PDF response', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => pdfResponse(new Uint8Array(0))));
    await expect(fetchReportPdf(UUID)).rejects.toMatchObject({ name: 'ApiError' });
  });
});
