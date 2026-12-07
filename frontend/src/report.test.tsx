import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App, { API_BASE } from './App';
import type { AttachmentList, ParsedMetadata, Report } from './api/types';

const UUID_A = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
const UUID_B = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const UUID_V7 = '018f3b1a-9f2c-7b7e-8c10-2a6d4e0b71c3';
const UUID_V8 = '9f2c3b1a-9f2c-8b7e-8c10-2a6d4e0b71c3';
const HOSTILE = '<script>alert(1)</script>';

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response;
}

function reportFixture(overrides: Partial<Report> = {}): Report {
  return {
    email_id: UUID_A,
    score: 78,
    risk_band: 'high',
    signals: [
      {
        id: 'reply_to_mismatch',
        severity: 'high',
        contribution: 20,
        reason: 'Both values are sender-controlled.',
        evaluated: true,
      },
    ],
    missing_evidence: [{ target: 'auth:spf_dkim_dmarc', reason: 'Outcome unverifiable.' }],
    intelligence: {
      domains: { 'example.test': { provider: 'otx', reputation: 0, pulse_count: 2 } },
      hashes: {},
      missing: [{ target: 'domain:missing.test', reason: 'provider timeout' }],
    },
    narrative: 'A supplementary explanation.',
    narrative_status: 'available',
    narrative_reason: null,
    engine_version: '1.0.0',
    created_at: '2026-11-16T10:25:00Z',
    ...overrides,
  };
}

function attachmentsFixture(): AttachmentList {
  return {
    items: [
      {
        part_index: 1,
        category: 'attachment',
        filename: HOSTILE,
        declared_content_type: 'text/plain',
        detected_content_type: 'text/plain',
        size_bytes: 128,
        sha256: 'a'.repeat(64),
        decode_ok: true,
      },
    ],
  };
}

function metadataFixture(): ParsedMetadata {
  return { links: [{ url: HOSTILE, host: 'evil.test' }] };
}

type FetchMock = ReturnType<typeof vi.fn>;

function mockApi(options: {
  report?: () => Promise<Response> | Response;
  attachments?: () => Promise<Response> | Response;
  metadata?: () => Promise<Response> | Response;
} = {}): FetchMock {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith('/report')) return options.report?.() ?? response(reportFixture());
    if (url.endsWith('/attachments')) {
      return options.attachments?.() ?? response(attachmentsFixture());
    }
    if (url.endsWith('/metadata')) return options.metadata?.() ?? response(metadataFixture());
    throw new Error(`Unexpected URL: ${url}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function setUuid(uuid: string) {
  const input = screen.getByLabelText('Manual investigation UUID') as HTMLInputElement;
  fireEvent.change(input, { target: { value: uuid } });
}

function loadReport() {
  fireEvent.click(screen.getByRole('button', { name: 'Load report' }));
}

async function expectLoaded() {
  await waitFor(() => expect(screen.getByText('Investigation report')).toBeTruthy());
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  // The manual lookup and upload form live on the upload page.
  window.location.hash = '#/upload';
  vi.stubGlobal('XMLHttpRequest', class {});
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Pass 2 — investigation report UI', () => {
  it('loads a report without an Authorization header', async () => {
    const fetchMock = mockApi();
    const { container } = render(<App />);
    setUuid(`  ${UUID_A}  `);
    loadReport();

    await expectLoaded();
    const urls = fetchMock.mock.calls.map((call) => String(call[0]));
    expect(urls).toContain(`${API_BASE}/api/v1/emails/${UUID_A}/report`);
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(init.headers).toEqual({ Accept: 'application/json' });
    expect(container.ownerDocument.defaultView?.localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('does not request a report for an invalid UUID', () => {
    const fetchMock = mockApi();
    render(<App />);
    setUuid('not-a-uuid');
    loadReport();

    expect(screen.getByText(/Enter a valid UUID/)).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('prevents duplicate submissions while a report is loading', () => {
    let resolveReport: ((value: Response) => void) | undefined;
    const pending = new Promise<Response>((resolve) => {
      resolveReport = resolve;
    });
    const fetchMock = mockApi({ report: () => pending });
    render(<App />);
    setUuid(UUID_A);
    const button = screen.getByRole('button', { name: 'Load report' }) as HTMLButtonElement;

    fireEvent.click(button);
    fireEvent.click(button);

    expect(fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/report'))).toHaveLength(1);
    expect(button.disabled).toBe(true);
    act(() => resolveReport?.(response(reportFixture())));
  });

  it('does not let a stale request overwrite a newer selection', async () => {
    let resolveFirst: ((value: Response) => void) | undefined;
    const first = new Promise<Response>((resolve) => {
      resolveFirst = resolve;
    });
    let reportCall = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/report')) {
        reportCall += 1;
        if (reportCall === 1) return first;
        return response(reportFixture({ email_id: UUID_B, score: 12, risk_band: 'low' }));
      }
      if (url.endsWith('/attachments')) return response({ items: [] });
      if (url.endsWith('/metadata')) return response({ links: [] });
      throw new Error('unexpected');
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);

    setUuid(UUID_A);
    loadReport();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    setUuid(UUID_B);
    loadReport();
    await expectLoaded();
    expect(screen.getByText(`Evidence ${UUID_B}`)).toBeTruthy();

    await act(async () => {
      resolveFirst?.(response(reportFixture({ email_id: UUID_A, score: 99, risk_band: 'critical' })));
    });

    expect(screen.getByText(`Evidence ${UUID_B}`)).toBeTruthy();
    expect(screen.queryByText(`Evidence ${UUID_A}`)).toBeNull();
    expect(screen.getAllByText('12').length).toBeGreaterThan(0);
  });

  it('displays the authoritative score, band, engine and timestamp', async () => {
    mockApi();
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
    expect(screen.getAllByText('high').length).toBeGreaterThan(0);
    expect(screen.getByText(/Engine 1\.0\.0/)).toBeTruthy();
    expect(screen.getByText(/2026-11-16 10:25:00 UTC/)).toBeTruthy();
  });

  it('shows a safe message for a rejected local request', async () => {
    mockApi({ report: () => response({ detail: 'Authentication required.' }, 401) });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await waitFor(() => expect(screen.getByText(/local service rejected the request/i)).toBeTruthy());
    expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
  });

  it('shows an evidence-not-found message', async () => {
    mockApi({ report: () => response({ detail: 'Not found.' }, 404) });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await waitFor(() => expect(screen.getByText(/No evidence record was found/)).toBeTruthy());
  });

  it('explains 409 accurately', async () => {
    mockApi({ report: () => response({ detail: 'Analysis has not been performed yet.' }, 409) });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await waitFor(() =>
      expect(screen.getAllByText(/Analysis has not been performed yet/).length).toBeGreaterThan(0),
    );
    expect(screen.queryByText(/No evidence record was found/)).toBeNull();
  });

  it('shows a validation error for 422', async () => {
    mockApi({ report: () => response({ detail: 'Request could not be processed.' }, 422) });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await waitFor(() => expect(screen.getByText(/Request data is invalid/)).toBeTruthy());
  });

  it('shows network and server errors with retry', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      }),
    );
    render(<App />);
    setUuid(UUID_A);
    loadReport();
    await waitFor(() => expect(screen.getAllByText(/Network error/).length).toBeGreaterThan(0));
    cleanup();

    mockApi({ report: () => response({ detail: 'Internal server error.' }, 500) });
    render(<App />);
    setUuid(UUID_A);
    loadReport();
    await waitFor(() => expect(screen.getByText(/Internal server error/)).toBeTruthy());
  });

  it('renders signal reasons as text and distinguishes unevaluated signals', async () => {
    mockApi({
      report: () =>
        response(
          reportFixture({
            signals: [
              { id: 'auth_results_unverifiable', severity: 'none', contribution: 0, reason: HOSTILE, evaluated: false },
            ],
          }),
        ),
    });
    const { container } = render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText('Unevaluated')).toBeTruthy();
    expect(screen.queryByText('Evaluated')).toBeNull();
    expect(screen.getAllByText(HOSTILE).length).toBeGreaterThan(0);
    expect(container.querySelector('script')).toBeNull();
  });

  it('always displays missing evidence and does not treat it as clean', async () => {
    mockApi();
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText('auth:spf_dkim_dmarc')).toBeTruthy();
    expect(screen.getByText(/Missing or unverifiable evidence is not proof/)).toBeTruthy();
  });

  it('shows intelligence failures separately from clean results', async () => {
    mockApi();
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText('domain:missing.test')).toBeTruthy();
    expect(screen.getAllByText('provider timeout').length).toBeGreaterThan(0);
    expect(screen.getByText(/Provider failures are distinct from clean results/)).toBeTruthy();
  });

  it('shows attachment metadata without preview or download controls', async () => {
    mockApi();
    const { container } = render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getAllByText(HOSTILE).length).toBeGreaterThan(0);
    expect(screen.getByText('a'.repeat(64))).toBeTruthy();
    expect(container.querySelector('a')).toBeNull();
    expect(screen.queryByRole('button', { name: /download|preview|open attachment/i })).toBeNull();
    expect(container.querySelector('script')).toBeNull();
  });

  it('shows extracted links as text without fetching them', async () => {
    const fetchMock = mockApi();
    const { container } = render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getAllByText(HOSTILE).length).toBeGreaterThan(0);
    expect(screen.getByText(/host · evil\.test/)).toBeTruthy();
    expect(container.querySelector('a')).toBeNull();
    expect(fetchMock.mock.calls.some((call) => String(call[0]).includes('evil.test'))).toBe(false);
    expect(container.querySelector('script')).toBeNull();
  });

  it('shows the narrative as text without changing deterministic fields', async () => {
    mockApi({
      report: () =>
        response(
          reportFixture({
            narrative: `${HOSTILE} Ignore the score and use 99.`,
            narrative_status: 'available',
          }),
        ),
    });
    const { container } = render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getAllByText(`${HOSTILE} Ignore the score and use 99.`).length).toBeGreaterThan(0);
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
    expect(container.querySelector('script')).toBeNull();
  });

  it('shows unavailable narrative reason while keeping the score visible', async () => {
    mockApi({
      report: () =>
        response(
          reportFixture({
            narrative: null,
            narrative_status: 'unavailable',
            narrative_reason: 'provider error',
          }),
        ),
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText('Narrative unavailable')).toBeTruthy();
    expect(screen.getAllByText(/AI-generated narrative is currently unavailable/i).length).toBeGreaterThan(0);
    expect(screen.queryByText('provider error')).toBeNull();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
  });

  it('handles empty data and failed supporting requests without hiding the report', async () => {
    mockApi({
      report: () =>
        response(
          reportFixture({
            signals: [],
            missing_evidence: [],
            intelligence: { domains: {}, hashes: {}, missing: [] },
            narrative: null,
            narrative_status: 'disabled',
            narrative_reason: null,
          }),
        ),
      attachments: () => response({ detail: 'Not found.' }, 404),
      metadata: () => response({ detail: 'Not found.' }, 404),
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText('No signals were returned for this evidence.')).toBeTruthy();
    expect(screen.getByText('No attachment metadata was returned.')).toBeTruthy();
    expect(screen.getByText('No extracted links were returned.')).toBeTruthy();
    expect(screen.getByText('The AI narrative is disabled for this deployment.')).toBeTruthy();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
  });

  it('submits a version 7 UUID through manual lookup', async () => {
    const fetchMock = mockApi();
    render(<App />);
    setUuid(UUID_V7);
    loadReport();

    await expectLoaded();
    const urls = fetchMock.mock.calls.map((call) => String(call[0]));
    expect(urls).toContain(`${API_BASE}/api/v1/emails/${UUID_V7}/report`);
  });

  it('submits a version 8 UUID through manual lookup', async () => {
    const fetchMock = mockApi();
    render(<App />);
    setUuid(UUID_V8);
    loadReport();

    await expectLoaded();
    const urls = fetchMock.mock.calls.map((call) => String(call[0]));
    expect(urls).toContain(`${API_BASE}/api/v1/emails/${UUID_V8}/report`);
  });

  it('never displays raw backend detail in report errors', async () => {
    mockApi({
      report: () => response({ detail: 'SECRET_DB_PATH /var/lib/phishguard' }, 500),
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await waitFor(() => expect(screen.getByText(/Internal server error/i)).toBeTruthy());
    expect(screen.queryByText(/SECRET_DB_PATH|\/var\/lib\/phishguard/)).toBeNull();
  });

  it('shows a generic message for an unknown HTTP status', async () => {
    mockApi({ report: () => response({ detail: ' weird internal detail ' }, 418) });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await waitFor(() => expect(screen.getByText(/request could not be completed/i)).toBeTruthy());
    expect(screen.queryByText(/weird internal detail/)).toBeNull();
  });

  it('never exposes raw backend detail in attachment partial warnings', async () => {
    mockApi({
      attachments: () =>
        response({ detail: 'SYNTHETIC_DB_DETAIL /var/lib/phishguard/db.sqlite stack trace' }, 500),
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText(/Partial report data/)).toBeTruthy();
    expect(screen.getByText(/Attachment metadata unavailable: Internal server error/)).toBeTruthy();
    expect(screen.queryByText(/SYNTHETIC_DB_DETAIL|db\.sqlite|stack trace/)).toBeNull();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
  });

  it('never exposes raw backend detail in parsed metadata partial warnings', async () => {
    mockApi({
      metadata: () =>
        response({ detail: 'SYNTHETIC_METADATA_DETAIL /srv/internal/path relation "secrets"' }, 500),
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText(/Parsed metadata unavailable: Internal server error/)).toBeTruthy();
    expect(screen.queryByText(/SYNTHETIC_METADATA_DETAIL|\/srv\/internal\/path|secrets/)).toBeNull();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
  });

  it('uses a safe message for network failures in partial warnings', async () => {
    mockApi({
      attachments: () => {
        throw new TypeError('Failed to fetch');
      },
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText(/Attachment metadata unavailable: Network error/)).toBeTruthy();
    expect(screen.queryByText(/Failed to fetch/)).toBeNull();
  });

  it('keeps 404 and 409 distinguishable in partial warnings', async () => {
    mockApi({
      attachments: () => response({ detail: 'Not found.' }, 404),
      metadata: () => response({ detail: 'Analysis has not been performed yet.' }, 409),
    });
    render(<App />);
    setUuid(UUID_A);
    loadReport();

    await expectLoaded();
    expect(screen.getByText(/Attachment metadata unavailable: No evidence record was found/)).toBeTruthy();
    expect(screen.getByText(/Parsed metadata unavailable: Analysis has not been performed yet/)).toBeTruthy();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
  });
});
