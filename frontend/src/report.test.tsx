import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App, { API_BASE } from './App';
import type { AttachmentList, ParsedMetadata, Report } from './api/types';

const UUID_A = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
const UUID_B = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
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

// The manual UUID lookup was removed with the Evidence reference section, so a
// report is opened the way a user opens it now: pick the item in the mailbox
// inbox (the only surviving entry point).
function listFixture(ids: string[]) {
  return {
    items: ids.map((id) => ({
      id,
      subject: `Message ${id.slice(0, 8)}`,
      from_address: 'sender@example.test',
      from_display_name: 'Sender',
      received_at: '2026-11-16T10:25:00Z',
      status: 'analysed',
      source: 'mailbox',
      score: 78,
      risk_band: 'high',
      auth_status: 'verified',
    })),
    total: ids.length,
    limit: 25,
    offset: 0,
  };
}

let listIds: string[] = [];

function setUuid(uuid: string) {
  listIds = [uuid];
}

type FetchMock = ReturnType<typeof vi.fn>;

function mockApi(options: {
  report?: () => Promise<Response> | Response;
  attachments?: () => Promise<Response> | Response;
  metadata?: () => Promise<Response> | Response;
} = {}): FetchMock {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/mailbox/status')) {
      return response({
        enabled: true, connected: true, host: 'imap.example.com', port: 993,
        user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
        poll_seconds: 60,
      });
    }
    if (url.endsWith('/analyze')) return response({ id: 'any', status: 'analysed', score: 0, risk_band: 'low' }, 202);
    if (url.endsWith('/report')) return options.report?.() ?? response(reportFixture());
    if (url.includes('/api/v1/emails?')) return response(listFixture(listIds));
    if (url.endsWith('/attachments')) {
      return options.attachments?.() ?? response(attachmentsFixture());
    }
    if (url.endsWith('/metadata')) return options.metadata?.() ?? response(metadataFixture());
    throw new Error(`Unexpected URL: ${url}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

// Fixtures are already scored: clicking the row loads its report into the card.
async function loadReport() {
  const buttons = await screen.findAllByRole('button', {
    name: /^(Investigate|Open report for) Message /,
  });
  fireEvent.click(buttons[buttons.length - 1]);
}

// The inline ReportView is gone: detail now lives only in the full-report
// overlay, reached from the summary card's "View Full Report" button.
async function expectLoaded() {
  // The summary card is the only loaded-state UI left on the page.
  await waitFor(() => expect(screen.getByRole('button', { name: /View Full Report/i })).toBeTruthy());
}

async function openFullReport() {
  await expectLoaded();
  fireEvent.click(screen.getByRole('button', { name: /View Full Report/i }));
  await waitFor(() =>
    expect(screen.getByRole('heading', { name: 'Full Investigation Report' })).toBeTruthy(),
  );
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  // Reports are opened from the mailbox inbox, the only surviving entry point.
  window.location.hash = '#/mailbox';
  listIds = [UUID_A];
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
    window.location.hash = '#/mailbox';
    await loadReport();

    await expectLoaded();
    const urls = fetchMock.mock.calls.map((call) => String(call[0]));
    expect(urls).toContain(`${API_BASE}/api/v1/emails/${UUID_A}/report`);
    // The connection status is requested first, so find the report call by URL
    // rather than relying on call order.
    const reportCall = fetchMock.mock.calls.find((call) => String(call[0]).endsWith('/report'));
    const init = reportCall?.[1] as RequestInit;
    expect(init.headers).toEqual({ Accept: 'application/json' });
    expect(container.ownerDocument.defaultView?.localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });


  it('changes the report card wording with the active investigation stage', async () => {
    let stage = 'preflight';
    let resolveAnalyze!: (value: Response) => void;
    const analyzePending = new Promise<Response>((resolve) => {
      resolveAnalyze = resolve;
    });
    let resolveReport!: (value: Response) => void;
    const reportPending = new Promise<Response>((resolve) => {
      resolveReport = resolve;
    });
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/mailbox/status')) {
        return response({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        });
      }
      if (url.includes('/api/v1/emails?')) {
        const list = listFixture([UUID_A]);
        return response({
          ...list,
          items: [{ ...list.items[0], score: null, risk_band: null }],
        });
      }
      if (url.includes('/api/v1/investigation-progress/')) return response({ stage });
      if (url.endsWith('/analyze')) return analyzePending;
      if (url.endsWith('/report')) return reportPending;
      if (url.endsWith('/attachments')) return response({ items: [] });
      if (url.endsWith('/metadata')) return response({ links: [] });
      throw new Error('unexpected');
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);

    const button = await screen.findByRole('button', { name: /^(Investigate|Open report for) Message / });
    fireEvent.click(button);
    expect(await screen.findByText('Checking connected services…')).toBeTruthy();

    stage = 'intelligence_dns';
    await waitFor(() =>
      expect(screen.getByText('Checking sender domain records…')).toBeTruthy(),
    );

    act(() => resolveAnalyze(response({ id: UUID_A }, 202)));
    expect(await screen.findByText('Retrieving the persisted investigation report…')).toBeTruthy();
    act(() => resolveReport(response(reportFixture())));
    await expectLoaded();
  });

  it('prevents duplicate submissions while a report is loading', async () => {
    let resolveReport: ((value: Response) => void) | undefined;
    const pending = new Promise<Response>((resolve) => {
      resolveReport = resolve;
    });
    const fetchMock = mockApi({ report: () => pending });
    render(<App />);
    const button = await screen.findByRole('button', { name: /^(Investigate|Open report for) Message / });

    fireEvent.click(button);
    fireEvent.click(button);

    // The second click lands on a disabled control, so only one investigation
    // and one report read are issued once the chain settles.
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/report')),
      ).toHaveLength(1),
    );
    // A scored row opens its stored report; it does not run analysis again.
    expect(
      fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/analyze')),
    ).toHaveLength(0);
    act(() => resolveReport?.(response(reportFixture())));
  });

  it('locks the inbox while a report loads, so a stale selection cannot race', async () => {
    let resolveFirst: ((value: Response) => void) | undefined;
    const first = new Promise<Response>((resolve) => {
      resolveFirst = resolve;
    });
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/mailbox/status')) {
        return response({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        });
      }
      if (url.includes('/api/v1/emails?')) return response(listFixture([UUID_A, UUID_B]));
      if (url.endsWith('/analyze')) return response({ id: 'any' }, 202);
      if (url.endsWith('/report')) return first;
      if (url.endsWith('/attachments')) return response({ items: [] });
      if (url.endsWith('/metadata')) return response({ links: [] });
      throw new Error('unexpected');
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);

    const buttons = await screen.findAllByRole('button', { name: /^(Investigate|Open report for) Message / });
    fireEvent.click(buttons[0]);

    // Both actions go disabled while the request is in flight: the second click
    // never reaches the controller, so only one report request is issued.
    expect((buttons[0] as HTMLButtonElement).disabled).toBe(true);
    expect((buttons[1] as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(buttons[1]);

    await waitFor(() =>
      expect(
        fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/report')),
      ).toHaveLength(1),
    );

    await act(async () => {
      resolveFirst?.(response(reportFixture({ email_id: UUID_A })));
    });
    await expectLoaded();
  });

  it('displays the authoritative score and band', async () => {
    mockApi();
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

    await expectLoaded();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
    expect(screen.getAllByText('high').length).toBeGreaterThan(0);
  });

  it('shows a safe message for a rejected local request', async () => {
    mockApi({ report: () => response({ detail: 'Authentication required.' }, 401) });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

    await waitFor(() => expect(screen.getByText(/local service rejected the request/i)).toBeTruthy());
    expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
  });

  it('shows an evidence-not-found message', async () => {
    mockApi({ report: () => response({ detail: 'Not found.' }, 404) });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

    await waitFor(() => expect(screen.getByText(/No evidence record was found/)).toBeTruthy());
  });

  it('explains 409 accurately', async () => {
    mockApi({ report: () => response({ detail: 'Analysis has not been performed yet.' }, 409) });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

    await waitFor(() =>
      expect(screen.getAllByText(/Analysis has not been performed yet/).length).toBeGreaterThan(0),
    );
    expect(screen.queryByText(/No evidence record was found/)).toBeNull();
  });

  it('shows a validation error for 422', async () => {
    mockApi({ report: () => response({ detail: 'Request could not be processed.' }, 422) });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

    await waitFor(() => expect(screen.getByText(/Some details are not valid/)).toBeTruthy());
  });

  it('shows network and server errors with retry', async () => {
    // Every request fails: the connection status goes down first, and with it
    // the inbox. The upload page still reports its own network failure.
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      }),
    );
    window.location.hash = '#/upload';
    render(<App />);
    await waitFor(() =>
      expect(screen.getAllByText(/Cannot reach the local service/).length).toBeGreaterThan(0),
    );
    cleanup();
    window.location.hash = '#/mailbox';

    mockApi({ report: () => response({ detail: 'Internal server error.' }, 500) });
    render(<App />);
    await loadReport();
    await waitFor(() => expect(screen.getByText(/Something went wrong on the server/)).toBeTruthy());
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
    await loadReport();
    await openFullReport();

    expect(screen.getAllByText(`${HOSTILE} Ignore the score and use 99.`).length).toBeGreaterThan(0);
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
    expect(container.querySelector('script')).toBeNull();
  });





  it('never displays raw backend detail in report errors', async () => {
    mockApi({
      report: () => response({ detail: 'SECRET_DB_PATH /var/lib/phishguard' }, 500),
    });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

    await waitFor(() => expect(screen.getByText(/Something went wrong on the server/i)).toBeTruthy());
    expect(screen.queryByText(/SECRET_DB_PATH|\/var\/lib\/phishguard/)).toBeNull();
  });

  it('shows a generic message for an unknown HTTP status', async () => {
    mockApi({ report: () => response({ detail: ' weird internal detail ' }, 418) });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();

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
    await loadReport();
    await openFullReport();

    expect(screen.getByText(/Partial report data/)).toBeTruthy();
    expect(screen.getByText(/Attachment metadata unavailable: Something went wrong on the server/)).toBeTruthy();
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
    await loadReport();
    await openFullReport();

    expect(screen.getByText(/Parsed metadata unavailable: Something went wrong on the server/)).toBeTruthy();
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
    await loadReport();
    await openFullReport();

    expect(screen.getByText(/Attachment metadata unavailable: Cannot reach the local service/)).toBeTruthy();
    expect(screen.queryByText(/Failed to fetch/)).toBeNull();
  });

  it('keeps 404 and 409 distinguishable in partial warnings', async () => {
    mockApi({
      attachments: () => response({ detail: 'Not found.' }, 404),
      metadata: () => response({ detail: 'Analysis has not been performed yet.' }, 409),
    });
    render(<App />);
    setUuid(UUID_A);
    await loadReport();
    await openFullReport();

    expect(screen.getByText(/Attachment metadata unavailable: No evidence record was found/)).toBeTruthy();
    expect(screen.getByText(/Parsed metadata unavailable: Analysis has not been performed yet/)).toBeTruthy();
    expect(screen.getAllByText('78').length).toBeGreaterThan(0);
  });
});
