import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import FullReportPage from './FullReportPage';
import type { InvestigationBundle, Report } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';
import { triggerPdfDownload } from '../../utils/pdf-download';

const UUID_A = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
const UUID_B = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const PDF = new Uint8Array([37, 80, 68, 70, 45, 49, 46, 52]);
const SHA = 'a'.repeat(64);

vi.mock('../../utils/pdf-download', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../utils/pdf-download')>();
  return { ...actual, triggerPdfDownload: vi.fn() };
});

function report(emailId: string): Report {
  return {
    email_id: emailId,
    score: 0,
    risk_band: 'low',
    signals: [],
    missing_evidence: [],
    intelligence: { domains: {}, hashes: {}, missing: [] },
    narrative: null,
    narrative_status: 'unavailable',
    narrative_reason: 'pending',
    engine_version: '1.0.0',
    created_at: '2026-12-02T12:00:00Z',
  };
}

function bundle(emailId: string): InvestigationBundle {
  return {
    report: report(emailId),
    attachments: { items: [] },
    metadata: { links: [] },
    warnings: [],
  };
}

function state(uuid: string): ReportState {
  return { status: 'loaded', uuid, bundle: bundle(uuid) };
}

function pageFor(uuid: string, onBack = vi.fn()) {
  return <FullReportPage reportState={state(uuid)} onBack={onBack} />;
}

function pdfResponse(filenameUuid = UUID_A) {
  return {
    ok: true,
    status: 200,
    headers: new Headers({
      'Content-Type': 'application/pdf',
      'Content-Disposition': `attachment; filename="PHISHGUARD-Investigation-${filenameUuid}.pdf"`,
    }),
    blob: async () => new Blob([PDF], { type: 'application/pdf' }),
  } as Response;
}

function statusResponse(uuid: string) {
  return {
    ok: true,
    status: 200,
    json: async () => ({ id: uuid, status: 'parsed', size_bytes: 856, sha256: SHA, received_at: null }),
  } as Response;
}

function integrityResponse() {
  return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) } as Response;
}

beforeEach(() => {
  vi.mocked(triggerPdfDownload).mockClear();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Phase 5.3 frontend PDF export', () => {
  it('renders an accessible Export PDF button tied to the current UUID', () => {
    vi.stubGlobal('fetch', vi.fn(async () => integrityResponse()));
    render(pageFor(UUID_A));
    const button = screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement;
    expect(button.textContent).toContain('Export PDF');
    expect(button.disabled).toBe(false);
  });

  it('requests the current UUID, prevents duplicate clicks, and triggers a safe download', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/integrity')) return integrityResponse();
      if (url.includes('/report.pdf')) return pdfResponse();
      return statusResponse(UUID_A);
    });
    vi.stubGlobal('fetch', fetchMock);
    render(pageFor(UUID_A));
    const button = screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement;

    fireEvent.click(button);
    fireEvent.click(button);

    await waitFor(() => expect(triggerPdfDownload).toHaveBeenCalledTimes(1));
    expect(triggerPdfDownload).toHaveBeenCalledWith(expect.any(Blob), `PHISHGUARD-Investigation-${UUID_A}.pdf`);
    expect(fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/report.pdf')).length).toBe(1);
    expect(String(fetchMock.mock.calls.find((call) => String(call[0]).endsWith('/report.pdf'))?.[0])).toContain(UUID_A);
    await waitFor(() => expect(screen.getByText('PDF download started.')).toBeTruthy());
    expect((screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('shows loading state and disables the button while pending', async () => {
    let resolvePdf!: (value: Response) => void;
    const pending = new Promise<Response>((resolve) => { resolvePdf = resolve; });
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/integrity')) return integrityResponse();
      if (url.includes('/report.pdf')) return pending;
      return statusResponse(UUID_A);
    }));
    render(pageFor(UUID_A));
    fireEvent.click(screen.getByRole('button', { name: 'Export investigation report as PDF' }));

    await waitFor(() => expect(screen.getAllByText('Generating PDF...').length).toBeGreaterThan(0));
    expect((screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement).disabled).toBe(true);

    await act(async () => { resolvePdf(pdfResponse()); });
    await waitFor(() => expect(screen.queryAllByText('Generating PDF...').length).toBe(0));
  });

  it('shows a safe error, clears loading, and does not leak raw backend detail', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/integrity')) return integrityResponse();
      if (url.includes('/report.pdf')) return { ok: false, status: 500, headers: new Headers(), json: async () => ({ detail: 'SECRET STACK' }) } as Response;
      return statusResponse(UUID_A);
    }));
    render(pageFor(UUID_A));
    fireEvent.click(screen.getByRole('button', { name: 'Export investigation report as PDF' }));

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
    expect(screen.queryByText('SECRET STACK')).toBeNull();
    expect(screen.queryAllByText('Generating PDF...').length).toBe(0);
    expect((screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('does not leak a stale UUID-A download onto UUID B', async () => {
    let resolveA!: (value: Response) => void;
    const pendingA = new Promise<Response>((resolve) => { resolveA = resolve; });
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/integrity')) return integrityResponse();
      if (url.includes(UUID_A) && url.endsWith('/report.pdf')) return pendingA;
      if (url.includes('/report.pdf')) return pdfResponse(UUID_B);
      return statusResponse(url.includes(UUID_B) ? UUID_B : UUID_A);
    }));

    const view = render(pageFor(UUID_A));
    fireEvent.click(screen.getByRole('button', { name: 'Export investigation report as PDF' }));
    await waitFor(() => expect(screen.getAllByText('Generating PDF...').length).toBeGreaterThan(0));

    view.rerender(pageFor(UUID_B));
    await act(async () => { resolveA(pdfResponse(UUID_A)); });

    await waitFor(() => expect(screen.queryAllByText('Generating PDF...').length).toBe(0));
    expect(triggerPdfDownload).not.toHaveBeenCalled();
    expect((screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('is safe on unmount', async () => {
    let resolvePdf!: (value: Response) => void;
    const pending = new Promise<Response>((resolve) => { resolvePdf = resolve; });
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/integrity')) return integrityResponse();
      if (url.includes('/report.pdf')) return pending;
      return statusResponse(UUID_A);
    }));
    const view = render(pageFor(UUID_A));
    fireEvent.click(screen.getByRole('button', { name: 'Export investigation report as PDF' }));
    await waitFor(() => expect(screen.getAllByText('Generating PDF...').length).toBeGreaterThan(0));
    view.unmount();
    await act(async () => { resolvePdf(pdfResponse()); });
    expect(triggerPdfDownload).not.toHaveBeenCalled();
  });



  it('rejects invalid PDF signature without downloading or claiming success', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/integrity')) return integrityResponse();
      if (url.includes('/report.pdf')) {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'Content-Type': 'application/pdf' }),
          // Non-empty but NOT `%PDF-`.
          blob: async () => new Blob([new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])], { type: 'application/pdf' }),
        } as Response;
      }
      return statusResponse(UUID_A);
    }));
    render(pageFor(UUID_A));
    fireEvent.click(screen.getByRole('button', { name: 'Export investigation report as PDF' }));

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
    expect(triggerPdfDownload).not.toHaveBeenCalled();
    expect(screen.queryByText('PDF download started.')).toBeNull();
    expect(screen.queryAllByText('Generating PDF...').length).toBe(0);
    expect((screen.getByRole('button', { name: 'Export investigation report as PDF' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('keeps Back to workspace working', () => {
    vi.stubGlobal('fetch', vi.fn(async () => integrityResponse()));
    const onBack = vi.fn();
    render(pageFor(UUID_A, onBack));
    fireEvent.click(screen.getByRole('button', { name: /Back to workspace/ }));
    expect(onBack).toHaveBeenCalled();
  });
});
