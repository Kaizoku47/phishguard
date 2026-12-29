import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import FullReportPage, { InvestigationOverview } from './FullReportPage';
import type { InvestigationBundle, Report } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';
import { ApiError } from '../../api/client';

const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
const UUID_B = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const DIGESTS: Record<string, string> = { [UUID]: 'a'.repeat(64), [UUID_B]: 'b'.repeat(64) };
const HOSTILE = '<script>alert(1)</script>';

function reportFixture(overrides: Partial<Report> = {}): Report {
  return {
    email_id: UUID,
    score: 78,
    risk_band: 'high',
    signals: [],
    missing_evidence: [],
    intelligence: { domains: {}, hashes: {}, missing: [] },
    narrative: 'A supplementary explanation.',
    narrative_status: 'available',
    narrative_reason: null,
    engine_version: '1.0.0',
    created_at: '2026-11-16T10:25:00Z',
    ...overrides,
  };
}

function bundleFixture(overrides: Partial<InvestigationBundle> = {}): InvestigationBundle {
  return {
    report: reportFixture(),
    attachments: { items: [] },
    metadata: {
      subject: 'Project meeting',
      from_address: 'analyst@example.test',
      links: [],
    },
    warnings: [],
    ...overrides,
  };
}

function loaded(bundle: InvestigationBundle): ReportState {
  return { status: 'loaded', uuid: UUID, bundle };
}

function renderPage(state: ReportState, props: Record<string, unknown> = {}) {
  return render(
    <FullReportPage
      reportState={state}
      onBack={vi.fn()}
      onRetry={vi.fn()}
      onCancel={vi.fn()}
      {...props}
    />,
  );
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/integrity')) {
      return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
    }
    const match = url.match(/\/api\/v1\/emails\/([^/]+)$/);
    const id = match?.[1] ?? '';
    return {
      ok: true,
      status: 200,
      json: async () => ({
        id,
        status: 'parsed',
        size_bytes: 856,
        sha256: DIGESTS[id] ?? null,
        received_at: null,
      }),
    };
  }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Phase 4.1 Full Investigation Report page', () => {
  it('renders the report header with wordmark, title, evidence UUID and back control', () => {
    renderPage(loaded(bundleFixture()));

    expect(screen.getByText('PHISHGUARD')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Full Investigation Report' })).toBeTruthy();
    // The id now sits in its own mono reference line rather than a sentence.
    expect(screen.getByText(UUID, { selector: '.report-page-evidence code' })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Back to workspace/ })).toBeTruthy();
  });

  it('renders the investigation overview with complete available data', async () => {
    renderPage(loaded(bundleFixture()));

    expect(screen.getByText('78')).toBeTruthy();
    expect(screen.getByText('/100')).toBeTruthy();
    expect(screen.getAllByText('high risk band').length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getAllByText('parsed').length).toBeGreaterThan(0));
    expect(screen.getAllByText('Project meeting').length).toBeGreaterThan(0);
    expect(screen.getAllByText('analyst@example.test').length).toBeGreaterThan(0);
    expect(screen.getByText('2026-11-16 10:25:00 UTC')).toBeTruthy();
    await waitFor(() => expect(screen.getAllByText('a'.repeat(64)).length).toBeGreaterThan(0));
    expect(screen.getAllByText('A supplementary explanation.').length).toBeGreaterThan(0);
  });

  it('preserves a zero score and does not invent a phishing classification', () => {
    const bundle = bundleFixture({
      report: reportFixture({ score: 0, risk_band: 'low', narrative_status: 'disabled' }),
    });
    renderPage(loaded(bundle));

    expect(screen.getByLabelText('Risk score 0 out of 100')).toBeTruthy();
    expect(screen.getByText('/100')).toBeTruthy();
    expect(screen.getAllByText('low risk band').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/not a phishing verdict/i).length).toBeGreaterThan(0);
    expect(screen.queryByText(/phishing detected/i)).toBeNull();
    expect(screen.queryByText(/^benign$/i)).toBeNull();
  });

  it('handles missing optional metadata and digest gracefully', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/integrity')) {
        return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: null, received_at: null }) };
    }));
    renderPage(loaded(bundleFixture({ metadata: { links: [] } })));

    expect(screen.getAllByText('Not available').length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getAllByText('Digest unavailable for this evidence UUID').length).toBeGreaterThan(0));
  });

  it('keeps the established AI narrative fallback message', () => {
    const bundle = bundleFixture({
      report: reportFixture({ narrative: null, narrative_status: 'unavailable' }),
    });
    renderPage(loaded(bundle));

    expect(
      screen.getAllByText(
        'AI-generated narrative is currently unavailable. The deterministic investigation results are still available.',
      ).length,
    ).toBeTruthy();
    expect(screen.getByText('78')).toBeTruthy();
  });

  it('renders a loading state without a false completed report', () => {
    renderPage({ status: 'loading', uuid: UUID });

    expect(screen.getByText('Retrieving report')).toBeTruthy();
    expect(screen.queryByText('Investigation Overview')).toBeNull();
  });

  it('renders a report retrieval failure without a completed state', () => {
    const error = new ApiError('not-found', 404, 'No evidence record was found for this UUID.');
    renderPage({ status: 'error', uuid: UUID, error });

    expect(screen.getByText('Report unavailable')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
    expect(screen.queryByText('Investigation Overview')).toBeNull();
  });

  it('provides accessible navigation across all nine report sections', () => {
    renderPage(loaded(bundleFixture()));

    const nav = screen.getByRole('navigation', { name: 'Report sections' });
    const links = Array.from(nav.querySelectorAll('a'));
    expect(links).toHaveLength(9);
    expect(links[0].getAttribute('aria-current')).toBe('location');

    fireEvent.click(links[3]);
    expect(links[3].getAttribute('aria-current')).toBe('location');
    expect(links[0].getAttribute('aria-current')).toBeNull();
    expect(links[3].getAttribute('href')).toBe('#report-section-urls');
  });

  it('highlights the nav link for the section nearest the top while scrolling', async () => {
    const { container: root } = renderPage(loaded(bundleFixture()));
    const nav = screen.getByRole('navigation', { name: 'Report sections' });
    const links = Array.from(nav.querySelectorAll('a'));
    const ids = links.map((link) => link.getAttribute('href')!.slice(1));
    const container = root.querySelector('.report-page') as HTMLElement;
    container.getBoundingClientRect = () => ({ top: 0 }) as DOMRect;
    let scrollTop = 0;
    Object.defineProperty(container, 'scrollTop', { get: () => scrollTop, configurable: true });
    Object.defineProperty(container, 'clientHeight', { value: 600, configurable: true });
    Object.defineProperty(container, 'scrollHeight', { value: 3000, configurable: true });
    ids.forEach((id, index) => {
      const el = document.getElementById(id)!;
      el.getBoundingClientRect = () => ({ top: index * 400 - scrollTop }) as DOMRect;
    });

    scrollTop = 900;
    fireEvent.scroll(container);
    await waitFor(() => expect(links[2].getAttribute('aria-current')).toBe('location'));
    expect(links[0].getAttribute('aria-current')).toBeNull();

    scrollTop = 0;
    fireEvent.scroll(container);
    await waitFor(() => expect(links[0].getAttribute('aria-current')).toBe('location'));
  });

  it('renders all nine report sections as implemented', () => {
    const { container } = renderPage(loaded(bundleFixture()));

    expect(container.querySelectorAll('[data-implemented="true"]')).toHaveLength(9);
    expect(container.querySelectorAll('[data-implemented="false"]')).toHaveLength(0);
    expect(screen.queryByText(/Detailed presentation is not yet implemented/)).toBeNull();
    expect(screen.getByRole('heading', { name: 'Email Metadata & Header Analysis' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Final Assessment & Analyst Recommendations' })).toBeTruthy();
  });

  it('renders untrusted metadata as text only', () => {
    const bundle = bundleFixture({
      metadata: { subject: HOSTILE, from_address: HOSTILE, links: [] },
    });
    const { container } = renderPage(loaded(bundle));

    expect(screen.getAllByText(HOSTILE).length).toBeGreaterThan(0);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector(`a[href="${HOSTILE}"]`)).toBeNull();
  });

  it('exposes an accessible label on the zero risk score', () => {
    const overview = render(
      <InvestigationOverview
        bundle={bundleFixture({ report: reportFixture({ score: 0, risk_band: 'low' }) })}
      />,
    );
    expect(screen.getByLabelText('Risk score 0 out of 100')).toBeTruthy();
    expect(overview.container.querySelector('.risk-score')?.textContent).toBe('0');
  });

  function bundleFor(uuid: string): InvestigationBundle {
    return bundleFixture({ report: reportFixture({ email_id: uuid }) });
  }

  function stateFor(uuid: string): ReportState {
    return { status: 'loaded', uuid, bundle: bundleFor(uuid) };
  }

  function pageFor(state: ReportState) {
    return (
      <FullReportPage
        reportState={state}
        onBack={vi.fn()}
        onRetry={vi.fn()}
        onCancel={vi.fn()}
      />
    );
  }

  it('binds digest A to UUID A and digest B to UUID B', async () => {
    const a = render(pageFor(stateFor(UUID)));
    await waitFor(() => expect(screen.getAllByText('a'.repeat(64)).length).toBeGreaterThan(0));
    expect(screen.queryByText('b'.repeat(64))).toBeNull();
    a.unmount();

    render(pageFor(stateFor(UUID_B)));
    await waitFor(() => expect(screen.getAllByText('b'.repeat(64)).length).toBeGreaterThan(0));
    expect(screen.queryByText('a'.repeat(64))).toBeNull();
  });

  it('clears digest A when switching to UUID B and restores A when switching back', async () => {
    const view = render(pageFor(stateFor(UUID)));
    await waitFor(() => expect(screen.getAllByText('a'.repeat(64)).length).toBeGreaterThan(0));

    view.rerender(pageFor(stateFor(UUID_B)));
    await waitFor(() => expect(screen.getAllByText('b'.repeat(64)).length).toBeGreaterThan(0));
    expect(screen.queryByText('a'.repeat(64))).toBeNull();

    view.rerender(pageFor(stateFor(UUID)));
    await waitFor(() => expect(screen.getAllByText('a'.repeat(64)).length).toBeGreaterThan(0));
    expect(screen.queryByText('b'.repeat(64))).toBeNull();
  });

  it('ignores a delayed response for UUID A after switching to UUID B', async () => {
    let resolveA: ((value: unknown) => void) | null = null;
    const delayedA = new Promise((resolve) => { resolveA = resolve; });
    const statusA = { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: 'a'.repeat(64), received_at: null }) };
    const statusB = { ok: true, status: 200, json: async () => ({ id: UUID_B, status: 'parsed', size_bytes: 856, sha256: 'b'.repeat(64), received_at: null }) };
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/integrity')) return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
      if (url.includes(UUID)) return delayedA.then(() => statusA);
      return statusB;
    }));

    const view = render(pageFor(stateFor(UUID)));
    view.rerender(pageFor(stateFor(UUID_B)));
    await waitFor(() => expect(screen.getAllByText('b'.repeat(64)).length).toBeGreaterThan(0));
    await act(async () => { resolveA?.(statusA); });
    await waitFor(() => expect(screen.queryByText('a'.repeat(64))).toBeNull());
    expect(screen.getAllByText('b'.repeat(64)).length).toBeGreaterThan(0);
  });

  it('shows digest without Verified when integrity endpoint fails', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/integrity')) return { ok: false, status: 404, json: async () => ({ detail: 'internal path' }) };
      return { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: 'a'.repeat(64), received_at: null }) };
    }));
    render(pageFor(stateFor(UUID)));

    await waitFor(() => expect(screen.getAllByText('a'.repeat(64)).length).toBeGreaterThan(0));
    expect(screen.getByText('Integrity status unavailable')).toBeTruthy();
    expect(screen.queryByText('Verified')).toBeNull();
    expect(screen.queryByText('internal path')).toBeNull();
  });

  it('does not infer Verified from digest presence when verification failed', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/integrity')) return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: false }) };
      return { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: 'a'.repeat(64), received_at: null }) };
    }));
    render(pageFor(stateFor(UUID)));

    await waitFor(() => expect(screen.getByText('Verification failed')).toBeTruthy());
    expect(screen.getAllByText('a'.repeat(64)).length).toBeGreaterThan(0);
    expect(screen.queryByText('Verified')).toBeNull();
  });

  it('renders the analyst verdict control beside the automated score', () => {
    renderPage(loaded(bundleFixture()));
    const control = screen.getByRole('group', { name: 'Analyst verdict' });
    expect(within(control).getByText('Not set')).toBeTruthy();
    expect(within(control).getByRole('button', { name: 'Malicious' })).toBeTruthy();
    expect(within(control).getByRole('button', { name: 'Safe' })).toBeTruthy();
    expect(within(control).getByRole('button', { name: 'Needs review' })).toBeTruthy();
    expect(within(control).queryByRole('button', { name: 'Clear' })).toBeNull();
    expect(within(control).getByText(/never changes the automated score/)).toBeTruthy();
  });

  it('saves a chosen verdict through PUT and asks the caller to reload', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/verdict')) {
        expect(init?.method).toBe('PUT');
        return {
          ok: true,
          status: 200,
          json: async () => ({ email_id: UUID, analyst_verdict: 'malicious', analyst_verdict_at: '2026-12-15T08:00:00Z' }),
        };
      }
      if (url.includes('/integrity')) {
        return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: 'a'.repeat(64), received_at: null }) };
    });
    vi.stubGlobal('fetch', fetchMock);
    const onVerdictSaved = vi.fn();
    renderPage(loaded(bundleFixture()), { onVerdictSaved });

    fireEvent.click(screen.getByRole('button', { name: 'Malicious' }));
    await waitFor(() => expect(onVerdictSaved).toHaveBeenCalled());

    const call = fetchMock.mock.calls.find((entry) =>
      String(entry[0]).endsWith(`/api/v1/emails/${UUID}/verdict`),
    );
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ verdict: 'malicious' });
  });

  it('shows a stored verdict and clears it with a null verdict', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/verdict')) {
        expect(init?.method).toBe('PUT');
        return {
          ok: true,
          status: 200,
          json: async () => ({ email_id: UUID, analyst_verdict: null, analyst_verdict_at: null }),
        };
      }
      if (url.includes('/integrity')) {
        return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: 'a'.repeat(64), received_at: null }) };
    });
    vi.stubGlobal('fetch', fetchMock);
    const onVerdictSaved = vi.fn();
    const bundle = bundleFixture({ report: reportFixture({ analyst_verdict: 'safe' }) });
    renderPage(loaded(bundle), { onVerdictSaved });

    const control = screen.getByRole('group', { name: 'Analyst verdict' });
    expect(within(control).getByText('Safe', { selector: '.analyst-verdict__current' })).toBeTruthy();
    expect(within(control).getByRole('button', { name: 'Safe' }).getAttribute('aria-pressed')).toBe('true');

    fireEvent.click(within(control).getByRole('button', { name: 'Clear' }));
    await waitFor(() => expect(onVerdictSaved).toHaveBeenCalled());
    const call = fetchMock.mock.calls.find((entry) =>
      String(entry[0]).endsWith(`/api/v1/emails/${UUID}/verdict`),
    );
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ verdict: null });
  });

  it('shows a safe error when saving the verdict fails and does not reload', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/verdict')) {
        return { ok: false, status: 500, json: async () => ({ detail: 'internal stack trace' }) };
      }
      if (url.includes('/integrity')) {
        return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ id: UUID, status: 'parsed', size_bytes: 856, sha256: 'a'.repeat(64), received_at: null }) };
    }));
    const onVerdictSaved = vi.fn();
    renderPage(loaded(bundleFixture()), { onVerdictSaved });

    fireEvent.click(screen.getByRole('button', { name: 'Needs review' }));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBeTruthy());
    expect(screen.getByRole('alert').textContent).not.toContain('stack trace');
    expect(onVerdictSaved).not.toHaveBeenCalled();
  });

  it('requests the digest using the loaded report UUID', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/integrity')) return { ok: true, status: 200, json: async () => ({ evidence_present: true, verified: true }) };
      return { ok: true, status: 200, json: async () => ({ id: UUID_B, status: 'parsed', size_bytes: 856, sha256: 'b'.repeat(64), received_at: null }) };
    });
    vi.stubGlobal('fetch', fetchMock);
    render(pageFor(stateFor(UUID_B)));

    await waitFor(() => expect(screen.getAllByText('b'.repeat(64)).length).toBeGreaterThan(0));
    expect(fetchMock.mock.calls.some((call) => String(call[0]).includes(`/api/v1/emails/${UUID_B}`) && !String(call[0]).includes('/integrity'))).toBe(true);
    expect(fetchMock.mock.calls.some((call) => String(call[0]).includes(UUID) && !String(call[0]).includes(UUID_B))).toBe(false);
  });

});
