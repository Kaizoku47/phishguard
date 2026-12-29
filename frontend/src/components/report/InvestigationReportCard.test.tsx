import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import InvestigationReportCard from './InvestigationReportCard';
import { ApiError } from '../../api/client';
import type { InvestigationBundle, Report } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';

const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';

function report(overrides: Partial<Report> = {}): Report {
  return {
    email_id: UUID,
    score: 78,
    risk_band: 'high',
    signals: [{ id: 'punycode_host', severity: 'high', contribution: 15, reason: 'x', evaluated: true }],
    missing_evidence: [],
    intelligence: { domains: {}, hashes: {}, missing: [] },
    narrative: null,
    narrative_status: 'disabled',
    narrative_reason: null,
    engine_version: '1.0.0',
    created_at: '2026-11-30T10:25:00Z',
    ...overrides,
  };
}

function bundle(overrides: Partial<InvestigationBundle> = {}): InvestigationBundle {
  return {
    report: report(),
    attachments: { items: [] },
    metadata: { from_address: 'a@example.test', subject: 'Subject', links: [] },
    warnings: [],
    ...overrides,
  };
}

function renderCard(
  state: ReportState,
  uploadBusy = false,
  source: 'upload' | 'mailbox' = 'upload',
) {
  const onViewFullReport = vi.fn();
  const onVerdictSaved = vi.fn();
  const utils = render(
    <InvestigationReportCard
      reportState={state}
      source={source}
      uploadBusy={uploadBusy}
      onViewFullReport={onViewFullReport}
      onVerdictSaved={onVerdictSaved}
    />,
  );
  return { onViewFullReport, onVerdictSaved, ...utils };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('InvestigationReportCard', () => {
  it('empty state does not invent findings', () => {
    renderCard({ status: 'idle' });
    expect(screen.getByText('No investigation yet')).toBeTruthy();
    expect(screen.queryByText('Risk score')).toBeNull();
    expect(screen.queryByText('View Full Report')).toBeNull();
  });

  it('empty state follows the hosting page instead of always saying upload', () => {
    renderCard({ status: 'idle' }, false, 'mailbox');

    expect(screen.getByText('No investigation yet')).toBeTruthy();
    expect(screen.getByText('Opened from the mailbox inbox')).toBeTruthy();
    expect(
      screen.getByText('Investigate a message from the mailbox inbox to open its report here.'),
    ).toBeTruthy();
    expect(screen.queryByText('Automatically populated after upload')).toBeNull();
    expect(screen.queryByText(/Upload an \.eml file/)).toBeNull();
  });

  it('processing state is shown and cannot be completed from upload alone', () => {
    renderCard({ status: 'loading', uuid: UUID }, true);
    expect(screen.getByText('Investigating')).toBeTruthy();
    expect(screen.queryByText('View Full Report')).toBeNull();
    expect(screen.queryByText('Risk score')).toBeNull();
  });

  it('completed state displays real data and enables View Full Report', () => {
    const { onViewFullReport } = renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({
        report: report({ narrative: 'AI text', narrative_status: 'available' }),
        attachments: { items: [] },
        metadata: {
          from_address: 'sender@example.test',
          subject: 'Untrusted <script>subject</script>',
          links: [
            { url: 'http://a.test', host: 'a.test' },
            { url: 'http://a.test/2', host: 'a.test' },
            { url: 'http://b.test', host: 'b.test' },
          ],
        },
      }),
    });
    expect(screen.getByText('78')).toBeTruthy();
    expect(screen.getByText('high')).toBeTruthy();
    expect(screen.getByText('sender@example.test')).toBeTruthy();
    expect(screen.getByText('Untrusted <script>subject</script>')).toBeTruthy();
    expect(screen.getByText('URLs')).toBeTruthy();
    expect(screen.getByText('3')).toBeTruthy();
    expect(screen.getByText('2')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'View Full Report' }));
    expect(onViewFullReport).toHaveBeenCalled();
  });

  it('missing optional fields are not invented', () => {
    renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({ metadata: { links: [] }, attachments: { items: [] } }),
    });
    expect(screen.getAllByText('Not available').length).toBeGreaterThan(0);
    expect(screen.getAllByText('0').length).toBeGreaterThan(0);
  });

  it('partial report data is distinguished', () => {
    renderCard({ status: 'loaded', uuid: UUID, bundle: bundle({ warnings: ['x unavailable'] }) });
    expect(screen.getByText('Partial')).toBeTruthy();
  });

  it('report retrieval failure preserves evidence and safe message', () => {
    renderCard({
      status: 'error',
      uuid: UUID,
      error: new ApiError('not-analyzed', 409, 'raw must not show'),
    });
    expect(screen.getByText('Email received; investigation unavailable')).toBeTruthy();
    expect(screen.getByText(`Evidence ${UUID}`)).toBeTruthy();
    expect(screen.getByText(/Analysis has not been performed yet/i)).toBeTruthy();
    expect(screen.queryByText('raw must not show')).toBeNull();
  });

  it('does not display raw provider error or hide deterministic findings', () => {
    renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({
        report: report({
          narrative: null,
          narrative_status: 'unavailable',
          narrative_reason: 'provider error',
        }),
      }),
    });
    expect(screen.getAllByText(/AI-generated narrative is currently unavailable/i).length).toBeGreaterThan(0);
    expect(screen.queryByText('provider error')).toBeNull();
    expect(screen.getByText('78')).toBeTruthy();
  });

  it('renders a genuine zero risk score without treating it as missing', () => {
    renderCard({ status: 'loaded', uuid: UUID, bundle: bundle({ report: report({ score: 0, risk_band: 'low' }) }) });
    expect(screen.getByText('0', { selector: 'strong.risk-score' })).toBeTruthy();
    expect(screen.getByText('/ 100')).toBeTruthy();
    expect(screen.getByText('low')).toBeTruthy();
  });

  it('summarises the narrative instead of printing the whole thing', () => {
    const { container } = renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({
        report: report({ narrative: 'AI text', narrative_status: 'available' }),
      }),
    });

    // The full text stays in the DOM (the report page needs it); the card
    // clamps it visually through the .report-summary-text wrapper. jsdom does
    // not load global.css, so the clamp itself is asserted in the browser.
    const wrapper = container.querySelector('.report-summary-text') as HTMLElement;
    expect(wrapper).not.toBeNull();
    expect(wrapper.querySelector('.investigation-summary')?.textContent).toBe('AI text');
  });

  it('offers See more for a long summary and toggles it', () => {
    const long = 'A'.repeat(831);
    renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({ report: report({ narrative: long, narrative_status: 'available' }) }),
    });

    const toggle = screen.getByRole('button', { name: /See more/i });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');

    fireEvent.click(toggle);

    const expanded = screen.getByRole('button', { name: /See less/i });
    expect(expanded.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText(long, { exact: false })).toBeTruthy();
  });

  it('hides the toggle when the summary is already short', () => {
    renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({ report: report({ narrative: 'Short.', narrative_status: 'available' }) }),
    });

    expect(screen.queryByRole('button', { name: /See more/i })).toBeNull();
  });

  it('shortens the UUID so it cannot overflow the card', () => {
    renderCard({ status: 'loaded', uuid: UUID, bundle: bundle() });

    // Full value stays available as a tooltip and on the report page.
    const code = screen.getByTitle(UUID);
    expect(code.textContent).toBe('5f5f3b1a…71c3');
    expect(code.textContent).not.toBe(UUID);
  });

  it('shows the human label only after a report loads', () => {
    renderCard({ status: 'idle' });
    expect(screen.queryByRole('group', { name: 'Your label' })).toBeNull();

    cleanup();
    renderCard({ status: 'loaded', uuid: UUID, bundle: bundle() });
    const group = screen.getByRole('group', { name: 'Your label' });
    expect(within(group).getAllByRole('button')).toHaveLength(2);
    expect(within(group).getByRole('button', { name: 'Phishing' })).toBeTruthy();
    expect(within(group).getByRole('button', { name: 'Safe' })).toBeTruthy();
  });

  it('saves the chosen label on the report card and clears it on a second click', async () => {
    const bodies: unknown[] = [];
    let stored: 'malicious' | 'safe' | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        expect(String(input)).toContain(`/api/v1/emails/${UUID}/verdict`);
        expect(init?.method).toBe('PUT');
        const body = JSON.parse(String(init?.body ?? '{}')) as { verdict: 'malicious' | 'safe' | null };
        bodies.push(body);
        stored = body.verdict;
        return new Response(
          JSON.stringify({ email_id: UUID, analyst_verdict: stored, analyst_verdict_at: null }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }),
    );
    const { container, onVerdictSaved } = renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle(),
    });

    const group = screen.getByRole('group', { name: 'Your label' });
    const phishing = within(group).getByRole('button', { name: 'Phishing' });
    fireEvent.click(phishing);

    await waitFor(() => expect(phishing.getAttribute('aria-pressed')).toBe('true'));
    expect(phishing.className).toContain('report-label__option--malicious');
    expect(phishing.className).toContain('is-selected');
    expect(container.querySelector('.investigation-report-card--phishing')).toBeTruthy();
    expect(onVerdictSaved).toHaveBeenCalledTimes(1);
    expect(bodies[0]).toEqual({ verdict: 'malicious' });

    fireEvent.click(phishing);
    await waitFor(() => expect(phishing.getAttribute('aria-pressed')).toBe('false'));
    expect(container.querySelector('.investigation-report-card--phishing')).toBeNull();
    expect(bodies[1]).toEqual({ verdict: null });
  });

  it('shows the saved safe label with a green card edge', () => {
    const { container } = renderCard({
      status: 'loaded',
      uuid: UUID,
      bundle: bundle({ report: report({ analyst_verdict: 'safe' }) }),
    });

    const safe = screen.getByRole('button', { name: 'Safe' });
    expect(safe.getAttribute('aria-pressed')).toBe('true');
    expect(container.querySelector('.investigation-report-card--safe')).toBeTruthy();
  });

  it('offers no PDF download from the summary card; export lives on the full report', () => {
    renderCard({ status: 'loaded', uuid: UUID, bundle: bundle() });
    // The summary card deliberately carries no download button: PDF export is a
    // full-report action. The old "not implemented" note was removed because the
    // exporter does exist (report_export router, FullReportPage).
    expect(screen.queryByRole('button', { name: /Download PDF/i })).toBeNull();
    expect(screen.queryByText(/PDF download is not implemented/i)).toBeNull();
    expect(screen.getByRole('button', { name: /View Full Report/i })).toBeTruthy();
  });
});
