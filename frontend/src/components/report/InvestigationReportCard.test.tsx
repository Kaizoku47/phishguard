import { cleanup, fireEvent, render, screen } from '@testing-library/react';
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

function renderCard(state: ReportState, uploadBusy = false) {
  const onViewFullReport = vi.fn();
  const utils = render(
    <InvestigationReportCard
      reportState={state}
      uploadBusy={uploadBusy}
      onViewFullReport={onViewFullReport}
    />,
  );
  return { onViewFullReport, ...utils };
}

afterEach(() => cleanup());

describe('InvestigationReportCard', () => {
  it('empty state does not invent findings', () => {
    renderCard({ status: 'idle' });
    expect(screen.getByText('No investigation yet')).toBeTruthy();
    expect(screen.queryByText('Risk score')).toBeNull();
    expect(screen.queryByText('View Full Report')).toBeNull();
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
