import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AttachmentAnalysisSection,
  DetectionFindingsSection,
  EmailMetadataSection,
  FinalAssessmentSection,
  SenderDomainSection,
  ThreatIntelligenceSection,
  UrlAnalysisSection,
} from './ReportSections';
import EvidenceIntegritySection from './EvidenceIntegritySection';
import type { InvestigationBundle, Report } from '../../api/types';

const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';

function reportFixture(overrides: Partial<Report> = {}): Report {
  return {
    email_id: UUID,
    score: 0,
    risk_band: 'low',
    signals: [],
    missing_evidence: [],
    intelligence: { domains: {}, hashes: {}, missing: [] },
    narrative: null,
    narrative_status: 'unavailable',
    narrative_reason: 'investigation pending',
    engine_version: '1.0.0',
    created_at: '2026-11-16T10:25:00Z',
    ...overrides,
  };
}

function bundleFixture(overrides: Partial<InvestigationBundle> = {}): InvestigationBundle {
  return {
    report: reportFixture(),
    attachments: { items: [] },
    metadata: {},
    warnings: [],
    ...overrides,
  };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Phase 4.2 detailed report sections', () => {
  it('renders extracted metadata and raw headers without authentication verdicts', () => {
    const bundle = bundleFixture({
      metadata: {
        subject: 'Board meeting',
        from_address: 'ceo@example.test',
        from_display_name: 'CEO',
        to_addresses: ['staff@example.test'],
        cc_addresses: ['audit@example.test'],
        reply_to_addresses: ['reply@other.test'],
        message_id: '<abc@example.test>',
        date_header: 'Mon, 16 Nov 2026 10:25:00 +0000',
        date_parsed: '2026-11-16T10:25:00Z',
        body_charset: 'utf-8',
        multipart: true,
        part_count: 3,
        max_depth: 2,
        headers: {
          'return-path': ['<bounce@example.test>'],
          received: ['from mail.example.test by mx.example.test'],
          'authentication-results': ['spf=pass'],
        },
      },
    });
    render(<EmailMetadataSection bundle={bundle} />);

    expect(screen.getByText('Board meeting')).toBeTruthy();
    expect(screen.getByText('ceo@example.test')).toBeTruthy();
    expect(screen.getByText('staff@example.test')).toBeTruthy();
    expect(screen.getByText('reply@other.test')).toBeTruthy();
    expect(screen.getAllByText('<bounce@example.test>').length).toBeGreaterThan(0);
    expect(screen.getAllByText('from mail.example.test by mx.example.test').length).toBeGreaterThan(0);
    expect(screen.getAllByText('spf=pass').length).toBeGreaterThan(0);
    expect(screen.getByText(/could not be checked here/)).toBeTruthy();
    expect(screen.getByText(/A missing result is not a pass/)).toBeTruthy();
    expect(screen.queryByText(/SPF passed/)).toBeNull();
  });

  it('shows unavailable metadata explicitly', () => {
    render(<EmailMetadataSection bundle={bundleFixture()} />);
    expect(screen.getAllByText('Not available').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Header not present').length).toBe(2);
    expect(screen.getByText(/No Received header was returned/)).toBeTruthy();
  });

  it('derives sender domain and shows auth as not verified', () => {
    const bundle = bundleFixture({
      metadata: { from_address: 'User@Example.TEST', from_display_name: 'User' },
      report: reportFixture({
        missing_evidence: [{ target: 'auth:spf_dkim_dmarc', reason: 'Unverifiable.' }],
      }),
    });
    render(<SenderDomainSection bundle={bundle} />);

    expect(screen.getByText('example.test')).toBeTruthy();
    expect(screen.getByText(/Not confirmed — written by the sender, so it cannot be checked/)).toBeTruthy();
    // RDAP domain age IS checked; the note only disclaims the rest.
    expect(screen.getByText(/Domain registration age is checked through RDAP/)).toBeTruthy();
    expect(screen.getByText('Authentication could not be checked')).toBeTruthy();
  });

  it('shows URL text, defanged display, host reputation and no anchors', () => {
    const long = `https://sub.example.test/${'a'.repeat(180)}/login`;
    const bundle = bundleFixture({
      metadata: {
        links: [
          { url: long, host: 'sub.example.test' },
          { url: 'http://unknown.test/x', host: 'unknown.test' },
          { url: 'http://unrecorded.test/y', host: 'unrecorded.test' },
        ],
      },
      report: reportFixture({
        intelligence: {
          domains: { 'sub.example.test': { provider: 'otx', reputation: 0, pulse_count: 0 } },
          urls: { 'http://unknown.test/x': { provider: 'otx', reputation: -1, pulse_count: 5 } },
          hashes: {},
          missing: [],
        },
      }),
    });
    const { container } = render(<UrlAnalysisSection bundle={bundle} />);

    expect(screen.getAllByText(long).length).toBeGreaterThan(0);
    expect(screen.getByText(new RegExp(`hxxps://sub\\[\\.]example\\[\\.]test`))).toBeTruthy();
    expect(screen.getByText(/reputation 0 · pulses 0/)).toBeTruthy();
    // A pulse hit on the link itself is shown next to the link.
    expect(screen.getByText(/reputation -1 · pulses 5/)).toBeTruthy();
    expect(screen.getByText('No matching record')).toBeTruthy();
    expect(screen.getByText(/Checked against OTX, no record found. The link was never visited./)).toBeTruthy();
    expect(container.querySelector('a[href]')).toBeNull();
    expect(screen.getByText(/never fetched, resolved or visited/i)).toBeTruthy();
  });

  it('shows attachment metadata, digest lookup and no malware verdict', () => {
    const sha = 'b'.repeat(64);
    const bundle = bundleFixture({
      attachments: {
        items: [{
          part_index: 2,
          category: 'attachment',
          filename: 'invoice.ZIP',
          declared_content_type: 'application/pdf',
          detected_content_type: 'application/zip',
          content_disposition: 'attachment',
          content_transfer_encoding: 'base64',
          size_bytes: 2048,
          sha256: sha,
          decode_ok: true,
        }],
      },
      report: reportFixture({
        signals: [{ id: 'attachment_type_mismatch', severity: 'medium', contribution: 12, reason: 'Types differ.', evaluated: true }],
        intelligence: {
          domains: {},
          hashes: { [sha]: { provider: 'otx', reputation: 0, pulse_count: 0 } },
          missing: [],
        },
      }),
    });
    render(<AttachmentAnalysisSection bundle={bundle} />);

    expect(screen.getByText('invoice.ZIP')).toBeTruthy();
    expect(screen.getByText('.zip')).toBeTruthy();
    expect(screen.getByText('application/pdf')).toBeTruthy();
    expect(screen.getByText('application/zip')).toBeTruthy();
    expect(screen.getByText('2.0 KB')).toBeTruthy();
    expect(screen.getByText(sha)).toBeTruthy();
    expect(screen.getByText(/reputation 0 · pulses 0/)).toBeTruthy();
    expect(screen.getByText(/Attachment is not the type it claims · medium · 12 points/)).toBeTruthy();
    expect(screen.getByText(/not malware scanning/)).toBeTruthy();
  });

  it('marks undecodable attachment digest unavailable', () => {
    const bundle = bundleFixture({
      attachments: {
        items: [{
          part_index: 1,
          category: 'attachment',
          filename: 'broken.eml',
          decode_ok: false,
        }],
      },
    });
    render(<AttachmentAnalysisSection bundle={bundle} />);
    expect(screen.getByText(/Digest unavailable — decoding failed/)).toBeTruthy();
  });

  it('keeps provider unavailable, provider error, not checked and no result distinct', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        intelligence: {
          domains: {
            'up.test': { provider: 'otx', reputation: 0, pulse_count: 0 },
          },
          hashes: {},
          missing: [
            { target: 'otx:hashes:aaa', reason: 'api_key_not_configured' },
            { target: 'otx:domains:bbb', reason: 'malformed_response' },
            { target: 'otx:domains:ccc', reason: 'lookup_limit_reached' },
          ],
        },
      }),
    });
    render(<ThreatIntelligenceSection bundle={bundle} />);

    // Each outcome reads differently, and the raw code stays visible for audit.
    expect(screen.getByText('Intelligence key not set')).toBeTruthy();
    expect(screen.getByText('Provider reply unreadable')).toBeTruthy();
    expect(screen.getByText('Skipped — per-message limit')).toBeTruthy();
    expect(screen.getByText('api_key_not_configured')).toBeTruthy();
    expect(screen.getByText('malformed_response')).toBeTruthy();
    expect(screen.getByText('lookup_limit_reached')).toBeTruthy();
    // The domain table has a row; URL and hash are empty and say so.
    expect(screen.getAllByText(/No results were returned. This does not mean the indicator is benign./)).toHaveLength(2);
    expect(screen.getByText(/Zero pulses or null values are not proof of benign status/)).toBeTruthy();
  });

  it('lists URL indicators and marks a zero value as not a clean result', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        intelligence: {
          domains: { 'up.test': { provider: 'otx', reputation: 0, pulse_count: 0 } },
          urls: { 'http://hit.test/x': { provider: 'otx', reputation: -1, pulse_count: 5 } },
          hashes: {},
          missing: [],
        },
      }),
    });
    render(<ThreatIntelligenceSection bundle={bundle} />);

    // URL lookups reach the section at all — they were collected and scored,
    // but no table listed them.
    expect(screen.getByText('URL indicators')).toBeTruthy();
    expect(screen.getByText('http://hit.test/x')).toBeTruthy();
    // A bare 0 reads like a measurement; each zero carries its own caveat.
    expect(screen.getAllByText('Zero is not proof of benign status.')).toHaveLength(2);
  });

  it('preserves evaluated and unevaluated findings without inventing verdicts', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        score: 5,
        risk_band: 'low',
        signals: [
          { id: 'missing_date', severity: 'high', contribution: 5, reason: 'Date missing.', evaluated: true },
          { id: 'auth_results_unverifiable', severity: 'none', contribution: 0, reason: 'Untrusted.', evaluated: false },
        ],
      }),
    });
    render(<DetectionFindingsSection bundle={bundle} />);

    expect(screen.getByText('Counted in the score')).toBeTruthy();
    expect(screen.getByText('Not counted')).toBeTruthy();
    expect(screen.getByText('5 points')).toBeTruthy();
    expect(screen.getByText('0 points — not counted')).toBeTruthy();
    expect(screen.getByText('Date header missing or unreadable')).toBeTruthy();
    expect(screen.queryByText(/phishing detected/i)).toBeNull();
  });

  it('filters findings by category chips', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        signals: [
          { id: 'reply_to_mismatch', severity: 'high', contribution: 20, reason: 'Different domain.', evaluated: true, category: 'sender' },
          { id: 'url_shortener', severity: 'medium', contribution: 12, reason: 'Shortener.', evaluated: true, category: 'url' },
        ],
      }),
    });
    render(<DetectionFindingsSection bundle={bundle} />);

    expect(screen.getByRole('button', { name: 'All' }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByText('Replies would go to a different domain')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'url' }));
    expect(screen.getByRole('button', { name: 'url' }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByText(/url_shortener/)).toBeTruthy();
    expect(screen.queryByText('Different domain.')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    expect(screen.getByText('Different domain.')).toBeTruthy();
    expect(screen.getByText(/url_shortener/)).toBeTruthy();
  });

  it('renders findings without a category under All with no chip row', () => {
    // An old stored payload: the five original keys, no category key at all.
    const bundle = bundleFixture({
      report: reportFixture({
        signals: [
          { id: 'dmarc_fail', severity: 'high', contribution: 25, reason: 'DMARC failed.', evaluated: true },
          { id: 'missing_date', severity: 'high', contribution: 5, reason: 'Date missing.', evaluated: true },
        ],
      }),
    });
    render(<DetectionFindingsSection bundle={bundle} />);

    expect(screen.queryByRole('group', { name: /Filter findings by category/i })).toBeNull();
    expect(screen.getByText('DMARC failed.')).toBeTruthy();
    expect(screen.getByText('Date header missing or unreadable')).toBeTruthy();
  });

  it('builds final assessment from persisted results with the narrative fallback', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        score: 0,
        risk_band: 'low',
        signals: [{ id: 'missing_date', severity: 'high', contribution: 5, reason: 'Date missing.', evaluated: true }],
        missing_evidence: [{ target: 'auth:spf_dkim_dmarc', reason: 'Unverifiable.' }],
      }),
      metadata: { links: [{ url: 'http://example.test', host: 'example.test' }] },
      attachments: { items: [{ part_index: 1, category: 'attachment', decode_ok: true }] },
    });
    render(<FinalAssessmentSection bundle={bundle} />);

    expect(screen.getByText('0 / 100')).toBeTruthy();
    expect(screen.getByText('low risk band')).toBeTruthy();
    expect(screen.getByText(/Date header missing or unreadable · high · 5 points/)).toBeTruthy();
    expect(screen.getByText(/Verify SPF, DKIM and DMARC at the real receiving mail gateway/)).toBeTruthy();
    expect(screen.getByText(/AI-generated narrative is currently unavailable/)).toBeTruthy();
    expect(screen.queryByText(/definitively phishing/i)).toBeNull();
  });

  it('renders integrity verified status from the existing endpoint', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ evidence_present: true, verified: true }),
    })));
    render(<EvidenceIntegritySection uuid={UUID} sha256={'c'.repeat(64)} />);

    await waitFor(() => expect(screen.getByText('Verified')).toBeTruthy());
    expect(screen.getByText('c'.repeat(64))).toBeTruthy();
    expect(screen.getByText(/does not prove the email is authentic or harmless/)).toBeTruthy();
  });

  it('renders verification failure distinctly', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ evidence_present: true, verified: false }),
    })));
    render(<EvidenceIntegritySection uuid={UUID} />);
    await waitFor(() => expect(screen.getByText('Verification failed')).toBeTruthy());
  });

  it('renders not verified and unavailable evidence distinctly', async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ evidence_present: true, verified: null }),
    }));
    vi.stubGlobal('fetch', fetchMock);
    const { rerender } = render(<EvidenceIntegritySection uuid={UUID} />);
    await waitFor(() => expect(screen.getByText('Not verified')).toBeTruthy());

    fetchMock.mockImplementationOnce(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ evidence_present: false, verified: null }),
    }));
    rerender(<EvidenceIntegritySection uuid={`${UUID}-2`} />);
    await waitFor(() => expect(screen.getByText(/evidence file not present/)).toBeTruthy());
  });

  it('shows a safe error when integrity retrieval fails', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 404, json: async () => ({ detail: 'secret path' }) })));
    render(<EvidenceIntegritySection uuid={UUID} />);
    await waitFor(() => expect(screen.getByText('Integrity status unavailable')).toBeTruthy());
    expect(screen.queryByText('secret path')).toBeNull();
  });
});
