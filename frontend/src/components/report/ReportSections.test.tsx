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
import { analystVerdictLabel, intelState, signalStatus } from './report-utils';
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

describe('intelState classification', () => {
  it('treats a zero or missing pulse record as no community data', () => {
    expect(intelState(undefined)).toBe('absent');
    expect(intelState(null)).toBe('absent');
    expect(intelState({ provider: 'otx', reputation: 0, pulse_count: 0 })).toBe('no-data');
    expect(intelState({ provider: 'otx', reputation: null, pulse_count: null })).toBe('no-data');
    expect(intelState({ provider: 'otx' })).toBe('no-data');
  });

  it('treats a pulse or a non-zero reputation as a hit', () => {
    expect(intelState({ provider: 'otx', reputation: -1, pulse_count: 5 })).toBe('hit');
    expect(intelState({ provider: 'otx', reputation: 0, pulse_count: 3 })).toBe('hit');
    expect(intelState({ provider: 'otx', reputation: -2, pulse_count: 0 })).toBe('hit');
  });
});

describe('signalStatus wording', () => {
  it('keeps not-checked, neutral, capped and capped-to-zero failures apart', () => {
    expect(signalStatus({ evaluated: false, contribution: 0, severity: 'none' })).toEqual({
      key: 'not-checked',
      label: 'Not checked — evidence missing',
      points: '0 points — not checked',
    });
    expect(signalStatus({ evaluated: true, contribution: 20, severity: 'high' })).toEqual({
      key: 'counted',
      label: 'Counted in the score',
      points: '20 points',
    });
    expect(signalStatus({ evaluated: true, contribution: -15, severity: 'none' })).toEqual({
      key: 'benign',
      label: 'Checked — benign',
      points: '-15 points',
    });
    // A passing verified auth result: evaluated, zero weight, severity none.
    expect(signalStatus({ evaluated: true, contribution: 0, severity: 'none' })).toEqual({
      key: 'neutral',
      label: 'Checked — neutral',
      points: '0 points',
    });
    // A failed auth method the 30-point cap reduced to zero keeps its severity.
    expect(signalStatus({ evaluated: true, contribution: 0, severity: 'medium' })).toEqual({
      key: 'capped',
      label: 'Checked — cap reached',
      points: '0 points',
    });
  });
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
    // Registration data and mail host facts ARE checked; the note disclaims the rest.
    expect(screen.getByText(/Registration data comes from the registry's RDAP service/)).toBeTruthy();
    expect(screen.getByText('Authentication could not be checked')).toBeTruthy();
  });

  it('shows the registration record and the mail host location as evidence only', () => {
    const bundle = bundleFixture({
      metadata: { from_address: 'billing@mail.example.test' },
      report: reportFixture({
        intelligence: {
          domains: {},
          hashes: {},
          // RDAP is keyed by the registrable domain; the card must find it.
          registrations: {
            'example.test': {
              provider: 'rdap',
              registered_at: '2026-12-10T00:00:00Z',
              age_days: 4,
              registrar: 'Example Registrar',
              registrant: null,
              nameservers: ['ns1.example.test'],
              status: ['client transfer prohibited'],
            },
          },
          geo: {
            'mail.example.test': {
              provider: 'openipdata',
              ip: '93.184.216.34',
              country_name: 'United States',
              country_code: 'US',
              city: 'Mountain View',
              asn: 15169,
              network: 'Google LLC',
            },
          },
          missing: [],
        },
      }),
    });
    render(<SenderDomainSection bundle={bundle} />);

    expect(screen.getByText('Example Registrar')).toBeTruthy();
    // A redacted registrant says so instead of looking like a failed lookup.
    expect(screen.getByText('Not published by the registry')).toBeTruthy();
    expect(screen.getByText('ns1.example.test')).toBeTruthy();
    expect(screen.getByText('United States · US')).toBeTruthy();
    expect(screen.getByText('AS15169')).toBeTruthy();
    expect(screen.getByText(/not the person who sent the message/)).toBeTruthy();
  });

  it('shows the sender DNS answers and keeps a gap apart from a no-record answer', () => {
    const bundle = bundleFixture({
      metadata: { from_address: 'billing@mail.example.test' },
      report: reportFixture({
        intelligence: {
          domains: {},
          hashes: {},
          dns: {
            'mail.example.test': {
              provider: 'dns',
              exists: true,
              mail_exchangers: ['mx1.example.test'],
              reverse_names: null,
            },
          },
          missing: [],
        },
      }),
    });
    render(<SenderDomainSection bundle={bundle} />);

    expect(screen.getByText('mx1.example.test')).toBeTruthy();
    // Not determined is a gap, not a "no record" answer.
    expect(screen.getByText('Not determined')).toBeTruthy();
    expect(screen.queryByText(/No reverse record/)).toBeNull();
  });

  it('reports an empty DNS answer as no record and not as a verdict', () => {
    const bundle = bundleFixture({
      metadata: { from_address: 'billing@example.test' },
      report: reportFixture({
        intelligence: {
          domains: {},
          hashes: {},
          dns: {
            'example.test': {
              provider: 'dns',
              exists: false,
              mail_exchangers: [],
              reverse_names: [],
            },
          },
          missing: [],
        },
      }),
    });
    render(<SenderDomainSection bundle={bundle} />);

    expect(screen.getByText('No — the domain publishes no records')).toBeTruthy();
    expect(screen.getByText('No mail exchanger record — not a verdict')).toBeTruthy();
    expect(screen.getByText('No reverse record — not a verdict')).toBeTruthy();
  });

  it('lists evidence-backed signals in the section they belong to', () => {
    // A URL pulse hit used to be invisible in the URL section while the
    // Findings table listed it, so the two blocks contradicted each other.
    const signals = [
      {
        id: 'url_reputation_hit',
        severity: 'high',
        contribution: 20,
        reason: 'Provider evidence about the link.',
        evaluated: true,
        category: 'url',
      },
      {
        id: 'benign_domain_whitelisted',
        severity: 'none',
        contribution: -20,
        reason: 'Provider lists the sender domain.',
        evaluated: true,
        category: 'benign',
      },
    ];
    const bundle = bundleFixture({
      metadata: {
        from_address: 'security@paypal.com',
        links: [{ url: 'http://bad.test/x', host: 'bad.test' }],
      },
      report: reportFixture({ signals }),
    });

    const urls = render(<UrlAnalysisSection bundle={bundle} />);
    expect(screen.getByText(/Link appears in threat-intelligence pulses/)).toBeTruthy();
    urls.unmount();

    render(<SenderDomainSection bundle={bundle} />);
    expect(screen.getByText(/Sender domain is on the provider whitelist/)).toBeTruthy();
  });

  it('shows a zero-pulse domain record as no community data, not as values', () => {
    const bundle = bundleFixture({
      metadata: { from_address: 'billing@example.test' },
      report: reportFixture({
        intelligence: {
          domains: { 'example.test': { provider: 'otx', reputation: 0, pulse_count: 0 } },
          hashes: {},
          missing: [],
        },
      }),
    });
    render(<SenderDomainSection bundle={bundle} />);

    expect(screen.getByText('No community data')).toBeTruthy();
    expect(screen.getByText('weak evidence')).toBeTruthy();
    expect(screen.queryByText(/reputation 0 · pulses 0/)).toBeNull();
    // The domain block no longer prints raw zeros as a measured value.
    expect(screen.queryByText('Pulse count')).toBeNull();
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
    // A zero record reads as its own state with a weak-evidence note, not as
    // "reputation 0 · pulses 0".
    expect(screen.getByText('No community data')).toBeTruthy();
    expect(screen.getByText('weak evidence')).toBeTruthy();
    expect(screen.queryByText(/reputation 0 · pulses 0/)).toBeNull();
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
    expect(screen.getByText('No community data')).toBeTruthy();
    expect(screen.getByText('weak evidence')).toBeTruthy();
    expect(screen.queryByText(/reputation 0 · pulses 0/)).toBeNull();
    expect(screen.getByText(/Attachment is not the type it claims · medium · 12 points/)).toBeTruthy();
    expect(screen.getByText(/not malware scanning/)).toBeTruthy();
  });

  it('shows both providers in the attachment intelligence cell', () => {
    const sha = 'a'.repeat(64);
    const bundle = bundleFixture({
      attachments: {
        items: [{
          part_index: 1,
          category: 'attachment',
          filename: 'invoice.pdf',
          declared_content_type: 'application/pdf',
          detected_content_type: 'application/pdf',
          size_bytes: 16,
          sha256: sha,
          decode_ok: true,
        }],
      },
      report: reportFixture({
        intelligence: {
          domains: {},
          hashes: { [sha]: { provider: 'otx', reputation: 0, pulse_count: 50 } },
          vt_hashes: {
            [sha]: { provider: 'virustotal', found: true, malicious: 12, engines_total: 71 },
          },
          missing: [],
        },
      }),
    });
    render(<AttachmentAnalysisSection bundle={bundle} />);

    expect(screen.getByText(/pulses 50/)).toBeTruthy();
    expect(screen.getByText('VirusTotal 12 of 71 engines flagged it')).toBeTruthy();
    expect(screen.queryByText(/VirusTotal.*clean/)).toBeNull();
  });

  it('marks a digest with no provider record as unknown, not clean', () => {
    const sha = 'a'.repeat(64);
    const bundle = bundleFixture({
      attachments: {
        items: [{
          part_index: 1,
          category: 'attachment',
          filename: 'notes.txt',
          declared_content_type: 'text/plain',
          detected_content_type: 'text/plain',
          size_bytes: 8,
          sha256: sha,
          decode_ok: true,
        }],
      },
      report: reportFixture({
        intelligence: {
          domains: {},
          hashes: {},
          vt_hashes: { [sha]: { provider: 'virustotal', found: false } },
          missing: [],
        },
      }),
    });
    render(<AttachmentAnalysisSection bundle={bundle} />);

    expect(screen.getByText(/VirusTotal no record of this digest — not a clean verdict/)).toBeTruthy();
  });

  it('lists the digest-hit and risky-name signals as attachment findings', () => {
    const sha = 'a'.repeat(64);
    const bundle = bundleFixture({
      attachments: {
        items: [{
          part_index: 1,
          category: 'attachment',
          filename: 'invoice.pdf.exe',
          declared_content_type: 'application/pdf',
          detected_content_type: 'application/octet-stream',
          size_bytes: 16,
          sha256: sha,
          decode_ok: true,
        }],
      },
      report: reportFixture({
        signals: [
          { id: 'attachment_risky_extension', severity: 'high', contribution: 18, reason: 'Executable name.', evaluated: true },
          { id: 'attachment_hash_reputation_hit', severity: 'high', contribution: 20, reason: 'Digest in pulses.', evaluated: true },
        ],
        intelligence: {
          domains: {},
          hashes: { [sha]: { provider: 'otx', reputation: 0, pulse_count: 4 } },
          missing: [],
        },
      }),
    });
    render(<AttachmentAnalysisSection bundle={bundle} />);

    expect(screen.queryByText(/No attachment-related deterministic signals/)).toBeNull();
    expect(screen.getByText(/Attachment name is executable or double-extensioned · high · 18 points/)).toBeTruthy();
    expect(screen.getByText(/Attachment digest appears in threat-intelligence pulses · high · 20 points/)).toBeTruthy();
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

  it('shows the digest consensus with engine counts and no verdict wording', () => {
    const digest = 'a'.repeat(64);
    const bundle = bundleFixture({
      report: reportFixture({
        intelligence: {
          domains: {},
          hashes: {},
          vt_hashes: {
            [digest]: {
              provider: 'virustotal',
              found: true,
              malicious: 12,
              engines_total: 71,
              first_submission_at: '2025-12-06T00:00:00Z',
              times_submitted: 42,
              suggested_threat_label: 'trojan.invoice',
            },
            ['b'.repeat(64)]: { provider: 'virustotal', found: false },
          },
          missing: [],
        },
      }),
    });
    render(<ThreatIntelligenceSection bundle={bundle} />);

    expect(screen.getByText('Digest consensus (VirusTotal)')).toBeTruthy();
    expect(screen.getByText('12 of 71 engines')).toBeTruthy();
    expect(screen.getByText('2025-12-06')).toBeTruthy();
    expect(screen.getByText('trojan.invoice')).toBeTruthy();
    // "No record" is an answer, not a clean bill of health.
    expect(screen.getByText(/No record of this digest — not a clean verdict/)).toBeTruthy();
    expect(screen.queryByText(/\bsafe\b/)).toBeNull();
  });

  it('omits the consensus table when no digest was looked up', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        intelligence: { domains: {}, hashes: {}, missing: [] },
      }),
    });
    render(<ThreatIntelligenceSection bundle={bundle} />);
    expect(screen.queryByText(/Digest consensus/)).toBeNull();
  });

  it('lists URL indicators and marks a zero record as no community data', () => {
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
    // The zero record gets the shared no-community-data state once, not a bare
    // 0 in each column; the pulse hit still prints its values.
    expect(screen.getAllByText('No community data')).toHaveLength(1);
    expect(screen.getAllByText('weak evidence')).toHaveLength(1);
    expect(screen.queryByText('Zero is not proof of benign status.')).toBeNull();
    expect(screen.getByText('-1')).toBeTruthy();
    expect(screen.getByText('5')).toBeTruthy();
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
    expect(screen.getByText('Not checked — evidence missing')).toBeTruthy();
    expect(screen.getByText('5 points')).toBeTruthy();
    expect(screen.getByText('0 points — not checked')).toBeTruthy();
    expect(screen.queryByText('Not counted')).toBeNull();
    expect(screen.getByText('Date header missing or unreadable')).toBeTruthy();
    expect(screen.queryByText(/phishing detected/i)).toBeNull();
  });

  it('labels neutral, capped and benign findings without calling them counted or missing', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        signals: [
          // Verified auth that passed: checked, neutral, no points.
          { id: 'auth_results_verified', severity: 'none', contribution: 0, reason: 'Auth passed.', evaluated: true, category: 'authentication' },
          // DKIM failed, but the 30-point cap had already been reached.
          { id: 'dkim_fail', severity: 'medium', contribution: 0, reason: 'Cap reached.', evaluated: true, category: 'authentication' },
          { id: 'benign_domain_whitelisted', severity: 'none', contribution: -20, reason: 'Whitelisted.', evaluated: true, category: 'benign' },
        ],
      }),
    });
    render(<DetectionFindingsSection bundle={bundle} />);

    expect(screen.getByText('Checked — neutral')).toBeTruthy();
    expect(screen.getByText('Checked — cap reached')).toBeTruthy();
    expect(screen.getByText('Checked — benign')).toBeTruthy();
    expect(screen.getAllByText('0 points')).toHaveLength(2);
    expect(screen.getByText('-20 points')).toBeTruthy();
    // None of these was unevaluated, so none reads as evidence missing.
    expect(screen.queryByText('Not checked — evidence missing')).toBeNull();
    // Only rows that moved the score get the counted highlight.
    const status = (label: string) => screen.getByText(label).className;
    expect(status('Checked — neutral')).toContain('is-skipped');
    expect(status('Checked — cap reached')).toContain('is-skipped');
    expect(status('Checked — benign')).toContain('is-counted');
    expect(screen.getByText(/Only findings marked as counted change the score/)).toBeTruthy();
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

    expect(screen.getAllByText('0 / 100').length).toBeGreaterThan(0);
    expect(screen.getAllByText('low risk band').length).toBeGreaterThan(0);
    expect(screen.getByText(/Date header missing or unreadable · high · 5 points/)).toBeTruthy();
    expect(screen.getByText(/Verify SPF, DKIM and DMARC at the real receiving mail gateway/)).toBeTruthy();
    expect(screen.getByText(/AI-generated narrative is currently unavailable/)).toBeTruthy();
    expect(screen.queryByText(/definitively phishing/i)).toBeNull();
  });

  it('shows the combined score beside the deterministic score and the AI findings', () => {
    const bundle = bundleFixture({
      report: reportFixture({
        score: 60,
        risk_band: 'high',
        combined_score: 75,
        combined_band: 'high',
        ai_status: 'available',
        ai_score: 15,
        ai_findings: [
          {
            id: 'ai_credential_harvesting',
            base_points: 15,
            points: 8,
            counted: true,
            shared_signals: ['display_name_brand_mismatch'],
            label: 'Credential harvesting intent',
            reason: 'Asks to confirm a password.',
          },
          {
            id: 'ai_urgency_manipulation',
            points: 6,
            counted: true,
            label: 'Urgency manipulation',
            reason: 'Account closes today.',
          },
        ],
      }),
    });
    render(<FinalAssessmentSection bundle={bundle} />);

    expect(screen.getByText('75 / 100')).toBeTruthy();
    expect(screen.getByText('60 / 100')).toBeTruthy();
    expect(
      screen.getByText(
        /Credential harvesting intent · 8 points \(reduced from 15 for shared evidence\) · Asks to confirm a password\./,
      ),
    ).toBeTruthy();
    expect(screen.getByText(/Urgency manipulation · 6 points · Account closes today\./)).toBeTruthy();
    expect(screen.getByText('AI engine added 15 point(s) from its findings.')).toBeTruthy();
  });

  it('names the analyst verdict as a human decision and keeps it apart from the score', () => {
    expect(analystVerdictLabel(null)).toBe('Not set');
    expect(analystVerdictLabel(undefined)).toBe('Not set');
    expect(analystVerdictLabel('malicious')).toBe('Malicious');
    expect(analystVerdictLabel('safe')).toBe('Safe');
    expect(analystVerdictLabel('needs_review')).toBe('Needs review');

    const bundle = bundleFixture({
      report: reportFixture({ score: 45, risk_band: 'medium', analyst_verdict: 'malicious' }),
    });
    render(<FinalAssessmentSection bundle={bundle} />);
    expect(screen.getByText('Malicious (human decision)')).toBeTruthy();
    expect(screen.getByText(/recorded human decision/)).toBeTruthy();
    expect(screen.queryByText(/not a human analyst conclusion/)).toBeNull();
  });

  it('keeps the automated-only note when no analyst verdict is set', () => {
    render(<FinalAssessmentSection bundle={bundleFixture()} />);
    expect(screen.getByText('Not set')).toBeTruthy();
    expect(screen.getByText(/not a human analyst conclusion/)).toBeTruthy();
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
