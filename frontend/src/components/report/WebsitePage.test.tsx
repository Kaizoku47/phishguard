import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import WebsitePage from './WebsitePage';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const SCAN_ID = '2be4ac10-85bd-447b-8ef2-c8f7f1a3ad03';
const URL = 'https://paypa1.com/account/login';
const DEFANGED = 'hxxps://paypa1[.]com/account/login';

function report(analystVerdict: string | null = null) {
  return {
    website_id: SCAN_ID,
    url: URL,
    host: 'paypa1.com',
    scheme: 'https',
    status: 'complete',
    received_at: '2026-12-26T10:00:00Z',
    analyst_verdict: analystVerdict,
    analyst_verdict_at: null,
    score: 33,
    risk_band: 'medium',
    combined_score: 33,
    combined_band: 'medium',
    combined_override: null,
    coverage: 'deterministic_only',
    ai_status: 'disabled',
    ai_reason: null,
    ai_score: null,
    ai_findings: [],
    ai_policy_version: '1.0.0',
    ai_engine_version: '1.0.0',
    narrative: 'The URL copies PayPal and the page asks for a password.',
    narrative_status: 'available',
    narrative_reason: null,
    narrative_reason_text: null,
    signals: [
      {
        id: 'lookalike_domain',
        severity: 'high',
        contribution: 18,
        reason: 'The address borrows a brand it does not belong to.',
        evaluated: true,
        category: 'domain',
      },
    ],
    missing_evidence: [],
    intelligence: {
      domains: {},
      urls: {},
      vt_urls: {},
      registrations: {},
      dns: {},
      missing: [],
    },
    page_evidence: {
      fetched: true,
      final_url: URL,
      status_code: 200,
      content_type: 'text/html',
      title: 'PayPal Login',
      text_excerpt: 'Sign in to confirm your account',
      form_count: 1,
      form_actions: [],
      script_form_destinations: ['https://collector.evil.test/post'],
      script_submit_urls: ['https://collector.evil.test/api'],
      has_password_field: true,
      meta_refresh: false,
      script_count: 1,
      redirect_count: 2,
      hidden_field_count: 3,
      has_password_get_form: true,
      external_script_count: 4,
      iframe_count: 2,
      tls_issuer: 'Test CA',
      tls_cert_age_days: 5,
      tls_hostname_mismatch: false,
      error: null,
      visual_analysis: {
        engine: 'pillow+tesseract',
        status: 'evaluated',
        enabled: true,
        ocr_available: true,
        counts: { evaluated: 1, selected: 1, ocr_unavailable: 0 },
        images: [
          {
            image_reference: 'image_001',
            source: 'img',
            url: '',
            embedded: true,
            status: 'evaluated',
            actual_format: 'PNG',
            width: 720,
            height: 260,
            ocr_status: 'evaluated',
            ocr_text: 'PayPal enter your password',
            ocr_confidence: 0.95,
            ocr_categories: ['credential_request'],
            brands: [
              {
                name: 'paypal',
                display_name: 'PayPal',
                official_domain: 'paypal.com',
                source: 'ocr_text',
                domain_match: false,
              },
            ],
            visual_similarity: {},
            layout: {
              background_color: '#ffffff',
              theme: 'light',
              whitespace_ratio: 0.82,
              content_bands: 2,
              horizontal_dividers: 1,
              vertical_dividers: 0,
            },
            typography: {
              line_count: 2,
              alignment: 'center',
              heading_line_count: 1,
            },
            interface_appearance: {
              theme: 'light',
              background_color: '#ffffff',
              indicators: ['centered_text', 'heading_text'],
            },
          },
        ],
      },
    },
    engine_version: '1.0.0',
    created_at: '2026-12-26T10:00:00Z',
  };
}

const LIST_ITEM = {
  id: SCAN_ID,
  url: URL,
  host: 'paypa1.com',
  scheme: 'https',
  received_at: '2026-12-26T10:00:00Z',
  status: 'complete',
  failure_reason: null,
  score: 33,
  risk_band: 'medium',
  combined_score: 33,
  combined_band: 'medium',
  ai_status: 'disabled',
  analyst_verdict: null,
};

describe('WebsitePage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('submits a URL, shows defanged report text and saves a label', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const target = String(input);
      const method = init?.method ?? 'GET';
      if (target.endsWith('/api/v1/settings')) {
        return Promise.resolve(
          jsonResponse({
            keys: {
              otx: { configured: false, masked: null },
              vt: { configured: false, masked: null },
            },
            ai_providers: [],
          }),
        );
      }
      if (target.endsWith('/api/v1/websites') && method === 'POST') {
        return Promise.resolve(
          jsonResponse(
            { id: SCAN_ID, status: 'complete', url: URL, score: 33, risk_band: 'medium' },
            201,
          ),
        );
      }
      if (target.includes('/api/v1/websites?') && method === 'GET') {
        return Promise.resolve(
          jsonResponse({ items: [LIST_ITEM], total: 1, limit: 25, offset: 0 }),
        );
      }
      if (target.endsWith(`/api/v1/websites/${SCAN_ID}/report`)) {
        return Promise.resolve(jsonResponse(report()));
      }
      if (target.endsWith(`/api/v1/websites/${SCAN_ID}/verdict`) && method === 'PUT') {
        return Promise.resolve(
          jsonResponse({
            website_id: SCAN_ID,
            analyst_verdict: 'malicious',
            analyst_verdict_at: '2026-12-26T10:05:00Z',
          }),
        );
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<WebsitePage />);

    expect(
      await screen.findByRole('button', { name: `Open report for ${DEFANGED}` }),
    ).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Website URL'), { target: { value: URL } });
    fireEvent.click(screen.getByRole('button', { name: 'Scan website' }));

    expect(await screen.findByRole('heading', { name: 'Website Report' })).toBeTruthy();
    expect(
      screen.getByText('The URL copies PayPal and the page asks for a password.'),
    ).toBeTruthy();
    // The model picker sits under the website scan card.
    expect(screen.getByRole('heading', { name: 'AI model' })).toBeTruthy();
    // The URL is text only: defanged on screen and never a clickable link.
    expect(screen.queryAllByRole('link')).toHaveLength(0);
    expect(screen.getAllByText(DEFANGED).length).toBeGreaterThan(0);
    expect(screen.queryByText(URL)).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Phishing' }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Phishing' }).getAttribute('aria-pressed')).toBe(
        'true',
      ),
    );
    expect(screen.getByText(/Never changes the score|Click the active label/)).toBeTruthy();
  });

  it('shows the plain backend message for an invalid URL', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const target = String(input);
      const method = init?.method ?? 'GET';
      if (target.endsWith('/api/v1/settings')) {
        return Promise.resolve(
          jsonResponse({
            keys: {
              otx: { configured: false, masked: null },
              vt: { configured: false, masked: null },
            },
            ai_providers: [],
          }),
        );
      }
      if (target.includes('/api/v1/websites?')) {
        return Promise.resolve(
          jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }),
        );
      }
      if (target.endsWith('/api/v1/websites') && method === 'POST') {
        return Promise.resolve(
          jsonResponse({ detail: 'Only http and https URLs are accepted.' }, 422),
        );
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<WebsitePage />);

    fireEvent.change(screen.getByLabelText('Website URL'), {
      target: { value: 'ftp://example.com/file' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Scan website' }));

    expect(await screen.findByText('Only http and https URLs are accepted.')).toBeTruthy();
  });

  it('opens the full website report and exports it as a PDF', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const target = String(input);
      if (target.endsWith('/api/v1/settings')) {
        return Promise.resolve(
          jsonResponse({
            keys: {
              otx: { configured: false, masked: null },
              vt: { configured: false, masked: null },
            },
            ai_providers: [],
          }),
        );
      }
      if (target.includes('/api/v1/websites?')) {
        return Promise.resolve(
          jsonResponse({ items: [LIST_ITEM], total: 1, limit: 25, offset: 0 }),
        );
      }
      if (target.endsWith(`/api/v1/websites/${SCAN_ID}/report`)) {
        return Promise.resolve(jsonResponse(report()));
      }
      if (target.endsWith(`/api/v1/websites/${SCAN_ID}/report.pdf`)) {
        const bytes = new Uint8Array([37, 80, 68, 70, 45, 49, 46, 55]);
        return Promise.resolve(
          {
            ok: true,
            status: 200,
            headers: new Headers({
              'Content-Type': 'application/pdf',
              'Content-Disposition': `attachment; filename="PHISHGUARD-Website-${SCAN_ID}.pdf"`,
            }),
            blob: async () => new Blob([bytes], { type: 'application/pdf' }),
          } as Response,
        );
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal('fetch', fetchMock);
    const createObjectURL = vi.fn(() => 'blob:website-pdf');
    vi.stubGlobal('URL', { ...globalThis.URL, createObjectURL, revokeObjectURL: vi.fn() });
    render(<WebsitePage />);

    fireEvent.click(
      await screen.findByRole('button', { name: `Open report for ${DEFANGED}` }),
    );
    fireEvent.click(await screen.findByRole('button', { name: 'View Full Report' }));

    expect(await screen.findByRole('dialog', { name: 'Website report' })).toBeTruthy();
    // The layout matches the email full report: header, section nav and cards.
    expect(screen.getByRole('navigation', { name: 'Report sections' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Website Overview' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'URL & Page Evidence' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Threat Intelligence' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'AI Findings' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Detection Findings' })).toBeTruthy();
    expect(
      screen.getByRole('heading', { name: 'Final Assessment & Analyst Recommendations' }),
    ).toBeTruthy();
    expect(screen.getAllByText(/The URL copies PayPal/).length).toBeGreaterThan(1);
    expect(screen.getByText('Redirect count')).toBeTruthy();
    expect(screen.getByText('TLS issuer')).toBeTruthy();
    expect(screen.getByText('Test CA')).toBeTruthy();
    expect(screen.getByText('Password form uses GET')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Image intelligence' })).toBeTruthy();
    expect(screen.getByText(/OCR text \(untrusted\): PayPal enter your password/)).toBeTruthy();
    expect(screen.getByText(/official domain: paypal\.com/)).toBeTruthy();
    expect(screen.getByText(/Typography: center, 2 OCR line\(s\), 1 heading line\(s\)/)).toBeTruthy();
    expect(screen.getByText(/Pixel layout: light background #ffffff, 2 band\(s\)/)).toBeTruthy();
    expect(screen.getByText(/Interface observations: centered_text, heading_text/)).toBeTruthy();
    expect(screen.getByText('Script form destinations (not tested)')).toBeTruthy();
    expect(screen.getByText('Script submit URLs (not tested)')).toBeTruthy();
    expect(screen.getAllByText(/collector\[\.\]evil/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: 'Export website report as PDF' }));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled());
    expect(screen.getByRole('dialog', { name: 'Website report' })).toBeTruthy();
  });

  it('clamps a long page text excerpt and lets the operator expand it', async () => {
    const longText = 'Home Release Index GOG Games Repack '.repeat(30);
    const longReport = {
      ...report(),
      page_evidence: {
        ...report().page_evidence,
        text_excerpt: longText,
        visual_analysis: null,
      },
    };
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const target = String(input);
      if (target.endsWith('/api/v1/settings')) {
        return Promise.resolve(
          jsonResponse({
            keys: {
              otx: { configured: false, masked: null },
              vt: { configured: false, masked: null },
            },
            ai_providers: [],
          }),
        );
      }
      if (target.includes('/api/v1/websites?')) {
        return Promise.resolve(
          jsonResponse({ items: [LIST_ITEM], total: 1, limit: 25, offset: 0 }),
        );
      }
      if (target.endsWith(`/api/v1/websites/${SCAN_ID}/report`)) {
        return Promise.resolve(jsonResponse(longReport));
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<WebsitePage />);

    fireEvent.click(
      await screen.findByRole('button', { name: `Open report for ${DEFANGED}` }),
    );
    fireEvent.click(await screen.findByRole('button', { name: 'View Full Report' }));

    const seeMore = await screen.findByRole('button', { name: 'See more' });
    const box = document.getElementById('website-page-excerpt');
    const excerptText = () => box?.querySelector('.page-excerpt__text')?.textContent ?? '';
    // The toggle sits inside the excerpt box.
    expect(box?.contains(seeMore)).toBe(true);
    expect(excerptText().length).toBeLessThan(longText.length);
    fireEvent.click(seeMore);
    expect(screen.getByRole('button', { name: 'See less' })).toBeTruthy();
    expect(excerptText().length).toBe(longText.length);
  });
});
