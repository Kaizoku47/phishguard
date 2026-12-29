import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from './App';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const EMPTY_LIST = { items: [], total: 0, limit: 25, offset: 0 };
const EMPTY_WEBSITE_LIST = { items: [], total: 0, limit: 25, offset: 0 };
const DISCONNECTED = {
  enabled: false,
  connected: false,
  host: null,
  port: null,
  user: null,
  folder: null,
  authserv_ids: null,
  poll_seconds: 60,
};

describe('Investigate navigation', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
    vi.mocked(fetch).mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/mailbox/status')) return Promise.resolve(jsonResponse(DISCONNECTED));
      if (url.includes('/api/v1/emails')) return Promise.resolve(jsonResponse(EMPTY_LIST));
      if (url.includes('/api/v1/websites')) {
        return Promise.resolve(jsonResponse(EMPTY_WEBSITE_LIST));
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    window.location.hash = '';
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('starts collapsed on a first visit, then expands and collapses on click', () => {
    render(<App />);
    const parent = screen.getByRole('button', { name: /Investigate/i });

    expect(parent.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByRole('button', { name: /Connect email/i })).toBeNull();

    fireEvent.click(parent);

    expect(parent.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByRole('button', { name: /Upload \.eml/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Connect email/i })).toBeTruthy();

    fireEvent.click(parent);

    expect(parent.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByRole('button', { name: /Connect email/i })).toBeNull();
  });

  it('opens the landing page first', () => {
    render(<App />);

    expect(screen.getByRole('heading', { name: /Begin with/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Upload an \.eml file/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Connect an email account/i })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: /Evidence workspace/i })).toBeNull();
  });

  it('reaches the upload page from the landing card', () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Upload an \.eml file/i }));

    expect(screen.getByRole('heading', { name: /Evidence workspace/i })).toBeTruthy();
    expect(window.location.hash).toBe('#/upload');
  });

  it('does not show a Report item in the sidebar', () => {
    render(<App />);

    const nav = screen.getByRole('complementary', { name: 'Primary navigation' });
    expect(within(nav).queryByRole('button', { name: /^Report$/ })).toBeNull();
  });

  it('goes to the home page from the PHISHGUARD logo', () => {
    window.location.hash = '#/mailbox';
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'PHISHGUARD home' }));

    expect(window.location.hash).toBe('#/');
    expect(screen.getByRole('heading', { name: /Begin with/i })).toBeTruthy();
  });

  it('opens the settings page from the sidebar and marks it active', async () => {
    vi.mocked(fetch).mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/settings')) {
        return Promise.resolve(
          jsonResponse({
            keys: {
              otx: { configured: false, masked: null },
              vt: { configured: false, masked: null },
            },
            ai_providers: [
              {
                id: 'default',
                name: 'NVIDIA NIM',
                base_url: 'https://integrate.api.nvidia.com/v1',
                api_mode: 'auto',
                resolved_api_mode: 'openai',
                context_tokens: null,
                model: 'nvidia/nemotron-3-ultra-550b-a55b',
                needs_api_key: true,
                key: { configured: false, masked: null },
                configured: false,
                saved: false,
              },
            ],
          }),
        );
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    render(<App />);

    const settings = screen.getByRole('button', { name: /Settings/i });
    fireEvent.click(settings);

    expect(window.location.hash).toBe('#/settings');
    expect(await screen.findByRole('heading', { name: /Connect provider keys/i })).toBeTruthy();
    expect(settings.getAttribute('aria-current')).toBe('page');
    expect(settings.className).toContain('active');
  });

  it('switches to the mailbox page and back', () => {
    // Deep-linking a child route must expand the Investigate group so the
    // active child is visible; the group starts collapsed on a first visit.
    window.location.hash = '#/mailbox';
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Connect email/i }));
    expect(screen.getByRole('heading', { name: /Mailbox connection/i })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: /Evidence workspace/i })).toBeNull();
    expect(window.location.hash).toBe('#/mailbox');

    fireEvent.click(screen.getByRole('button', { name: /Upload \.eml/i }));
    expect(screen.getByRole('heading', { name: /Evidence workspace/i })).toBeTruthy();
    expect(window.location.hash).toBe('#/upload');
  });

  it('shows the active model picker on the upload and connect email pages', async () => {
    vi.mocked(fetch).mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/settings')) {
        return Promise.resolve(
          jsonResponse({
            keys: {
              otx: { configured: false, masked: null },
              vt: { configured: false, masked: null },
            },
            ai_providers: [
              {
                id: 'p1',
                name: 'asAi',
                base_url: 'https://serveras.click/v1',
                api_mode: 'openai',
                resolved_api_mode: 'openai',
                context_tokens: 200000,
                model: 'asai/gpt-6-sol',
                needs_api_key: true,
                key: { configured: true, masked: 'asai****qY' },
                configured: true,
                saved: true,
              },
            ],
          }),
        );
      }
      if (url.includes('/api/v1/settings/ai/probe')) {
        return Promise.resolve(
          jsonResponse({ api_mode: 'openai', models: [{ id: 'asai/gpt-6-sol' }] }),
        );
      }
      if (url.includes('/mailbox/status')) return Promise.resolve(jsonResponse(DISCONNECTED));
      if (url.includes('/api/v1/emails')) return Promise.resolve(jsonResponse(EMPTY_LIST));
      if (url.includes('/api/v1/websites')) {
        return Promise.resolve(jsonResponse(EMPTY_WEBSITE_LIST));
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    window.location.hash = '#/upload';
    render(<App />);

    const provider = (await screen.findByLabelText('Provider')) as HTMLSelectElement;
    expect(provider.value).toBe('p1');
    const model = (await screen.findByLabelText('Model')) as HTMLSelectElement;
    expect(model.value).toBe('asai/gpt-6-sol');
    expect(document.querySelector('.model-picker__value')?.textContent).toContain(
      'asai/gpt-6-sol',
    );
    expect(screen.getByRole('heading', { name: 'AI model' })).toBeTruthy();
    const picker = document.querySelector('.model-picker') as HTMLElement;
    const reportCard = document.querySelector('.report-slot') as HTMLElement;
    expect(
      picker.compareDocumentPosition(reportCard) & Node.DOCUMENT_POSITION_PRECEDING,
    ).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Connect email/i }));
    expect(await screen.findByRole('heading', { name: /Mailbox connection/i })).toBeTruthy();
    expect(screen.getByLabelText('Provider')).toBeTruthy();
    expect(screen.getByLabelText('Model')).toBeTruthy();
  });

  it('marks the active page in the sub-list', () => {
    window.location.hash = '#/mailbox';
    render(<App />);

    const subnav = document.getElementById('investigate-subnav');
    expect(subnav).not.toBeNull();
    const connect = within(subnav as HTMLElement).getByRole('button', { name: /Connect email/i });
    expect(connect.getAttribute('aria-current')).toBe('page');
  });

  it('collapses and expands the sidebar with the hamburger on desktop', () => {
    render(<App />);
    const shell = document.querySelector('.app-shell') as HTMLElement;
    const button = screen.getByRole('button', { name: /Hide navigation/i });

    expect(shell.className).not.toContain('app-shell--collapsed');
    expect(button.getAttribute('aria-expanded')).toBe('true');

    fireEvent.click(button);

    expect(shell.className).toContain('app-shell--collapsed');
    expect(
      screen.getByRole('button', { name: /Show navigation/i }).getAttribute('aria-expanded'),
    ).toBe('false');

    fireEvent.click(screen.getByRole('button', { name: /Show navigation/i }));
    expect(shell.className).not.toContain('app-shell--collapsed');
  });

  it('opens the Investigate flyout from the collapsed rail', () => {
    render(<App />);

    // Collapse to the icon rail first.
    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));
    expect(screen.queryByRole('button', { name: /Upload \.eml/i })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));

    // The rail cannot show an inline sublist, so a labeled panel appears.
    const flyout = document.getElementById('investigate-flyout');
    expect(flyout).not.toBeNull();
    expect(within(flyout as HTMLElement).getByRole('button', { name: /Upload \.eml/i })).toBeTruthy();
    expect(
      within(flyout as HTMLElement).getByRole('button', { name: /Connect email/i }),
    ).toBeTruthy();
  });

  it('navigates from the flyout and closes it', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));
    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));

    fireEvent.click(
      within(document.getElementById('investigate-flyout') as HTMLElement).getByRole('button', {
        name: /Connect email/i,
      }),
    );

    expect(window.location.hash).toBe('#/mailbox');
    expect(document.getElementById('investigate-flyout')).toBeNull();
  });

  it('keeps the inline sublist when the sidebar is expanded', () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));

    // Expanded: no flyout, the sublist is inline as before.
    expect(document.getElementById('investigate-flyout')).toBeNull();
    expect(document.getElementById('investigate-subnav')).not.toBeNull();
  });

  it('clears Investigate highlight when another page is chosen, rail collapsed', () => {
    // Regression: `active` was bound to the expanded flag, so the parent stayed
    // lit on every page whenever the sidebar was collapsed.
    window.location.hash = '#/upload';
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));

    const parent = screen.getByRole('button', { name: /Investigate/i });
    expect(parent.className).toContain('active');
    expect(parent.getAttribute('aria-current')).toBe('page');

    fireEvent.click(screen.getByRole('button', { name: /Overview/i }));

    expect(window.location.hash).toBe('#/');
    expect(parent.className).not.toContain('active');
    expect(parent.getAttribute('aria-current')).toBeNull();
    expect(screen.getByRole('button', { name: /Overview/i }).className).toContain('active');
  });

  it('does not highlight Investigate just because its flyout is open', () => {
    window.location.hash = '#/';
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));
    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));

    // Flyout is open on the overview page: the parent must not claim to be current.
    expect(document.getElementById('investigate-flyout')).not.toBeNull();
    expect(screen.getByRole('button', { name: /Investigate/i }).className).not.toContain('active');
  });

  it('does not carry a report from one page to the other', async () => {
    // Regression: one shared report controller meant a report opened on the
    // upload page was still rendered on the mailbox page.
    vi.mocked(fetch).mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/emails?')) {
        return Promise.resolve(
          jsonResponse({
            items: [
              {
                id: '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3',
                subject: 'Stored message',
                from_address: 'a@example.test',
                received_at: '2026-11-16T10:25:00Z',
                status: 'analysed',
                source: 'upload',
                score: 52,
                risk_band: 'high',
                auth_status: 'unverified',
              },
            ],
            total: 1,
            limit: 10,
            offset: 0,
          }),
        );
      }
      if (url.endsWith('/analyze')) return Promise.resolve(jsonResponse({ id: 'x' }, 202));
      if (url.endsWith('/report')) {
        return Promise.resolve(
          jsonResponse({
            email_id: '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3',
            score: 52,
            risk_band: 'high',
            signals: [],
            missing_evidence: [],
            intelligence: { domains: {}, hashes: {}, missing: [] },
            narrative: null,
            narrative_status: 'disabled',
            narrative_reason: null,
            engine_version: '1.0.0',
            created_at: '2026-11-16T10:25:00Z',
          }),
        );
      }
      return Promise.resolve(jsonResponse({ links: [], items: [] }));
    });

    window.location.hash = '#/upload';
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /Open report for Stored message/ }));
    await screen.findByRole('button', { name: /View Full Report/i });
    expect(screen.getByText('52', { selector: 'strong.risk-score' })).toBeTruthy();

    // The other page owns its own report state and its own empty wording.
    window.location.hash = '#/mailbox';
    await waitFor(() => expect(screen.queryByText('View Full Report')).toBeNull());
    expect(screen.getByText('No investigation yet')).toBeTruthy();
    expect(screen.getByText('Opened from the mailbox inbox')).toBeTruthy();
    expect(screen.queryByText('Automatically populated after upload')).toBeNull();
    expect(screen.queryByText(/Upload an \.eml file/)).toBeNull();
  });

  it('shows the Email / Website switcher and opens the website page', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));
    const subnav = document.getElementById('investigate-subnav') as HTMLElement;
    const tabs = within(subnav).getAllByRole('tab');
    const email = tabs.find((tab) => tab.textContent?.includes('Email'));
    const website = tabs.find((tab) => tab.textContent?.includes('Website'));

    expect(email).toBeTruthy();
    expect(email?.getAttribute('aria-selected')).toBe('true');
    expect(email?.className).toContain('is-active');
    expect(website).toBeTruthy();
    expect(website?.getAttribute('aria-selected')).toBe('false');
    expect((website as HTMLButtonElement).disabled).toBe(false);
    expect(website?.textContent).not.toContain('Soon');

    fireEvent.click(website as HTMLElement);
    expect(window.location.hash).toBe('#/website');
    expect(website?.getAttribute('aria-selected')).toBe('true');
    expect(await screen.findByRole('heading', { name: /Website scan/i })).toBeTruthy();

    // The Website tab owns its sub-list: email-only entries disappear and the
    // website entry carries the active state.
    expect(
      within(document.getElementById('investigate-subnav') as HTMLElement).queryByRole(
        'button',
        { name: /Upload \.eml/i },
      ),
    ).toBeNull();
    expect(
      within(document.getElementById('investigate-subnav') as HTMLElement).queryByRole(
        'button',
        { name: /Connect email/i },
      ),
    ).toBeNull();
    const activeWebsite = within(
      document.getElementById('investigate-subnav') as HTMLElement,
    ).getByRole('button', { name: /Website check/i });
    expect(activeWebsite.className).toContain('active');
    expect(activeWebsite.getAttribute('aria-current')).toBe('page');

    // Switching back to Email restores the email entries and its active state.
    fireEvent.click(email as HTMLElement);
    expect(window.location.hash).toBe('#/upload');
    const activeUpload = within(
      document.getElementById('investigate-subnav') as HTMLElement,
    ).getByRole('button', { name: /Upload \.eml/i });
    expect(activeUpload.className).toContain('active');
    expect(activeUpload.getAttribute('aria-current')).toBe('page');
  });

  it('opens the website page from the collapsed-rail flyout', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));
    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));
    const flyout = document.getElementById('investigate-flyout') as HTMLElement;
    fireEvent.click(within(flyout).getByRole('button', { name: /Website check/i }));
    expect(window.location.hash).toBe('#/website');
    expect(document.getElementById('investigate-flyout')).toBeNull();
    expect(await screen.findByRole('heading', { name: /Website scan/i })).toBeTruthy();
  });

  it('labels the Email and Website sub-groups in the collapsed-rail flyout', () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));
    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));
    const flyout = document.getElementById('investigate-flyout') as HTMLElement;
    const labels = within(flyout)
      .getAllByText(/^(Email|Website)$/)
      .map((node) => node.textContent);

    expect(labels).toContain('Email');
    expect(labels).toContain('Website');
  });

  it('shows only the active website entry in the collapsed-rail flyout', async () => {
    window.location.hash = '#/website';
    render(<App />);
    await screen.findByRole('heading', { name: /Website scan/i });

    fireEvent.click(screen.getByRole('button', { name: /Hide navigation/i }));
    fireEvent.click(screen.getByRole('button', { name: /Investigate/i }));
    const flyout = document.getElementById('investigate-flyout') as HTMLElement;

    expect(within(flyout).queryByRole('button', { name: /Upload \.eml/i })).toBeNull();
    expect(within(flyout).queryByRole('button', { name: /Connect email/i })).toBeNull();
    expect(within(flyout).queryByText('Email')).toBeNull();
    const website = within(flyout).getByRole('button', { name: /Website check/i });
    expect(website.className).toContain('is-active');
    expect(website.getAttribute('aria-current')).toBe('page');
  });

  it('marks the active sub-item with the active class and renders no index badges', () => {
    window.location.hash = '#/upload';
    render(<App />);

    const upload = screen.getByRole('button', { name: /Upload \.eml/i });
    expect(upload.className).toContain('active');
    expect(document.querySelector('.nav-index')).toBeNull();
  });
});
