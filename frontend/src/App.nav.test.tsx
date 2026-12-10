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

    // The other page owns its own report state.
    window.location.hash = '#/mailbox';
    await waitFor(() => expect(screen.queryByText('View Full Report')).toBeNull());
    expect(screen.getByText('No investigation yet')).toBeTruthy();
  });

  it('marks the active sub-item with the active class and renders no index badges', () => {
    window.location.hash = '#/upload';
    render(<App />);

    const upload = screen.getByRole('button', { name: /Upload \.eml/i });
    expect(upload.className).toContain('active');
    expect(document.querySelector('.nav-index')).toBeNull();
  });
});
