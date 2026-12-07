import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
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

  it('expands into the two sub-tabs and collapses again', () => {
    render(<App />);
    const parent = screen.getByRole('button', { name: /Investigate/i });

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
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Connect email/i }));
    expect(screen.getByRole('heading', { name: /Mailbox workspace/i })).toBeTruthy();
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
});
