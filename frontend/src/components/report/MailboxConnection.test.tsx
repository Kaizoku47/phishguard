import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import MailboxConnection from './MailboxConnection';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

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

const CONNECTED = {
  enabled: true,
  connected: true,
  host: 'imap.fastmail.com',
  port: 993,
  user: 'me@example.com',
  folder: 'INBOX',
  authserv_ids: 'mx.google.com',
  poll_seconds: 60,
};

describe('MailboxConnection', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('shows the connect form when nothing is connected', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(DISCONNECTED)));

    render(<MailboxConnection />);

    expect(await screen.findByLabelText(/Mail server/i)).toBeTruthy();
    expect(screen.getByLabelText(/App password/i)).toBeTruthy();
    expect(screen.queryByText(/Disconnect/i)).toBeNull();
  });

  it('shows the connection details when a mailbox is connected', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(CONNECTED)));

    render(<MailboxConnection />);

    expect(await screen.findByText(/Connected to imap\.fastmail\.com/i)).toBeTruthy();
    expect(screen.getByText(/mx\.google\.com/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Disconnect/i })).toBeTruthy();
  });

  it('submits the form and reports success', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(DISCONNECTED)))
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(CONNECTED)));
    const onChanged = vi.fn();

    render(<MailboxConnection onChanged={onChanged} />);

    fireEvent.change(await screen.findByLabelText(/Mail server/i), {
      target: { value: 'imap.fastmail.com' },
    });
    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: 'me@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/App password/i), {
      target: { value: 'synthetic-password' },
    });
    fireEvent.submit(screen.getByRole('button', { name: /Connect mailbox/i }));

    expect(await screen.findByText(/Connected to imap\.fastmail\.com/i)).toBeTruthy();
    expect(onChanged).toHaveBeenCalled();

    const bodies = vi.mocked(fetch).mock.calls.map((call) => String(call[1]?.body ?? ''));
    expect(bodies.some((body) => body.includes('imap.fastmail.com'))).toBe(true);
  });

  it('shows the backend reason when the login is rejected', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(DISCONNECTED)))
      .mockImplementationOnce(() =>
        Promise.resolve(jsonResponse({ detail: 'The mail server rejected that address and password.' }, 400)),
      );

    render(<MailboxConnection />);

    fireEvent.change(await screen.findByLabelText(/Mail server/i), {
      target: { value: 'imap.fastmail.com' },
    });
    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: 'me@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/App password/i), {
      target: { value: 'wrong' },
    });
    fireEvent.submit(screen.getByRole('button', { name: /Connect mailbox/i }));

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
    expect(screen.getByText(/rejected that address and password/i)).toBeTruthy();
  });

  it('disconnects and clears the connection state', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(CONNECTED)))
      .mockImplementationOnce(() => Promise.resolve(jsonResponse({ connected: false })));

    render(<MailboxConnection />);

    fireEvent.click(await screen.findByRole('button', { name: /Disconnect/i }));

    expect(await screen.findByText(/Disconnected/i)).toBeTruthy();
    expect(screen.queryByText(/Connected to imap\.fastmail\.com/i)).toBeNull();
  });
});
