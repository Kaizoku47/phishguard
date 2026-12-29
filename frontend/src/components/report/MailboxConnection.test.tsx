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
  failure_reason: 'not_configured',
  failure_detail: 'No mailbox is configured. Connect one to start collecting mail for investigation.',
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

  it('shows a connect button and no form when nothing is connected', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(DISCONNECTED)));

    render(<MailboxConnection />);

    // The card is a status panel: the form lives in a dialog.
    expect(await screen.findByRole('button', { name: /Connect mailbox/i })).toBeTruthy();
    expect(screen.getByText(/Not connected/i)).toBeTruthy();
    expect(screen.queryByLabelText(/Mail server/i)).toBeNull();
    expect(screen.queryByRole('button', { name: /Disconnect/i })).toBeNull();
  });

  it('opens the connection form in a modal', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(DISCONNECTED)));

    render(<MailboxConnection />);

    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));

    expect(await screen.findByLabelText(/Mail server/i)).toBeTruthy();
    expect(screen.getByLabelText(/App password/i)).toBeTruthy();
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(screen.getByRole('button', { name: /Test connection/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Connect$/i })).toBeTruthy();
    expect(screen.queryByLabelText(/Folder investigated/i)).toBeNull();
  });

  it('shows the connection details when a mailbox is connected', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(CONNECTED)));

    render(<MailboxConnection />);

    expect(await screen.findByText('imap.fastmail.com')).toBeTruthy();
    expect(screen.getByText(/me@example\.com/)).toBeTruthy();
    expect(screen.getByText(/mx\.google\.com/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Disconnect/i })).toBeTruthy();
    // Connected means no connect form in the card.
    expect(screen.queryByRole('button', { name: /Connect mailbox/i })).toBeNull();
  });

  it('shows and hides the app password', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(DISCONNECTED)));

    render(<MailboxConnection />);

    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));
    const password = await screen.findByLabelText(/App password/i);
    expect((password as HTMLInputElement).type).toBe('password');

    fireEvent.click(screen.getByRole('button', { name: /Show password/i }));
    expect((password as HTMLInputElement).type).toBe('text');

    fireEvent.click(screen.getByRole('button', { name: /Hide password/i }));
    expect((password as HTMLInputElement).type).toBe('password');
  });

  it('tests a connection without saving anything', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(DISCONNECTED)))
      .mockImplementationOnce(() =>
        Promise.resolve(jsonResponse({ ok: true, host: 'imap.fastmail.com', port: 993, folders: ['INBOX', 'Archive'] })),
      );
    const onChanged = vi.fn();

    render(<MailboxConnection onChanged={onChanged} />);

    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));
    fireEvent.change(await screen.findByLabelText(/Email address/i), {
      target: { value: 'me@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/App password/i), {
      target: { value: 'synthetic-password' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Test connection/i }));

    expect(await screen.findByText(/Connection successful/i)).toBeTruthy();
    // The picker lives on the connected card, never inside the dialog.
    expect(screen.queryByLabelText(/Folder to investigate/i)).toBeNull();
    // A test must not be mistaken for a connect.
    expect(onChanged).not.toHaveBeenCalled();
    const urls = vi.mocked(fetch).mock.calls.map((call) => String(call[0]));
    expect(urls.some((url) => url.includes('/api/v1/mailbox/test'))).toBe(true);
    expect(urls.some((url) => url.includes('/api/v1/mailbox/connect'))).toBe(false);
  });

  it('submits the form and reports success', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(DISCONNECTED)))
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(CONNECTED)));
    const onChanged = vi.fn();

    render(<MailboxConnection onChanged={onChanged} />);

    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));
    fireEvent.change(await screen.findByLabelText(/Mail server/i), {
      target: { value: 'imap.fastmail.com' },
    });
    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: 'me@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/App password/i), {
      target: { value: 'synthetic-password' },
    });
    fireEvent.submit(screen.getByRole('button', { name: /^Connect$/i }));

    expect(await screen.findByText('imap.fastmail.com')).toBeTruthy();
    expect(onChanged).toHaveBeenCalled();

    const bodies = vi.mocked(fetch).mock.calls.map((call) => String(call[1]?.body ?? ''));
    expect(bodies.some((body) => body.includes('imap.fastmail.com'))).toBe(true);
  });

  it('does not surface collected mail from a test alone', async () => {
    // A test proves the login works; it does not connect a mailbox, so the
    // parent must not treat it as one.
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(DISCONNECTED)))
      .mockImplementationOnce(() =>
        Promise.resolve(jsonResponse({ ok: true, host: 'imap.fastmail.com', folders: ['INBOX'] })),
      );
    const onStatusChange = vi.fn();

    render(<MailboxConnection onStatusChange={onStatusChange} />);
    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));
    fireEvent.change(await screen.findByLabelText(/Mail server/i), { target: { value: 'imap.fastmail.com' } });
    fireEvent.change(screen.getByLabelText(/Email address/i), { target: { value: 'me@example.com' } });
    fireEvent.change(screen.getByLabelText(/App password/i), { target: { value: 'synthetic-password' } });
    fireEvent.click(screen.getByRole('button', { name: /Test connection/i }));

    expect(await screen.findByText(/Connection successful/i)).toBeTruthy();
    expect(onStatusChange).not.toHaveBeenCalledWith(true);
  });

  it('names the reason when a stored credential cannot be used', async () => {
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(
        jsonResponse({
          ...DISCONNECTED,
          failure_reason: 'credentials_malformed',
          failure_detail:
            'The stored mailbox credential is damaged or incomplete. Reconnect the mailbox to replace it.',
        }),
      ),
    );

    render(<MailboxConnection />);

    // Not the same as "never set up": the panel must not imply the operator
    // simply has no mailbox when a stored one exists but is unusable.
    expect(await screen.findByText(/Connected, but not usable/i)).toBeTruthy();
    expect(screen.getByText(/damaged or incomplete/i)).toBeTruthy();
    // Internal reason codes stay out of the interface.
    expect(screen.queryByText(/credentials_malformed/)).toBeNull();
    expect(
      screen.queryByText(/Connect a mailbox to collect mail for investigation/i),
    ).toBeNull();
    // The recovery path stays reachable.
    expect(screen.getByRole('button', { name: /Connect mailbox/i })).toBeTruthy();
  });

  it('shows a failed collection beside a mailbox that is still connected', async () => {
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(
        jsonResponse({
          ...CONNECTED,
          failure_reason: 'last_poll_failed',
          failure_detail: 'The last collection attempt failed. The mail server was unreachable.',
        }),
      ),
    );

    render(<MailboxConnection onStatusChange={vi.fn()} />);

    // Connection details stay visible; the failure is about collection.
    expect(await screen.findByText('imap.fastmail.com')).toBeTruthy();
    expect(screen.getByText(/last collection attempt failed/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Disconnect/i })).toBeTruthy();
  });

  it('reports the folders it offers to the parent', async () => {
    vi.mocked(fetch).mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/mailbox/status')) return jsonResponse(CONNECTED);
      if (url.includes('/mailbox/folders')) {
        return jsonResponse({ folders: ['INBOX', 'Archive'], current: 'INBOX' });
      }
      return jsonResponse({});
    });
    const onFoldersChange = vi.fn();

    render(<MailboxConnection onFoldersChange={onFoldersChange} />);

    await waitFor(() =>
      expect(onFoldersChange).toHaveBeenCalledWith(['INBOX', 'Archive'], 'INBOX'),
    );
  });

  it('shows the backend reason when the login is rejected', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(DISCONNECTED)))
      .mockImplementationOnce(() =>
        Promise.resolve(jsonResponse({ detail: 'The mail server rejected that address and password.' }, 400)),
      );

    render(<MailboxConnection />);

    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));
    fireEvent.change(await screen.findByLabelText(/Mail server/i), {
      target: { value: 'imap.fastmail.com' },
    });
    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: 'me@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/App password/i), {
      target: { value: 'wrong' },
    });
    fireEvent.submit(screen.getByRole('button', { name: /^Connect$/i }));

    // Scope to the dialog: other suites leave role=status elements behind.
    const dialog = await screen.findByRole('dialog');
    await waitFor(() =>
      expect(dialog.querySelector('.modal-result--error')).toBeTruthy(),
    );
    expect(screen.getByText(/rejected that address and password/i)).toBeTruthy();
  });

  it('keeps what the operator typed while the card re-renders', async () => {
    // Regression: the dialog reset its form on every parent render because the
    // `initial` object identity changed each time, so typing was wiped
    // mid-edit and the Test button read an empty password.
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(DISCONNECTED)));

    const { rerender } = render(<MailboxConnection />);

    fireEvent.click(await screen.findByRole('button', { name: /Connect mailbox/i }));
    const password = await screen.findByLabelText(/App password/i);
    fireEvent.change(password, { target: { value: 'typed-by-hand' } });

    // A parent re-render with a fresh props object is what a status refresh
    // looks like. The typed value must survive it.
    rerender(<MailboxConnection />);

    expect((screen.getByLabelText(/App password/i) as HTMLInputElement).value).toBe(
      'typed-by-hand',
    );
  });

  it('disconnects and clears the connection state', async () => {
    // Explicit per-URL routing: the card also fetches the folder list once it
    // sees a connection, which a call-order mock would answer wrongly.
    vi.mocked(fetch).mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/mailbox/status')) return jsonResponse(CONNECTED);
      if (url.includes('/mailbox/folders')) {
        return jsonResponse({ folders: ['INBOX'], current: 'INBOX' });
      }
      if (url.includes('/mailbox/disconnect')) return jsonResponse({ connected: false });
      return jsonResponse({});
    });

    render(<MailboxConnection />);

    fireEvent.click(await screen.findByRole('button', { name: /Disconnect/i }));

    expect(await screen.findByText(/Disconnected/i)).toBeTruthy();
    expect(screen.queryByText('imap.fastmail.com')).toBeNull();
  });
});
