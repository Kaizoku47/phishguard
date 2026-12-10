import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import MailboxInbox from './MailboxInbox';
import type { EmailListResponse } from '../../api/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const LIST: EmailListResponse = {
  items: [
    {
      id: '11111111-1111-4111-8111-111111111111',
      subject: 'Your invoice',
      from_address: 'billing@example.com',
      from_display_name: 'Billing',
      received_at: '2026-12-03T10:00:00+00:00',
      status: 'parsed',
      source: 'mailbox',
      score: 52,
      risk_band: 'high',
      auth_status: 'verified',
    },
    {
      id: '22222222-2222-4222-8222-222222222222',
      subject: 'Uploaded sample',
      from_address: 'alice@example.com',
      from_display_name: null,
      received_at: '2026-12-02T09:00:00+00:00',
      status: 'parsed',
      source: 'upload',
      score: 0,
      risk_band: 'low',
      auth_status: 'unverified',
    },
  ],
  total: 2,
  limit: 25,
  offset: 0,
};

describe('MailboxInbox', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('shows identity, source and authentication state on one meta line', async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse(LIST));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);

    expect(await screen.findByText('Your invoice')).toBeTruthy();
    expect(screen.getByText('Billing')).toBeTruthy();
    expect(screen.getByText('Authentication verified')).toBeTruthy();
    expect(screen.getByText('Authentication unchecked')).toBeTruthy();
    expect(screen.queryByText('Uploaded')).toBeNull();
    expect(screen.getByText('52')).toBeTruthy();
    expect(screen.getAllByText('/100').length).toBeGreaterThan(0);
  });

  it('shows a plain not-investigated state instead of inventing a score', async () => {
    const unscored = {
      ...LIST,
      items: [{ ...LIST.items[0], status: 'parsed', score: null, risk_band: null }],
      total: 1,
    };
    vi.mocked(fetch).mockResolvedValue(jsonResponse(unscored));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(screen.getByText('Not investigated')).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Investigate Your invoice/ })).toBeTruthy();
    expect(screen.queryByText('/100')).toBeNull();
  });

  it('does not investigate on click; only the row action starts one', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));
    const onInvestigate = vi.fn();

    render(<MailboxInbox source="mailbox" onInvestigate={onInvestigate} />);
    const subject = await screen.findByText('Your invoice');

    // Clicking the row is inert: listing is not investigating.
    fireEvent.click(subject);
    expect(onInvestigate).not.toHaveBeenCalled();

    // Both fixtures are already scored, so the action opens the report.
    fireEvent.click(screen.getByRole('button', { name: 'Open report for Your invoice' }));
    expect(onInvestigate).toHaveBeenCalledWith('11111111-1111-4111-8111-111111111111');
  });

  it('gives every listed message its own row action', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(screen.getAllByRole('button', { name: /^(Investigate|Open report for) / })).toHaveLength(2);
  });

  it('explains an empty list instead of showing nothing', async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }),
    );

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);

    expect(await screen.findByText(/No mail collected yet/i)).toBeTruthy();
  });

  it('reports a failed list request without breaking the page', async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ detail: 'Service temporarily unavailable.' }, 503),
    );

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
    expect(screen.getByText(/List unavailable/i)).toBeTruthy();
  });

  it('sends its origin to the API so the two lists never mix', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    const { unmount } = render(<MailboxInbox source="upload" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');
    expect(String(vi.mocked(fetch).mock.calls[0][0])).toContain('source=upload');
    unmount();

    vi.mocked(fetch).mockClear();
    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');
    expect(String(vi.mocked(fetch).mock.calls[0][0])).toContain('source=mailbox');
  });

  it('offers the right empty-state wording for each origin', async () => {
    // mockImplementation, not mockResolvedValue: a Response body can be read
    // only once, and this test renders twice.
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(jsonResponse({ items: [], total: 0, limit: 10, offset: 0 })),
    );

    const { unmount } = render(<MailboxInbox source="upload" onInvestigate={() => {}} />);
    expect(await screen.findByText(/No uploads yet/i)).toBeTruthy();
    unmount();

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    // Two lists can be rendered by the same test file, so wait for the fetch.
    expect(await screen.findByText(/No mail collected yet\./i)).toBeTruthy();
  });

  it('requests the first page of ten', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);

    await screen.findByText('Your invoice');
    const called = vi.mocked(fetch).mock.calls[0][0] as string;
    expect(called).toContain('/api/v1/emails?');
    expect(called).toContain('limit=10');
    expect(called).toContain('offset=0');
  });

  it('pages by ten and requests the matching offset', async () => {
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(jsonResponse({ ...LIST, total: 23 })),
    );

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    // 23 messages => 3 pages.
    expect(screen.getByText('1–10 of 23')).toBeTruthy();
    expect(screen.getByText('Page 1 of 3')).toBeTruthy();
    expect((screen.getByLabelText('Previous page') as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByLabelText('Next page'));

    const lastCall = vi.mocked(fetch).mock.calls.at(-1)?.[0] as string;
    expect(lastCall).toContain('offset=10');
    expect(lastCall).toContain('limit=10');
  });

  it('hides the pager when everything fits on one page', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(screen.queryByText(/Page \d+ of/)).toBeNull();
  });
});
