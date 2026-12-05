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

  it('lists stored investigations with source and authentication state', async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse(LIST));

    render(<MailboxInbox onSelect={() => {}} />);

    expect(await screen.findByText('Your invoice')).toBeTruthy();
    expect(screen.getByText('From mailbox')).toBeTruthy();
    expect(screen.getByText('Authentication verified')).toBeTruthy();
    expect(screen.getByText('Uploaded')).toBeTruthy();
    expect(screen.getByText('Authentication unchecked')).toBeTruthy();
    expect(screen.getByText(/52\/100/)).toBeTruthy();
  });

  it('sends the chosen evidence id to the parent', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));
    const onSelect = vi.fn();

    render(<MailboxInbox onSelect={onSelect} />);
    const row = await screen.findByText('Your invoice');
    fireEvent.click(row.closest('button') as HTMLElement);

    expect(onSelect).toHaveBeenCalledWith('11111111-1111-4111-8111-111111111111');
  });

  it('explains an empty list instead of showing nothing', async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }),
    );

    render(<MailboxInbox onSelect={() => {}} />);

    expect(await screen.findByText(/Nothing stored yet/i)).toBeTruthy();
  });

  it('reports a failed list request without breaking the page', async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ detail: 'Service temporarily unavailable.' }, 503),
    );

    render(<MailboxInbox onSelect={() => {}} />);

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
    expect(screen.getByText(/List unavailable/i)).toBeTruthy();
  });

  it('requests the bounded first page', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox onSelect={() => {}} />);

    await screen.findByText('Your invoice');
    const called = vi.mocked(fetch).mock.calls[0][0] as string;
    expect(called).toContain('/api/v1/emails?');
    expect(called).toContain('limit=25');
    expect(called).toContain('offset=0');
  });
});
