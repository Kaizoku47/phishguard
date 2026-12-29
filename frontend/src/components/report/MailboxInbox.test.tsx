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
      combined_score: 66,
      combined_band: 'high',
      ai_status: 'available',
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
    expect(screen.getByText('66')).toBeTruthy();
    expect(screen.queryByText('52')).toBeNull();
    expect(screen.getAllByText('/100').length).toBeGreaterThan(0);

  });

  it('falls back to the deterministic score when no combined score is stored', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(screen.getByText('0')).toBeTruthy();
  });

  it('lists one folder and refreshes when the folder changes', async () => {
    const calls: string[] = [];
    vi.mocked(fetch).mockImplementation((input: RequestInfo | URL) => {
      calls.push(String(input));
      return Promise.resolve(jsonResponse(LIST));
    });
    const onFolderChange = vi.fn();

    render(
      <MailboxInbox
        source="mailbox"
        onInvestigate={() => {}}
        folder="INBOX"
        folderOptions={['INBOX', 'Archive']}
        onFolderChange={onFolderChange}
      />,
    );

    const picker = await screen.findByLabelText(/Folder to list/i);
    expect((picker as HTMLSelectElement).value).toBe('INBOX');

    fireEvent.change(picker, { target: { value: 'Archive' } });
    expect(onFolderChange).toHaveBeenCalledWith('Archive');

    await waitFor(() =>
      expect(calls.some((url) => url.includes('folder=INBOX'))).toBe(true),
    );
  });

  it('shows a plain not-investigated state instead of inventing a score', async () => {
    const unscored = {
      ...LIST,
      items: [
        {
          ...LIST.items[0],
          status: 'parsed',
          score: null,
          risk_band: null,
          combined_score: null,
          combined_band: null,
          ai_status: null,
        },
      ],
      total: 1,
    };
    vi.mocked(fetch).mockResolvedValue(jsonResponse(unscored));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(screen.getByText('Not investigated', { selector: '.mailbox-inbox__pending' })).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Investigate Your invoice/ })).toBeTruthy();
    expect(screen.queryByText('/100')).toBeNull();
  });

  it('loads a scored message into the report card on row click and opens the full report from View report', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));
    const onInvestigate = vi.fn();
    const onOpenReport = vi.fn();
    const onViewReport = vi.fn();

    render(
      <MailboxInbox
        source="mailbox"
        onInvestigate={onInvestigate}
        onOpenReport={onOpenReport}
        onViewReport={onViewReport}
      />,
    );
    const subject = await screen.findByText('Your invoice');

    // A click anywhere on the row loads the report, without a second button.
    fireEvent.click(subject);
    expect(onOpenReport).toHaveBeenCalledWith('11111111-1111-4111-8111-111111111111');
    expect(onInvestigate).not.toHaveBeenCalled();
    expect(onViewReport).not.toHaveBeenCalled();

    // View report sends the analyst to the full report page.
    fireEvent.click(screen.getByRole('button', { name: 'View report for Your invoice' }));
    expect(onViewReport).toHaveBeenCalledWith('11111111-1111-4111-8111-111111111111');
    expect(onOpenReport).toHaveBeenCalledTimes(1);
  });

  it('starts an investigation when an unscored row is clicked', async () => {
    const unscored = {
      ...LIST,
      items: [
        {
          ...LIST.items[0],
          score: null,
          risk_band: null,
          combined_score: null,
          combined_band: null,
          ai_status: null,
        },
      ],
      total: 1,
    };
    vi.mocked(fetch).mockResolvedValue(jsonResponse(unscored));
    const onInvestigate = vi.fn();
    const onOpenReport = vi.fn();

    render(
      <MailboxInbox
        source="mailbox"
        onInvestigate={onInvestigate}
        onOpenReport={onOpenReport}
      />,
    );
    fireEvent.click(await screen.findByText('Your invoice'));

    expect(onInvestigate).toHaveBeenCalledWith('11111111-1111-4111-8111-111111111111');
    expect(onOpenReport).not.toHaveBeenCalled();
  });

  it('marks the row that holds the open report card', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    const { container } = render(
      <MailboxInbox
        source="mailbox"
        onInvestigate={() => {}}
        activeUuid="22222222-2222-4222-8222-222222222222"
      />,
    );
    await screen.findByText('Your invoice');

    expect(container.querySelectorAll('.mailbox-inbox__item.is-active')).toHaveLength(1);
  });

  it('gives every listed message its own row action', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} onViewReport={() => {}} />);
    await screen.findByText('Your invoice');

    expect(
      screen.getAllByRole('button', { name: /^(Investigate|View report for) / }),
    ).toHaveLength(2);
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

  it('shows the skeleton at once when the folder changes', async () => {
    vi.mocked(fetch).mockImplementationOnce(() => Promise.resolve(jsonResponse(LIST)));
    const props = {
      source: 'mailbox' as const,
      onInvestigate: () => {},
      folderOptions: ['INBOX', 'Archive'],
      onFolderChange: () => {},
    };
    const { rerender } = render(<MailboxInbox {...props} folder="INBOX" />);
    await screen.findByText('Your invoice');

    vi.mocked(fetch).mockImplementationOnce(() => new Promise(() => {}));
    rerender(<MailboxInbox {...props} folder="Archive" />);

    expect(await screen.findByRole('status')).toBeTruthy();
    expect(screen.queryByText('Your invoice')).toBeNull();
  });

  it('keeps the rows on screen during a background refresh', async () => {
    vi.mocked(fetch).mockImplementationOnce(() => Promise.resolve(jsonResponse(LIST)));
    const props = { source: 'mailbox' as const, onInvestigate: () => {} };
    const { rerender } = render(<MailboxInbox {...props} refreshKey={0} />);
    await screen.findByText('Your invoice');

    vi.mocked(fetch).mockImplementationOnce(() => new Promise(() => {}));
    rerender(<MailboxInbox {...props} refreshKey={1} />);
    await new Promise((resolve) => setTimeout(resolve, 200));

    expect(screen.getByText('Your invoice')).toBeTruthy();
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('filters by investigation state on the server and resets to page one', async () => {
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(jsonResponse({ ...LIST, total: 23 })),
    );

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    fireEvent.click(screen.getByLabelText('Next page'));
    await waitFor(() =>
      expect(String(vi.mocked(fetch).mock.calls.at(-1)?.[0])).toContain('offset=10'),
    );

    fireEvent.change(screen.getByLabelText('Filter by investigation state'), {
      target: { value: 'investigated' },
    });

    await waitFor(() => {
      const last = String(vi.mocked(fetch).mock.calls.at(-1)?.[0]);
      expect(last).toContain('investigated=true');
      expect(last).toContain('offset=0');
    });

    fireEvent.change(screen.getByLabelText('Filter by investigation state'), {
      target: { value: 'uninvestigated' },
    });
    await waitFor(() =>
      expect(String(vi.mocked(fetch).mock.calls.at(-1)?.[0])).toContain('investigated=false'),
    );

    fireEvent.change(screen.getByLabelText('Filter by investigation state'), {
      target: { value: 'all' },
    });
    await waitFor(() => {
      const last = String(vi.mocked(fetch).mock.calls.at(-1)?.[0]);
      expect(last).not.toContain('investigated=');
    });
  });

  it('explains an empty filtered list', async () => {
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(jsonResponse({ items: [], total: 0, limit: 10, offset: 0 })),
    );

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await waitFor(() => expect(vi.mocked(fetch)).toHaveBeenCalled());

    fireEvent.change(await screen.findByLabelText('Filter by investigation state'), {
      target: { value: 'uninvestigated' },
    });

    expect(await screen.findByText('No messages match this filter.')).toBeTruthy();
  });

  it('colours a row that already carries an analyst label', async () => {
    const labelled = {
      ...LIST,
      items: [
        { ...LIST.items[0], analyst_verdict: 'malicious' as const },
        { ...LIST.items[1], analyst_verdict: 'safe' as const },
      ],
    };
    vi.mocked(fetch).mockResolvedValue(jsonResponse(labelled));

    const { container } = render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(container.querySelector('.mailbox-inbox__item--phishing')).toBeTruthy();
    expect(container.querySelector('.mailbox-inbox__item--safe')).toBeTruthy();
    expect(screen.getByText('Phishing', { selector: '.mailbox-inbox__label' })).toBeTruthy();
    expect(screen.getByText('Safe', { selector: '.mailbox-inbox__label' })).toBeTruthy();
    expect(screen.queryByRole('group', { name: /Label/ })).toBeNull();
  });

  it('filters by label on the server and resets to page one', async () => {
    vi.mocked(fetch).mockImplementation(() =>
      Promise.resolve(jsonResponse({ ...LIST, total: 23 })),
    );

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    fireEvent.click(screen.getByLabelText('Next page'));
    await waitFor(() =>
      expect(String(vi.mocked(fetch).mock.calls.at(-1)?.[0])).toContain('offset=10'),
    );

    fireEvent.change(screen.getByLabelText('Filter by label'), {
      target: { value: 'malicious' },
    });
    await waitFor(() => {
      const last = String(vi.mocked(fetch).mock.calls.at(-1)?.[0]);
      expect(last).toContain('verdict=malicious');
      expect(last).toContain('offset=0');
    });

    fireEvent.change(screen.getByLabelText('Filter by label'), {
      target: { value: 'safe' },
    });
    await waitFor(() =>
      expect(String(vi.mocked(fetch).mock.calls.at(-1)?.[0])).toContain('verdict=safe'),
    );

    fireEvent.change(screen.getByLabelText('Filter by label'), {
      target: { value: 'none' },
    });
    await waitFor(() =>
      expect(String(vi.mocked(fetch).mock.calls.at(-1)?.[0])).toContain('verdict=none'),
    );

    fireEvent.change(screen.getByLabelText('Filter by label'), {
      target: { value: 'all' },
    });
    await waitFor(() => {
      const last = String(vi.mocked(fetch).mock.calls.at(-1)?.[0]);
      expect(last).not.toContain('verdict=');
    });
  });

  it('hides the pager when everything fits on one page', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(LIST)));

    render(<MailboxInbox source="mailbox" onInvestigate={() => {}} />);
    await screen.findByText('Your invoice');

    expect(screen.queryByText(/Page \d+ of/)).toBeNull();
  });
});
