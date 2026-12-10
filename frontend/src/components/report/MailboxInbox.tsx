import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  FileText,
  LoaderCircle,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { ApiError, fetchEmailList } from '../../api/client';
import type { EmailListItem } from '../../api/types';

interface MailboxInboxProps {
  /** Which origin this list shows. The two panels never mix. */
  source: 'upload' | 'mailbox';
  /** Investigate the message, or open its report when one already exists. */
  onInvestigate: (uuid: string) => void;
  /** Evidence id currently being investigated, so its row can show progress. */
  investigatingUuid?: string | null;
  /** Bumped when the parent wants a fresh list. */
  refreshKey?: number;
  disabled?: boolean;
}

function when(value?: string | null): string {
  if (!value) return 'unknown time';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return 'unknown time';
  return parsed.toLocaleString();
}

/** One page of rows. The backend reports `total`, so paging is server-side. */
const PAGE_SIZE = 10;

function authLabel(item: EmailListItem): string {
  return item.auth_status === 'verified' ? 'Authentication verified' : 'Authentication unchecked';
}

export default function MailboxInbox({
  source,
  onInvestigate,
  investigatingUuid = null,
  refreshKey = 0,
  disabled = false,
}: MailboxInboxProps) {
  const [items, setItems] = useState<EmailListItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [error, setError] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    const active = new AbortController();
    setLoading(true);
    setError('');
    fetchEmailList({ limit: PAGE_SIZE, offset: page * PAGE_SIZE, source }, active.signal)
      .then((response) => {
        if (active.signal.aborted) return;
        setItems(response.items);
        setTotal(response.total);
      })
      .catch((cause: unknown) => {
        if (active.signal.aborted) return;
        setItems([]);
        setError(
          cause instanceof ApiError
            ? `Could not load the list: ${cause.message}`
            : 'Could not load the list.',
        );
      })
      .finally(() => {
        if (!active.signal.aborted) setLoading(false);
      });
    return () => active.abort();
  }, [refreshKey, reload, page, source]);

  // A refresh drops rows, so the last page can fall out of range. Falling back
  // to the first page is better than showing an empty list that still claims
  // there are messages.
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  useEffect(() => {
    if (page > 0 && page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);

  const firstRow = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const lastRow = Math.min(total, (page + 1) * PAGE_SIZE);

  return (
    <section className="mailbox-inbox" aria-label="Inbox list">
      <div className="mailbox-inbox__toolbar">
        <p className="surface-sub">
          {items === null
            ? 'Loading list'
            : total === 0
              ? 'No messages'
              : `${firstRow}–${lastRow} of ${total}`}
        </p>
        <button
          type="button"
          className="btn btn--ghost"
          onClick={() => setReload((value) => value + 1)}
          disabled={loading}
        >
          <RefreshCw aria-hidden="true" size={14} />
          Refresh
        </button>
      </div>

      {loading && (
        <p className="field-hint" role="status" aria-live="polite">
          <LoaderCircle aria-hidden="true" size={14} /> Loading…
        </p>
      )}

      {error && (
        <div className="feedback feedback--error" role="alert">
          <AlertTriangle aria-hidden="true" size={16} />
          <div>
            <strong>List unavailable</strong>
            <p>{error}</p>
          </div>
        </div>
      )}

      {!loading && !error && items !== null && items.length === 0 && (
        <p className="field-hint">
          {source === 'mailbox'
            ? 'No mail collected yet. Connect a mailbox to start collecting.'
            : 'No uploads yet. Upload an .eml file to investigate it.'}
        </p>
      )}

      {items !== null && items.length > 0 && (
        <ul className="mailbox-inbox__list">
          {items.map((item) => {
            const scored = typeof item.score === 'number';
            return (
              <li key={item.id} className="mailbox-inbox__item">
                <div className="mailbox-inbox__row">
                  <div className="mailbox-inbox__lead">
                    <span className="mailbox-inbox__subject">{item.subject || '(no subject)'}</span>
                    {/* One muted line instead of four competing chips: the
                        sender, when it arrived, and whether the receiving
                        server's verdict was usable. */}
                    <span className="mailbox-inbox__meta">
                      <span className="mailbox-inbox__from">
                        {item.from_display_name || item.from_address || 'unknown sender'}
                      </span>
                      <span className="mailbox-inbox__dot" aria-hidden="true" />
                      <span>{when(item.received_at)}</span>
                      <span className="mailbox-inbox__dot" aria-hidden="true" />
                      <span
                        className={
                          item.auth_status === 'verified'
                            ? 'mailbox-inbox__auth mailbox-inbox__auth--ok'
                            : 'mailbox-inbox__auth'
                        }
                      >
                        {authLabel(item)}
                      </span>
                    </span>
                  </div>

                  {/* A fixed verdict column keeps every row's score aligned. */}
                  <div className="mailbox-inbox__verdict">
                    {scored ? (
                      <>
                        <span className="mailbox-inbox__score">{item.score}<span className="mailbox-inbox__score-max">/100</span></span>
                        <span className={`mailbox-inbox__band mailbox-inbox__band--${item.risk_band ?? 'low'}`}>
                          {item.risk_band ?? 'low'}
                        </span>
                      </>
                    ) : (
                      <span className="mailbox-inbox__pending">Not investigated</span>
                    )}
                  </div>

                  <button
                    type="button"
                    className="btn btn--primary mailbox-inbox__action"
                    onClick={() => onInvestigate(item.id)}
                    disabled={disabled || investigatingUuid === item.id}
                    aria-label={
                      scored
                        ? `Open report for ${item.subject || 'this message'}`
                        : `Investigate ${item.subject || 'this message'}`
                    }
                  >
                    {investigatingUuid === item.id ? (
                      <LoaderCircle className="spin" aria-hidden="true" size={14} />
                    ) : scored ? (
                      <FileText aria-hidden="true" size={14} />
                    ) : (
                      <ShieldCheck aria-hidden="true" size={14} />
                    )}
                    {investigatingUuid === item.id ? 'Opening…' : scored ? 'View report' : 'Investigate'}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {pageCount > 1 && (
        <div className="mailbox-inbox__pager">
          <button
            type="button"
            className="btn btn--ghost"
            onClick={() => setPage((value) => Math.max(0, value - 1))}
            disabled={loading || page === 0}
            aria-label="Previous page"
          >
            <ChevronLeft aria-hidden="true" size={14} />
            Previous
          </button>
          <span className="mailbox-inbox__pager-status" aria-live="polite">
            Page {page + 1} of {pageCount}
          </span>
          <button
            type="button"
            className="btn btn--ghost"
            onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))}
            disabled={loading || page >= pageCount - 1}
            aria-label="Next page"
          >
            Next
            <ChevronRight aria-hidden="true" size={14} />
          </button>
        </div>
      )}
    </section>
  );
}
