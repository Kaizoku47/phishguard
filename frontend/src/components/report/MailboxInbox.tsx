import { useEffect, useState } from 'react';
import { AlertTriangle, LoaderCircle, Mail, RefreshCw } from 'lucide-react';
import { ApiError, fetchEmailList } from '../../api/client';
import type { EmailListItem } from '../../api/types';

interface MailboxInboxProps {
  /** Load an investigation report for the chosen evidence id. */
  onSelect: (uuid: string) => void;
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

function authLabel(item: EmailListItem): string {
  return item.auth_status === 'verified' ? 'Authentication verified' : 'Authentication unchecked';
}

export default function MailboxInbox({ onSelect, refreshKey = 0, disabled = false }: MailboxInboxProps) {
  const [items, setItems] = useState<EmailListItem[] | null>(null);
  const [error, setError] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    const active = new AbortController();
    setLoading(true);
    setError('');
    fetchEmailList({ limit: 25 }, active.signal)
      .then((response) => {
        if (!active.signal.aborted) setItems(response.items);
      })
      .catch((cause: unknown) => {
        if (active.signal.aborted) return;
        setItems([]);
        setError(
          cause instanceof ApiError
            ? `Could not load stored investigations: ${cause.message}`
            : 'Could not load stored investigations.',
        );
      })
      .finally(() => {
        if (!active.signal.aborted) setLoading(false);
      });
    return () => active.abort();
  }, [refreshKey, reload]);

  return (
    <section className="mailbox-inbox" aria-label="Stored investigations">
      <div className="mailbox-inbox__header">
        <h3>
          <Mail aria-hidden="true" size={16} /> Stored investigations
        </h3>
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
          Nothing stored yet. Upload a message, or enable mailbox ingestion to pull mail automatically.
        </p>
      )}

      {items !== null && items.length > 0 && (
        <ul className="mailbox-inbox__list">
          {items.map((item) => (
            <li key={item.id} className="mailbox-inbox__item">
              <button
                type="button"
                className="mailbox-inbox__row"
                onClick={() => onSelect(item.id)}
                disabled={disabled}
              >
                <span className="mailbox-inbox__subject">{item.subject || '(no subject)'}</span>
                <span className="mailbox-inbox__from">
                  {item.from_display_name || item.from_address || 'unknown sender'}
                </span>
                <span className="mailbox-inbox__meta">
                  <span className={`status-chip status-chip--${item.source === 'mailbox' ? 'ready' : 'neutral'}`}>
                    {item.source === 'mailbox' ? 'From mailbox' : 'Uploaded'}
                  </span>
                  <span className="status-chip status-chip--neutral">{authLabel(item)}</span>
                  <span className="mailbox-inbox__when">{when(item.received_at)}</span>
                  {typeof item.score === 'number' && (
                    <span className="mailbox-inbox__score">
                      {item.score}/100 {item.risk_band ? `· ${item.risk_band}` : ''}
                    </span>
                  )}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
