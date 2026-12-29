import { useEffect, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  FileText,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ApiError, fetchEmailList } from '../../api/client';
import type { EmailListItem } from '../../api/types';
import { logTechnicalError, safeApiMessage } from '../../utils/api-messages';
import ErrorMessage from '../ErrorMessage';

interface MailboxInboxProps {
  /** Which origin this list shows. The two panels never mix. */
  source: 'upload' | 'mailbox';
  /** Investigate an unscored message, then load its report into the card. */
  onInvestigate: (uuid: string) => void;
  /** Load an investigated message into the report card. */
  onOpenReport?: (uuid: string) => void;
  /** Open the full report page for an investigated message. */
  onViewReport?: (uuid: string) => void;
  /** Message shown in the report card, so its row can be highlighted. */
  activeUuid?: string | null;
  /** Evidence id currently being investigated, so its row can show progress. */
  investigatingUuid?: string | null;
  /** Bumped when the parent wants a fresh list. */
  refreshKey?: number;
  disabled?: boolean;
  /**
   * Restrict the list to one IMAP folder. The card owns this because changing
   * folder changes which mail belongs in the list.
   */
  folder?: string | null;
  /** Folders to offer, and the control that switches between them. */
  folderOptions?: string[];
  onFolderChange?: (folder: string) => void;
}

function when(value?: string | null): string {
  if (!value) return 'unknown time';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return 'unknown time';
  return parsed.toLocaleString();
}

/** One page of rows. The backend reports `total`, so paging is server-side. */
const PAGE_SIZE = 10;

type StatusFilter = 'all' | 'investigated' | 'uninvestigated';
type LabelFilter = 'all' | 'malicious' | 'safe' | 'none';

/** Placeholder rows shown while the list loads, sized to fit one page. */
const SKELETON_ROWS = [0, 1, 2, 3, 4];

function authLabel(item: EmailListItem): string {
  return item.auth_status === 'verified' ? 'Authentication verified' : 'Authentication unchecked';
}

export default function MailboxInbox({
  source,
  onInvestigate,
  onOpenReport,
  onViewReport,
  activeUuid = null,
  investigatingUuid = null,
  refreshKey = 0,
  disabled = false,
  folder = null,
  folderOptions,
  onFolderChange,
}: MailboxInboxProps) {
  const [items, setItems] = useState<EmailListItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [error, setError] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [reload, setReload] = useState(0);
  // Which list the rows currently on screen belong to. A refresh of the same
  // list keeps the rows; a folder or page change shows the skeleton instead.
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const [skeletonVisible, setSkeletonVisible] = useState(false);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [labelFilter, setLabelFilter] = useState<LabelFilter>('all');

  // A new folder or filter is a new list: page 3 of the old list means nothing
  // here. Reset during render so the very first fetch uses page 0.
  const [lastFolder, setLastFolder] = useState(folder);
  const [lastFilter, setLastFilter] = useState(statusFilter);
  const [lastLabelFilter, setLastLabelFilter] = useState(labelFilter);
  if (folder !== lastFolder || statusFilter !== lastFilter || labelFilter !== lastLabelFilter) {
    setLastFolder(folder);
    setLastFilter(statusFilter);
    setLastLabelFilter(labelFilter);
    setPage(0);
  }

  const requestKey = `${source}|${folder ?? ''}|${statusFilter}|${labelFilter}|${page}`;

  useEffect(() => {
    const active = new AbortController();
    setLoading(true);
    setError('');
    fetchEmailList(
      {
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
        source,
        ...(folder ? { folder } : {}),
        ...(statusFilter === 'all'
          ? {}
          : { investigated: statusFilter === 'investigated' }),
        ...(labelFilter === 'all' ? {} : { verdict: labelFilter }),
      },
      active.signal,
    )
      .then((response) => {
        if (active.signal.aborted) return;
        setItems(response.items);
        setTotal(response.total);
        setLoadedKey(requestKey);
      })
      .catch((cause: unknown) => {
        if (active.signal.aborted) return;
        setItems([]);
        setLoadedKey(requestKey);
        if (cause instanceof ApiError) {
          setError(cause.message);
        } else {
          logTechnicalError('inbox list failed', cause);
          setError(safeApiMessage(null, 'server'));
        }
      })
      .finally(() => {
        if (!active.signal.aborted) setLoading(false);
      });
    return () => active.abort();
    // requestKey is derived from these values.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshKey, reload, page, source, folder, statusFilter, labelFilter]);

  // The list on screen does not match the requested one (new folder or page).
  const stale = loadedKey !== requestKey;
  const needsSkeleton = items === null || (loading && stale);

  // Wait a moment before showing the skeleton. A fast answer should not flash
  // a skeleton for one frame; a slow one shows it after the delay.
  useEffect(() => {
    if (!needsSkeleton) {
      setSkeletonVisible(false);
      return;
    }
    const timer = window.setTimeout(() => setSkeletonVisible(true), 120);
    return () => window.clearTimeout(timer);
  }, [needsSkeleton]);

  const showSkeleton = needsSkeleton && skeletonVisible;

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
        <div className="mailbox-inbox__filters">
          {folderOptions && folderOptions.length > 0 && onFolderChange && (
            <label className="mailbox-inbox__folder">
              <span className="field-label">Folder</span>
              <div className="field-shell field-shell--plain">
                <select
                  className="input"
                  value={folder ?? folderOptions[0]}
                  onChange={(event) => onFolderChange(event.target.value)}
                  aria-label="Folder to list"
                >
                  {folderOptions.map((option) => (
                    <option key={option} value={option}>{option}</option>
                  ))}
                </select>
              </div>
            </label>
          )}
          <label className="mailbox-inbox__folder">
            <span className="field-label">Status</span>
            <div className="field-shell field-shell--plain">
              <select
                className="input"
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value as StatusFilter)}
                aria-label="Filter by investigation state"
              >
                <option value="all">All messages</option>
                <option value="investigated">Investigated</option>
                <option value="uninvestigated">Not investigated</option>
              </select>
            </div>
          </label>
          <label className="mailbox-inbox__folder">
            <span className="field-label">Label</span>
            <div className="field-shell field-shell--plain">
              <select
                className="input"
                value={labelFilter}
                onChange={(event) => setLabelFilter(event.target.value as LabelFilter)}
                aria-label="Filter by label"
              >
                <option value="all">All labels</option>
                <option value="malicious">Phishing</option>
                <option value="safe">Safe</option>
                <option value="none">No label</option>
              </select>
            </div>
          </label>
        </div>
        <div className="mailbox-inbox__actions">
          <p className="surface-sub mailbox-inbox__count">
            {stale || items === null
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
      </div>

      {showSkeleton && (
        <div className="mailbox-skeleton" role="status" aria-live="polite" aria-busy="true">
          <span className="sr-only">Loading list…</span>
          <ul className="mailbox-inbox__list mailbox-skeleton__list" aria-hidden="true">
            {SKELETON_ROWS.map((row) => (
              <li key={row} className="mailbox-inbox__item">
                <div className="mailbox-inbox__row">
                  <div className="mailbox-inbox__lead">
                    <span
                      className="skeleton skeleton--line"
                      style={{ width: `${70 - row * 6}%` }}
                    />
                    <span
                      className="skeleton skeleton--line skeleton--meta"
                      style={{ width: `${46 + row * 5}%` }}
                    />
                  </div>
                  <div className="mailbox-inbox__verdict">
                    <span className="skeleton skeleton--chip" />
                  </div>
                  <span className="skeleton skeleton--button" />
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {error && <ErrorMessage title="List unavailable" message={error} />}

      {!stale && !error && items !== null && items.length === 0 && (
        <p className="field-hint">
          {statusFilter === 'all' && labelFilter === 'all'
            ? source === 'mailbox'
              ? 'No mail collected yet. Connect a mailbox to start collecting.'
              : 'No uploads yet. Upload an .eml file to investigate it.'
            : 'No messages match this filter.'}
        </p>
      )}

      {!stale && !error && items !== null && items.length > 0 && (
        <ul className="mailbox-inbox__list">
          {items.map((item) => {
            const combined =
              typeof item.combined_score === 'number' ? item.combined_score : item.score;
            const band = item.combined_band ?? item.risk_band ?? 'low';
            const scored = typeof combined === 'number';
            const labelClass =
              item.analyst_verdict === 'malicious'
                ? ' mailbox-inbox__item--phishing'
                : item.analyst_verdict === 'safe'
                  ? ' mailbox-inbox__item--safe'
                  : '';
            const activeClass = activeUuid === item.id ? ' is-active' : '';
            const openRow = () => {
              if (disabled || investigatingUuid === item.id) return;
              if (scored) onOpenReport?.(item.id);
              else onInvestigate(item.id);
            };
            const verdictLabel =
              item.analyst_verdict === 'malicious'
                ? 'Phishing'
                : item.analyst_verdict === 'safe'
                  ? 'Safe'
                  : null;
            return (
              <li key={item.id} className={`mailbox-inbox__item${labelClass}${activeClass}`}>
                <div
                  className="mailbox-inbox__row is-clickable"
                  onClick={openRow}
                >
                  <div className="mailbox-inbox__lead">
                    <button
                      type="button"
                      className="mailbox-inbox__subject mailbox-inbox__subject-button"
                      onClick={(event) => {
                        event.stopPropagation();
                        openRow();
                      }}
                      disabled={disabled || investigatingUuid === item.id}
                      aria-label={
                        scored
                          ? `Open report for ${item.subject || 'this message'}`
                          : undefined
                      }
                    >
                      {item.subject || '(no subject)'}
                    </button>
                    {/* One muted line instead of four competing chips: the
                        sender, when it arrived, and whether the receiving
                        server's verdict was usable. */}
                    <span className="mailbox-inbox__meta">
                      {verdictLabel && (
                        <span
                          className={`mailbox-inbox__label mailbox-inbox__label--${item.analyst_verdict === 'malicious' ? 'phishing' : 'safe'}`}
                        >
                          {item.analyst_verdict === 'malicious' ? (
                            <ShieldAlert aria-hidden="true" size={12} />
                          ) : (
                            <ShieldCheck aria-hidden="true" size={12} />
                          )}
                          {verdictLabel}
                        </span>
                      )}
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
                        <span className="mailbox-inbox__score">{combined}<span className="mailbox-inbox__score-max">/100</span></span>
                        <span className={`mailbox-inbox__band mailbox-inbox__band--${band}`}>
                          {band}
                        </span>
                      </>
                    ) : (
                      <span className="mailbox-inbox__pending">Not investigated</span>
                    )}
                  </div>

                  <button
                    type="button"
                    className={`btn ${scored ? 'btn--ghost' : 'btn--primary'} mailbox-inbox__action`}
                    onClick={(event) => {
                      event.stopPropagation();
                      if (scored) onViewReport?.(item.id);
                      else onInvestigate(item.id);
                    }}
                    disabled={disabled || investigatingUuid === item.id}
                    aria-label={
                      scored
                        ? `View report for ${item.subject || 'this message'}`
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
