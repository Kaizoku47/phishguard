import { useEffect, useRef, useState } from 'react';
import { CheckCircle2, LoaderCircle, PlugZap, Unplug } from 'lucide-react';
import {
  ApiError,
  connectMailbox,
  disconnectMailbox,
  fetchMailboxFolders,
  fetchMailboxStatus,
  testMailboxConnection,
} from '../../api/client';
import type { MailboxConnectRequest, MailboxStatus, MailboxTestResult } from '../../api/types';
import MailboxModal from './MailboxModal';
import ErrorMessage from '../ErrorMessage';
import { logTechnicalError } from '../../utils/api-messages';

interface MailboxConnectionProps {
  /** Called after a connect or disconnect so the parent can refresh lists. */
  onChanged?: () => void;
  /**
   * Reports the real connection state, so the parent can decide whether the
   * collected mail is worth rendering. A credential test never calls this: a
   * test proves the login works, it does not make mail available.
   */
  onStatusChange?: (connected: boolean) => void;
  /**
   * Reports the whole status, so the parent can render the collected-mail panel
   * even when collection is failing. `connected` alone cannot say whether the
   * mailbox was never set up, has an unusable stored credential, or is stored
   * but failing to poll — and the inbox panel has to name the cause instead of
   * disappearing.
   */
  onStatus?: (status: MailboxStatus | null) => void;
  /**
   * Reports the folders this mailbox offers and the one being collected. The
   * inbox renders the picker, because changing folder changes which mail
   * belongs in the list - so the control belongs with the list.
   */
  onFoldersChange?: (folders: string[], current: string | null) => void;
  /**
   * Bumped when the folder changes elsewhere, so the card shows the folder
   * that is actually being collected rather than the one it fetched last.
   */
  refreshKey?: number;
}

/**
 * The card is a status panel, not a form.
 *
 * It answers one question - "am I connected, and to what?" - in a fixed-height
 * row beside the report card. The four-field form moved into a dialog: it was
 * 390px of content in a 330px card, so filling it in meant scrolling.
 */
export default function MailboxConnection({
  onChanged,
  onStatusChange,
  onStatus,
  onFoldersChange,
  refreshKey = 0,
}: MailboxConnectionProps) {
  const [status, setStatus] = useState<MailboxStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  // The dialog returns focus to whatever opened it. The modal cannot find that
  // element itself: by the time it unmounts, the button it should return to is
  // no longer the active element.
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  function openModal(trigger: HTMLButtonElement) {
    triggerRef.current = trigger;
    setModalOpen(true);
  }

  function closeModal() {
    setModalOpen(false);
    triggerRef.current?.focus();
    triggerRef.current = null;
  }

  useEffect(() => {
    const active = new AbortController();
    fetchMailboxStatus(active.signal)
      .then((value) => {
        if (active.signal.aborted) return;
        setStatus(value);
        onStatusChange?.(Boolean(value.connected));
        onStatus?.(value);
      })
      .catch(() => {
        if (active.signal.aborted) return;
        setStatus(null);
        onStatusChange?.(false);
        onStatus?.(null);
      });
    return () => active.abort();
  }, [refreshKey]);

  // The folder list belongs to the inbox, but this card owns the credential
  // it is read with, so it fetches the list and passes it up.
  useEffect(() => {
    if (!status?.connected) {
      onFoldersChange?.([], null);
      return;
    }
    const active = new AbortController();
    fetchMailboxFolders(active.signal)
      .then((value) => {
        if (active.signal.aborted) return;
        const folders = Array.isArray(value?.folders) ? value.folders : [];
        onFoldersChange?.(folders, value?.current ?? status?.folder ?? null);
      })
      .catch(() => {
        if (!active.signal.aborted) onFoldersChange?.([], null);
      });
    return () => active.abort();
  }, [status?.connected, status?.folder]);

  async function handleConnect(request: MailboxConnectRequest) {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const updated = await connectMailbox({
        host: request.host.trim(),
        user: request.user.trim(),
        app_password: request.app_password,
        folder: 'INBOX',
        authserv_ids: request.authserv_ids?.trim() ?? '',
      });
      setStatus(updated);
      setModalOpen(false);
      setNotice('Connected. New mail is pulled automatically from now on.');
      onStatusChange?.(true);
      onStatus?.(updated);
      onChanged?.();
    } catch (cause) {
      // The dialog shows the reason inline, so rethrow for it to catch.
      if (cause instanceof ApiError) {
        setError(cause.message);
      } else {
        logTechnicalError('mailbox connect failed', cause);
        setError('The mailbox could not be connected. Check the details and try again.');
      }
      throw cause;
    } finally {
      setBusy(false);
    }
  }

  async function handleTest(request: MailboxConnectRequest): Promise<MailboxTestResult> {
    if (busy) throw new Error('A connection attempt is already running.');
    setBusy(true);
    try {
      const result = await testMailboxConnection({
        host: request.host.trim(),
        user: request.user.trim(),
        app_password: request.app_password,
        folder: 'INBOX',
        authserv_ids: request.authserv_ids?.trim() ?? '',
      });
      return result;
    } finally {
      setBusy(false);
    }
  }

  async function handleDisconnect() {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await disconnectMailbox();
      const cleared: MailboxStatus = {
        enabled: false,
        connected: false,
        host: null,
        port: null,
        user: null,
        folder: null,
        authserv_ids: null,
        poll_seconds: status?.poll_seconds ?? 60,
        failure_reason: 'not_configured',
        failure_detail:
          'No mailbox is configured. Connect one to start collecting mail for investigation.',
      };
      setStatus(cleared);
      setNotice('Disconnected. The stored password was deleted.');
      onStatusChange?.(false);
      onStatus?.(cleared);
      onChanged?.();
    } catch (cause) {
      if (cause instanceof ApiError) {
        setError(cause.message);
      } else {
        logTechnicalError('mailbox disconnect failed', cause);
        setError('The mailbox could not be disconnected. Try again.');
      }
    } finally {
      setBusy(false);
    }
  }

  const connected = Boolean(status?.connected);
  // A stored mailbox whose collection failed is still connected: the credential
  // is on disk and accepted. The panel shows both facts rather than pretending
  // nothing is configured.
  const collectionFailed = connected && Boolean(status?.failure_reason);
  const neverConfigured = !connected && status?.failure_reason === 'not_configured';
  const broken = !connected && Boolean(status?.failure_reason) && !neverConfigured;

  return (
    <section className="mailbox-connect" aria-label="Connection status">
      {connected ? (
        <>
          <div className="mailbox-connect__state">
            <span
              className={collectionFailed ? 'status-dot status-dot--warn' : 'status-dot status-dot--ok'}
              aria-hidden="true"
            />
            <div>
              <strong className="mailbox-connect__host">{status?.host}</strong>
              <p className="mailbox-connect__facts">
                {status?.user} · folder {status?.folder} · checked every {status?.poll_seconds}s
              </p>
              {status?.authserv_ids ? (
                <p className="mailbox-connect__trust">
                  <CheckCircle2 aria-hidden="true" size={13} />
                  Trusted authentication server: {status.authserv_ids}
                </p>
              ) : (
                <p className="mailbox-connect__trust mailbox-connect__trust--none">
                  No trusted authentication server, so SPF, DKIM and DMARC stay unverified.
                </p>
              )}
              {collectionFailed && (
                <ErrorMessage
                  tone="warning"
                  title="Mail collection failed"
                  message={status?.failure_detail ?? 'The last collection attempt failed.'}
                />
              )}
            </div>
          </div>
          <div className="mailbox-connect__actions">
            <button
              type="button"
              className="btn btn--ghost"
              onClick={(event) => openModal(event.currentTarget)}
              disabled={busy}
            >
              Settings
            </button>
            <button type="button" className="btn btn--ghost" onClick={handleDisconnect} disabled={busy}>
              {busy ? (
                <LoaderCircle className="spin" aria-hidden="true" size={14} />
              ) : (
                <Unplug aria-hidden="true" size={14} />
              )}
              Disconnect
            </button>
          </div>
        </>
      ) : (
        <>
          <div className="mailbox-connect__state">
            <span
              className={broken ? 'status-dot status-dot--warn' : 'status-dot'}
              aria-hidden="true"
            />
            <div>
              {/* Three states read differently: never set up, a stored
                  credential that cannot be used, and a transient failure. */}
              <strong className="mailbox-connect__host">
                {broken ? 'Connected, but not usable' : 'Not connected'}
              </strong>
              {broken ? (
                <ErrorMessage
                  tone="warning"
                  title="Mailbox not usable"
                  message={status?.failure_detail ?? 'The stored mailbox cannot be used. Reconnect it.'}
                />
              ) : (
                <p className="mailbox-connect__facts">
                  Connect a mailbox to collect mail for investigation. PHISHGUARD polls it over
                  IMAPS and never opens a link or attachment.
                </p>
              )}
            </div>
          </div>
          <div className="mailbox-connect__actions">
            <button
              type="button"
              className="btn btn--primary"
              onClick={(event) => openModal(event.currentTarget)}
              disabled={busy}
            >
              <PlugZap aria-hidden="true" size={14} /> Connect mailbox
            </button>
          </div>
        </>
      )}

      {notice && (
        <div className="feedback feedback--success" role="status" aria-live="polite">
          <CheckCircle2 aria-hidden="true" size={16} />
          <div>
            <strong>Done</strong>
            <p>{notice}</p>
          </div>
        </div>
      )}

      {error && !modalOpen && <ErrorMessage title="Connection failed" message={error} />}

      <MailboxModal
        open={modalOpen}
        busy={busy}
        onClose={closeModal}
        onConnect={handleConnect}
        onTest={handleTest}
        initial={
          status
            ? {
                host: status.host ?? '',
                user: status.user ?? '',
                folder: status.folder ?? 'INBOX',
                authserv_ids: status.authserv_ids ?? '', 
              }
            : undefined
        }
      />
    </section>
  );
}
