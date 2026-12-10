import { useEffect, useState, type FormEvent } from 'react';
import { AlertTriangle, CheckCircle2, Inbox, LoaderCircle, PlugZap, Unplug } from 'lucide-react';
import { ApiError, connectMailbox, disconnectMailbox, fetchMailboxStatus } from '../../api/client';
import type { MailboxStatus } from '../../api/types';

interface MailboxConnectionProps {
  /** Called after a connect or disconnect so the parent can refresh lists. */
  onChanged?: () => void;
}

const EMPTY_FORM = {
  host: '',
  user: '',
  app_password: '',
  folder: 'INBOX',
  authserv_ids: '',
};

export default function MailboxConnection({ onChanged }: MailboxConnectionProps) {
  const [status, setStatus] = useState<MailboxStatus | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    const active = new AbortController();
    fetchMailboxStatus(active.signal)
      .then((value) => {
        if (!active.signal.aborted) setStatus(value);
      })
      .catch(() => {
        if (!active.signal.aborted) setStatus(null);
      });
    return () => active.abort();
  }, []);

  async function handleConnect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const updated = await connectMailbox({
        host: form.host.trim(),
        user: form.user.trim(),
        app_password: form.app_password,
        folder: form.folder.trim() || 'INBOX',
        authserv_ids: form.authserv_ids.trim(),
      });
      setStatus(updated);
      setForm(EMPTY_FORM);
      setNotice('Connected. New mail is pulled automatically from now on.');
      onChanged?.();
    } catch (cause) {
      setError(
        cause instanceof ApiError
          ? cause.message
          : 'The mailbox could not be connected. Check the details and retry.',
      );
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
      setStatus((current) => (current ? { ...current, connected: false, enabled: false } : current));
      setNotice('Disconnected. The stored password was deleted.');
      onChanged?.();
    } catch (cause) {
      setError(
        cause instanceof ApiError ? cause.message : 'The mailbox could not be disconnected.',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="mailbox-connect" aria-label="Connection details">
      <div className="mailbox-inbox__header">
        <h3>
          <Inbox aria-hidden="true" size={16} /> Mailbox
        </h3>
        {status?.connected && (
          <button type="button" className="btn btn--ghost" onClick={handleDisconnect} disabled={busy}>
            <Unplug aria-hidden="true" size={14} /> Disconnect
          </button>
        )}
      </div>

      {status?.connected ? (
        <div className="feedback feedback--success" role="status">
          <CheckCircle2 aria-hidden="true" size={16} />
          <div>
            <strong>Connected to {status.host}</strong>
            <p>
              {status.user} · folder {status.folder} · checked every {status.poll_seconds}s.
              {status.authserv_ids
                ? ` Trusted authentication server: ${status.authserv_ids}.`
                : ' No trusted authentication server is configured, so SPF/DKIM/DMARC stay unverified.'}
            </p>
          </div>
        </div>
      ) : (
        <form className="mailbox-connect__form" onSubmit={handleConnect}>
          <p className="field-hint">
            Use an <strong>app password</strong> from your mail provider, not your normal
            password. Gmail: Account → Security → 2-Step Verification → App passwords.
            Outlook and Microsoft 365 do not allow app passwords; those need OAuth.
          </p>

          <label className="field-label" htmlFor="mailbox-host">
            Mail server
          </label>
          <input
            id="mailbox-host"
            className="input"
            value={form.host}
            onChange={(event) => setForm({ ...form, host: event.target.value })}
            placeholder="imap.fastmail.com"
            autoComplete="off"
            spellCheck={false}
            required
          />

          <label className="field-label" htmlFor="mailbox-user">
            Email address
          </label>
          <input
            id="mailbox-user"
            className="input"
            type="email"
            value={form.user}
            onChange={(event) => setForm({ ...form, user: event.target.value })}
            placeholder="you@example.com"
            autoComplete="username"
            required
          />

          <label className="field-label" htmlFor="mailbox-password">
            App password
          </label>
          <input
            id="mailbox-password"
            className="input"
            type="password"
            value={form.app_password}
            onChange={(event) => setForm({ ...form, app_password: event.target.value })}
            autoComplete="current-password"
            required
          />

          <label className="field-label" htmlFor="mailbox-authserv">
            Trusted authentication server (optional)
          </label>
          <input
            id="mailbox-authserv"
            className="input"
            value={form.authserv_ids}
            onChange={(event) => setForm({ ...form, authserv_ids: event.target.value })}
            placeholder="mx.google.com"
            autoComplete="off"
            spellCheck={false}
          />
          <p className="field-hint">
            The exact name your provider writes in its Authentication-Results header. Only a
            provider validated by PHISHGUARD can produce scored evidence; otherwise it stays
            unverified.
          </p>

          <button type="submit" className="btn btn--primary" disabled={busy}>
            {busy ? <LoaderCircle aria-hidden="true" size={15} /> : <PlugZap aria-hidden="true" size={15} />}
            {busy ? 'Connecting…' : 'Connect mailbox'}
          </button>
        </form>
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

      {error && (
        <div className="feedback feedback--error" role="alert">
          <AlertTriangle aria-hidden="true" size={16} />
          <div>
            <strong>Connection failed</strong>
            <p>{error}</p>
          </div>
        </div>
      )}
    </section>
  );
}
