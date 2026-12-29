import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { CheckCircle2, Eye, EyeOff, LoaderCircle, PlugZap, X } from 'lucide-react';
import type { MailboxConnectRequest, MailboxTestResult } from '../../api/types';
import { ApiError } from '../../api/client';
import { logTechnicalError } from '../../utils/api-messages';
import ErrorMessage from '../ErrorMessage';

// INBOX is the initial choice. After a successful test, the server's actual
// folder list replaces it, so the operator never has to guess IMAP names.
const EMPTY_FORM: MailboxConnectRequest = {
  host: 'imap.gmail.com',
  user: '',
  app_password: '',
  port: 993,
  folder: 'INBOX',
  authserv_ids: '',
};

/**
 * ApiError.message is already a plain, approved sentence (the API client maps
 * it and logs the technical detail). Unknown failures get a generic sentence.
 */
function connectionMessage(caught: unknown, action: 'test' | 'connect'): string {
  if (caught instanceof ApiError) return caught.message;
  logTechnicalError(`mailbox ${action} failed`, caught);
  return action === 'test'
    ? 'The connection could not be tested. Try again.'
    : 'The mailbox could not be connected. Check the details and try again.';
}

type TestState =
  | { status: 'idle' }
  | { status: 'testing' }
  | { status: 'ok'; result: MailboxTestResult }
  | { status: 'error'; message: string };

export interface MailboxModalProps {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onConnect: (request: MailboxConnectRequest) => Promise<void>;
  onTest: (request: MailboxConnectRequest) => Promise<MailboxTestResult>;
  initial?: Partial<MailboxConnectRequest>;
}

/**
 * The connection form lives in a dialog, not in the card.
 *
 * The card answers one question - "am I connected, and to what?" - and stays
 * short. The form is four fields plus a hint, which never fitted beside the
 * report card without scrolling, so it gets its own surface.
 */
export default function MailboxModal({
  open,
  busy,
  onClose,
  onConnect,
  onTest,
  initial,
}: MailboxModalProps) {
  const [form, setForm] = useState<MailboxConnectRequest>({ ...EMPTY_FORM, ...initial });
  const [test, setTest] = useState<TestState>({ status: 'idle' });
  const [passwordVisible, setPasswordVisible] = useState(false);
  const dialogRef = useRef<HTMLDivElement>(null);
  const firstFieldRef = useRef<HTMLInputElement>(null);
  const restoreFocusRef = useRef<HTMLElement | null>(null);

  // The initial values are read once, when the dialog opens. Depending on the
  // `initial` object identity would re-run this effect on every parent render
  // and wipe the form while the operator is typing in it.
  const initialRef = useRef(initial);
  initialRef.current = initial;

  useEffect(() => {
    if (!open) return;
    setForm({ ...EMPTY_FORM, ...initialRef.current });
    setTest({ status: 'idle' });
    setPasswordVisible(false);
    restoreFocusRef.current = document.activeElement as HTMLElement | null;
    firstFieldRef.current?.focus();
    return () => {
      restoreFocusRef.current?.focus?.();
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.stopPropagation();
        onClose();
        return;
      }
      if (event.key !== 'Tab') return;
      // Keep focus inside the dialog: a modal that leaks focus to the page
      // behind it is not a modal.
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])',
      );
      if (!focusable || focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown, true);
    return () => document.removeEventListener('keydown', onKeyDown, true);
  }, [open, onClose]);

  if (!open) return null;

  const update = (patch: Partial<MailboxConnectRequest>) => {
    setForm((current) => ({ ...current, ...patch }));
    // A changed credential invalidates the previous test result.
    setTest({ status: 'idle' });
  };

  async function handleTest() {
    setTest({ status: 'testing' });
    try {
      const result = await onTest(form);
      setTest({ status: 'ok', result });
    } catch (caught) {
      setTest({ status: 'error', message: connectionMessage(caught, 'test') });
    }
  }

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    try {
      await onConnect(form);
    } catch (caught) {
      setTest({ status: 'error', message: connectionMessage(caught, 'connect') });
    }
  }

  return createPortal(
    <div
      className="modal-scrim"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="mailbox-modal-title"
        ref={dialogRef}
      >
        <div className="modal-head">
          <h2 className="modal-title" id="mailbox-modal-title">
            Connect a mailbox
          </h2>
          <button type="button" className="icon-button" onClick={onClose} aria-label="Close">
            <X aria-hidden="true" size={16} />
          </button>
        </div>

        <form className="modal-body" onSubmit={handleSubmit}>
          <div className="modal-fields">
            <div className="modal-field">
              <label className="field-label" htmlFor="mailbox-host">
                Mail server
              </label>
              <div className="field-shell field-shell--plain">
                <input
                  id="mailbox-host"
                  ref={firstFieldRef}
                  className="input"
                  value={form.host}
                  onChange={(event) => update({ host: event.target.value })}
                  placeholder="imap.gmail.com"
                  autoComplete="off"
                  spellCheck={false}
                  required
                />
              </div>
            </div>

            <div className="modal-field">
              <label className="field-label" htmlFor="mailbox-user">
                Email address
              </label>
              <div className="field-shell field-shell--plain">
                <input
                  id="mailbox-user"
                  className="input"
                  type="email"
                  value={form.user}
                  onChange={(event) => update({ user: event.target.value })}
                  placeholder="you@example.com"
                  autoComplete="username"
                  required
                />
              </div>
            </div>

            <div className="modal-field">
              <label className="field-label" htmlFor="mailbox-password">
                App password
              </label>
              {/* The reveal button sits inside the field so the input keeps the
                  full width of the column and the layout does not shift when
                  the password is shown. Every field in this dialog uses the
                  same bordered shell, so the form reads as one thing. */}
              <div className="field-shell">
                <input
                  id="mailbox-password"
                  className="input"
                  type={passwordVisible ? 'text' : 'password'}
                  value={form.app_password}
                  onChange={(event) => update({ app_password: event.target.value })}
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  className="field-shell__toggle"
                  onClick={() => setPasswordVisible((current) => !current)}
                  aria-label={passwordVisible ? 'Hide password' : 'Show password'}
                  aria-pressed={passwordVisible}
                  title={passwordVisible ? 'Hide password' : 'Show password'}
                >
                  {passwordVisible ? (
                    <EyeOff aria-hidden="true" size={15} />
                  ) : (
                    <Eye aria-hidden="true" size={15} />
                  )}
                </button>
              </div>
            </div>

            <div className="modal-field modal-field--wide">
              <label className="field-label" htmlFor="mailbox-authserv">
                Trusted authentication server <span className="field-optional">(optional)</span>
              </label>
              <div className="field-shell field-shell--plain">
                <input
                  id="mailbox-authserv"
                  className="input"
                  value={form.authserv_ids ?? ''}
                  onChange={(event) => update({ authserv_ids: event.target.value })}
                  placeholder="mx.google.com"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <p className="field-hint">
                The exact name your provider writes in its Authentication-Results header. Only a
                provider validated by PHISHGUARD can produce scored evidence; otherwise it stays
                unverified.
              </p>
            </div>
          </div>

          <details className="modal-help">
            <summary>Where do I get an app password?</summary>
            <p>
              Use an <strong>app password</strong> from your mail provider, not your normal
              password. Gmail: Account → Security → 2-Step Verification → App passwords. Outlook
              and Microsoft 365 do not allow app passwords; those need OAuth.
            </p>
          </details>

          {(test.status === 'testing' || test.status === 'ok') && (
            <div className="modal-result" role="status" aria-live="polite">
              {test.status === 'testing' && (
                <>
                  <LoaderCircle className="spin" aria-hidden="true" size={15} />
                  Testing the connection…
                </>
              )}
              {test.status === 'ok' && (
                <>
                  <CheckCircle2 aria-hidden="true" size={15} />
                  <span>
                    Connection successful — {test.result.host} accepted these credentials.
                    Nothing is saved until you press Connect.
                  </span>
                </>
              )}
            </div>
          )}
          {test.status === 'error' && (
            <ErrorMessage
              className="modal-result--error"
              title="Connection failed"
              message={test.message}
            />
          )}

          <div className="modal-actions">
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => void handleTest()}
              disabled={busy || test.status === 'testing'}
            >
              {test.status === 'testing' ? (
                <LoaderCircle className="spin" aria-hidden="true" size={15} />
              ) : (
                <PlugZap aria-hidden="true" size={15} />
              )}
              Test connection
            </button>
            <button type="submit" className="btn btn--primary" disabled={busy}>
              {busy && <LoaderCircle className="spin" aria-hidden="true" size={15} />}
              Connect
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body,
  );
}
