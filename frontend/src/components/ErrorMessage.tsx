import type { ReactNode } from 'react';
import { AlertTriangle } from 'lucide-react';

interface ErrorMessageProps {
  /** Short plain-language heading, e.g. "Connection failed". */
  title: string;
  /** One or two plain sentences. Never technical detail or a stack trace. */
  message: string;
  tone?: 'error' | 'warning';
  onRetry?: () => void;
  retryLabel?: string;
  className?: string;
  children?: ReactNode;
}

/**
 * One error surface for the whole site.
 *
 * The text shown here is always a fixed, plain-language message (see
 * safeApiMessage). Technical detail (HTTP status, backend detail, exception
 * text) belongs in the browser console and server logs, never on the page.
 */
export default function ErrorMessage({
  title,
  message,
  tone = 'error',
  onRetry,
  retryLabel = 'Try again',
  className = '',
  children,
}: ErrorMessageProps) {
  return (
    <div
      className={`error-message error-message--${tone}${className ? ` ${className}` : ''}`}
      role="alert"
    >
      <AlertTriangle aria-hidden="true" size={17} />
      <div className="error-message__body">
        <strong className="error-message__title">{title}</strong>
        <p className="error-message__text">{message}</p>
        {children}
        {onRetry && (
          <button type="button" className="btn btn--ghost error-message__retry" onClick={onRetry}>
            {retryLabel}
          </button>
        )}
      </div>
    </div>
  );
}
