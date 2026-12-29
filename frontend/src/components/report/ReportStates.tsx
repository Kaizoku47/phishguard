import { SearchX } from 'lucide-react';
import type { ApiError } from '../../api/client';
import { safeApiMessage } from '../../utils/api-messages';
import ErrorMessage from '../ErrorMessage';

export function ReportLoadingState({ uuid, onCancel }: { uuid: string; onCancel: () => void }) {
  return (
    <section
      className="report-state report-state--loading report-skeleton enter"
      aria-live="polite"
      aria-busy="true"
      role="status"
    >
      <div className="report-skeleton__head">
        <div>
          <h3 className="surface-title">Retrieving report</h3>
          <p className="surface-sub">Evidence {uuid}</p>
        </div>
        <button type="button" className="btn btn--ghost" onClick={onCancel}>
          Cancel
        </button>
      </div>
      <div className="report-skeleton__body" aria-hidden="true">
        <span className="skeleton skeleton--line" style={{ width: '38%' }} />
        <div className="report-skeleton__row">
          <span className="skeleton skeleton--score" />
          <span className="skeleton skeleton--button" />
        </div>
        <span className="skeleton skeleton--line" style={{ width: '68%' }} />
        <span className="skeleton skeleton--line" style={{ width: '52%' }} />
        <div className="report-skeleton__counts">
          <span className="skeleton skeleton--block" />
          <span className="skeleton skeleton--block" />
          <span className="skeleton skeleton--block" />
          <span className="skeleton skeleton--block" />
        </div>
        <span className="skeleton skeleton--line" style={{ width: '94%' }} />
        <span className="skeleton skeleton--line" style={{ width: '82%' }} />
        <span className="skeleton skeleton--line" style={{ width: '58%' }} />
      </div>
    </section>
  );
}

export function ReportErrorState({
  uuid,
  error,
  onRetry,
  onClear,
}: {
  uuid: string;
  error: ApiError;
  onRetry: () => void;
  onClear: () => void;
}) {
  return (
    <section className="report-state report-state--error enter">
      <ErrorMessage
        title="Report unavailable"
        message={safeApiMessage(error.status, error.kind, error.detail)}
      >
        <p className="surface-sub">Evidence {uuid}</p>
        <div className="actions">
          <button type="button" className="btn btn--primary" onClick={onRetry}>
            Retry
          </button>
          <button type="button" className="btn btn--ghost" onClick={onClear}>
            Clear
          </button>
        </div>
      </ErrorMessage>
    </section>
  );
}

export function EmptyReportState() {
  return (
    <section className="report-state report-state--empty">
      <SearchX aria-hidden="true" size={22} color="var(--muted)" />
      <div>
        <h3 className="surface-title">No report loaded</h3>
        <p className="surface-sub">Enter an evidence UUID above to retrieve its stored report.</p>
      </div>
    </section>
  );
}
