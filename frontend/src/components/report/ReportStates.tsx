import { AlertTriangle, LoaderCircle, SearchX } from 'lucide-react';
import type { ApiError } from '../../api/client';
import { safeApiMessage } from '../../utils/api-messages';

export function ReportLoadingState({ uuid, onCancel }: { uuid: string; onCancel: () => void }) {
  return (
    <section className="report-state enter" aria-live="polite" aria-busy="true">
      <LoaderCircle className="spin" aria-hidden="true" size={24} />
      <div>
        <h3 className="surface-title">Retrieving report</h3>
        <p className="surface-sub">Evidence {uuid}</p>
      </div>
      <button type="button" className="btn btn--ghost" onClick={onCancel}>
        Cancel
      </button>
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
    <section className="report-state report-state--error enter" role="alert">
      <AlertTriangle aria-hidden="true" size={24} color="var(--danger)" />
      <div>
        <h3 className="surface-title">Report unavailable</h3>
        <p className="surface-sub">Evidence {uuid} · HTTP {error.status ?? 'network'}</p>
        <p>{safeApiMessage(error.status, error.kind)}</p>
      </div>
      <div className="actions">
        <button type="button" className="btn btn--primary" onClick={onRetry}>
          Retry
        </button>
        <button type="button" className="btn btn--ghost" onClick={onClear}>
          Clear
        </button>
      </div>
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
