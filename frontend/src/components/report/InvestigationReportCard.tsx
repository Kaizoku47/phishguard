import { AlertTriangle, CheckCircle2, LoaderCircle, ScanLine, Search } from 'lucide-react';
import type { InvestigationBundle } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';
import { safeApiMessage } from '../../utils/api-messages';

interface InvestigationReportCardProps {
  reportState: ReportState;
  uploadBusy: boolean;
  onViewFullReport: () => void;
  onRetry?: () => void;
  onCancel?: () => void;
}

function countDistinctDomains(bundle: InvestigationBundle): number {
  const hosts = bundle.metadata.links
    ?.map((link) => link.host)
    .filter((host): host is string => typeof host === 'string' && host.length > 0) ?? [];
  return new Set(hosts.map((host) => host.toLowerCase())).size;
}

const AI_NARRATIVE_UNAVAILABLE =
  'AI-generated narrative is currently unavailable. The deterministic investigation results are still available.';

function reportSummary(bundle: InvestigationBundle): string | null {
  if (bundle.report.narrative_status === 'available' && bundle.report.narrative) {
    return bundle.report.narrative;
  }
  if (bundle.report.narrative_status === 'unavailable' || bundle.report.narrative_status === 'failed') {
    const reason = bundle.report.narrative_reason_text;
    return reason ? `${AI_NARRATIVE_UNAVAILABLE} ${reason}` : AI_NARRATIVE_UNAVAILABLE;
  }
  if (bundle.report.narrative_status === 'disabled') {
    return 'AI-generated narrative is disabled. The deterministic investigation results are still available.';
  }
  return null;
}

export default function InvestigationReportCard({
  reportState,
  uploadBusy,
  onViewFullReport,
  onRetry,
  onCancel,
}: InvestigationReportCardProps) {
  const processing = uploadBusy || reportState.status === 'loading';
  const loaded = reportState.status === 'loaded' ? reportState : null;
  const error = reportState.status === 'error' ? reportState : null;
  const bundle = loaded?.bundle ?? null;
  const partial = (bundle?.warnings.length ?? 0) > 0;
  const summary = bundle ? reportSummary(bundle) : null;

  return (
    <section
      className="surface enter investigation-report-card"
      aria-labelledby="investigation-report-title"
      aria-busy={processing}
    >
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id="investigation-report-title">Investigation Report</h3>
          <p className="surface-sub">Automatically populated after upload</p>
        </div>
        <span className="surface-icon">
          {processing ? <LoaderCircle className="spin" aria-hidden="true" size={17} /> : <ScanLine aria-hidden="true" size={17} />}
        </span>
      </div>

      {processing ? (
        <div className="report-state" aria-live="polite" role="status">
          <LoaderCircle className="spin" aria-hidden="true" size={24} />
          <div>
            <h4 className="surface-title">Investigating</h4>
            <p className="surface-sub">Retrieving the persisted investigation report…</p>
            {onCancel && (
              <button type="button" className="btn btn--ghost" onClick={onCancel}>
                Cancel
              </button>
            )}
          </div>
        </div>
      ) : bundle ? (
        <div className="investigation-report-summary" aria-live="polite">
          <div className="report-summary-head">
            <span className={`risk-badge risk-badge--${bundle.report.risk_band}`}>
              {bundle.report.risk_band}
            </span>
            {partial && <span className="status-chip status-chip--waiting">Partial</span>}
          </div>
          <div className="risk-score-block">
            <span className="meta-label">Risk score</span>
            <strong className="risk-score">{bundle.report.score}</strong>
            <span className="risk-score-max">/ 100</span>
          </div>

          <dl className="report-summary-grid">
            <div><dt>Sender</dt><dd>{bundle.metadata.from_address ?? 'Not available'}</dd></div>
            <div><dt>Subject</dt><dd>{bundle.metadata.subject ?? 'Not available'}</dd></div>
            <div><dt>URLs</dt><dd>{bundle.metadata.links?.length ?? 0}</dd></div>
            <div><dt>Domains</dt><dd>{countDistinctDomains(bundle)}</dd></div>
            <div><dt>Threat indicators</dt><dd>{bundle.report.signals.filter((s) => s.evaluated && s.contribution > 0).length}</dd></div>
            <div><dt>Attachments</dt><dd>{bundle.attachments.items.length}</dd></div>
            <div><dt>Evidence UUID</dt><dd><code>{bundle.report.email_id}</code></dd></div>
          </dl>

          {summary && <p className="investigation-summary">{summary}</p>}

          <div className="actions">
            <button type="button" className="btn btn--primary" onClick={onViewFullReport}>
              <Search aria-hidden="true" size={15} />
              View Full Report
            </button>
          </div>
        </div>
      ) : error ? (
        <div className="report-state report-state--error" role="alert">
          <AlertTriangle aria-hidden="true" size={24} color="var(--danger)" />
          <div>
            <h4 className="surface-title">Email received; investigation unavailable</h4>
            <p className="surface-sub">Evidence {error.uuid}</p>
            <p>{safeApiMessage(error.error.status, error.error.kind)}</p>
            {onRetry && (
              <div className="actions">
                <button type="button" className="btn btn--ghost" onClick={onRetry}>
                  Retry
                </button>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="report-state report-state--empty">
          <ScanLine aria-hidden="true" size={24} color="var(--muted)" />
          <div>
            <h4 className="surface-title">No investigation yet</h4>
            <p className="surface-sub">Upload an .eml file to automatically retrieve its investigation report.</p>
          </div>
        </div>
      )}

      {!processing && (
        <p className="panel-note">
          <CheckCircle2 aria-hidden="true" size={13} />
          PDF download is not implemented in this phase.
        </p>
      )}
    </section>
  );
}
