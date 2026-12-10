import { useState } from 'react';
import { AlertTriangle, ChevronDown, LoaderCircle, ScanLine, Search } from 'lucide-react';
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

/** First 8 and last 4 characters: enough to recognise, never enough to overflow. */
function shortId(uuid: string): string {
  return uuid.length > 16 ? `${uuid.slice(0, 8)}…${uuid.slice(-4)}` : uuid;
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
  const threatIndicators =
    bundle?.report.signals.filter((signal) => signal.evaluated && signal.contribution > 0).length ??
    0;
  const summary = bundle ? reportSummary(bundle) : null;
  const [summaryExpanded, setSummaryExpanded] = useState(false);

  // Long model output is clamped to four lines; the toggle reveals the rest.
  // Short summaries get no toggle, so nothing claims to hide text it does not.
  const summaryIsLong = (summary?.length ?? 0) > 240;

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
          {/* One verdict block: the number, the band and the caveat belong
              together, not stacked as three separate rows. */}
          <div className="report-verdict">
            <div className="report-verdict__score">
              <span className="meta-label">Risk score</span>
              <p className="report-verdict__value">
                <strong className="risk-score">{bundle.report.score}</strong>
                <span className="risk-score-max">/ 100</span>
                <span className={`risk-badge risk-badge--${bundle.report.risk_band}`}>
                  {bundle.report.risk_band}
                </span>
                {partial && <span className="status-chip status-chip--waiting">Partial</span>}
              </p>
            </div>
            <button type="button" className="btn btn--primary" onClick={onViewFullReport}>
              <Search aria-hidden="true" size={15} />
              View Full Report
            </button>
          </div>

          {/* Identity: the two things that say which message this is. */}
          <dl className="report-facts">
            <div>
              <dt>Sender</dt>
              <dd>{bundle.metadata.from_address ?? 'Not available'}</dd>
            </div>
            <div>
              <dt>Subject</dt>
              <dd>{bundle.metadata.subject ?? 'Not available'}</dd>
            </div>
          </dl>

          {/* Counts: a single strip, ruled rather than boxed. */}
          <dl className="report-counts">
            <div><dt>URLs</dt><dd>{bundle.metadata.links?.length ?? 0}</dd></div>
            <div><dt>Domains</dt><dd>{countDistinctDomains(bundle)}</dd></div>
            <div><dt>Indicators</dt><dd>{threatIndicators}</dd></div>
            <div><dt>Attachments</dt><dd>{bundle.attachments.items.length}</dd></div>
          </dl>

          <div className="report-reference">
            <dt>Evidence UUID</dt>
            <dd><code title={bundle.report.email_id}>{shortId(bundle.report.email_id)}</code></dd>
          </div>

          {/* The narrative is model output and can run to thousands of
              characters. Clamped here; the full text is on the report page. */}
          {summary && (
            <div className="report-summary-text">
              <p className="meta-label">AI summary</p>
              <p
                className={`investigation-summary${summaryExpanded ? ' is-expanded' : ''}`}
                id="report-summary-body"
              >
                {summary}
              </p>
              {summaryIsLong && (
                <button
                  type="button"
                  className="link-button report-summary-toggle"
                  onClick={() => setSummaryExpanded((open) => !open)}
                  aria-expanded={summaryExpanded}
                  aria-controls="report-summary-body"
                >
                  {summaryExpanded ? 'See less' : 'See more'}
                  <ChevronDown
                    aria-hidden="true"
                    size={13}
                    className={`report-summary-toggle__icon${summaryExpanded ? ' is-open' : ''}`}
                  />
                </button>
              )}
            </div>
          )}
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

    </section>
  );
}
