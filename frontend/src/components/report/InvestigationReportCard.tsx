import { useState } from 'react';
import {
  Check,
  ChevronDown,
  LoaderCircle,
  ScanLine,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ApiError, setAnalystVerdict } from '../../api/client';
import type { AnalystVerdict, InvestigationBundle, InvestigationStage } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';
import { logTechnicalError, safeApiMessage } from '../../utils/api-messages';
import ErrorMessage from '../ErrorMessage';
import { aiEngineSummary, combinedBand, combinedScore } from './report-utils';

export type CardStage = InvestigationStage | 'uploading';

interface InvestigationReportCardProps {
  reportState: ReportState;
  /** Page that hosts the card. The empty wording follows that page's flow. */
  source?: 'upload' | 'mailbox';
  uploadBusy: boolean;
  processingStage?: CardStage | null;
  onViewFullReport: () => void;
  onRetry?: () => void;
  onCancel?: () => void;
  /** Called after the human label is saved, so the report can reload. */
  onVerdictSaved?: () => void;
}

/** Two labels the analyst can set on a finished investigation. */
const REPORT_LABELS: { value: AnalystVerdict; label: string }[] = [
  { value: 'malicious', label: 'Phishing' },
  { value: 'safe', label: 'Safe' },
];

/** Plain wording for each stage of the investigation. */
function stageMessage(stage: CardStage | null | undefined): string {
  switch (stage) {
    case 'uploading':
      return 'Uploading the message…';
    case 'preflight':
      return 'Checking connected services…';
    case 'signals':
      return 'Scanning message signals…';
    case 'intelligence_reputation':
      return 'Checking threat intelligence…';
    case 'intelligence_files':
      return 'Checking file reputation…';
    case 'intelligence_dns':
      return 'Checking sender domain records…';
    case 'intelligence_geo':
      return 'Locating the mail server…';
    case 'intelligence_registration':
      return 'Checking domain registration…';
    case 'scoring':
      return 'Calculating the risk score…';
    case 'ai_scoring':
      return 'Running AI risk scoring…';
    case 'narrative':
      return 'Writing the explanation…';
    case 'website_page':
      return 'Checking the web page…';
    case 'report':
      return 'Retrieving the persisted investigation report…';
    default:
      return 'Starting the investigation…';
  }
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
  source = 'upload',
  uploadBusy,
  processingStage = null,
  onViewFullReport,
  onRetry,
  onCancel,
  onVerdictSaved,
}: InvestigationReportCardProps) {
  const processing = uploadBusy || reportState.status === 'loading';
  const activeStage =
    processingStage ?? (reportState.status === 'loading' ? reportState.stage : null);
  const loaded = reportState.status === 'loaded' ? reportState : null;
  const error = reportState.status === 'error' ? reportState : null;
  const bundle = loaded?.bundle ?? null;
  const partial = (bundle?.warnings.length ?? 0) > 0;
  const threatIndicators =
    bundle?.report.signals.filter((signal) => signal.evaluated && signal.contribution > 0).length ??
    0;
  const summary = bundle ? reportSummary(bundle) : null;
  const riskScore = bundle ? combinedScore(bundle.report) : 0;
  const riskBand = bundle ? combinedBand(bundle.report) : 'low';
  const [summaryExpanded, setSummaryExpanded] = useState(false);
  const [verdictSaving, setVerdictSaving] = useState(false);
  const [verdictError, setVerdictError] = useState('');
  // The saved value is kept locally until the parent reloads the report, so the
  // buttons respond at once and never show a stale label for this message.
  const [localLabel, setLocalLabel] = useState<{ id: string; value: AnalystVerdict | null } | null>(
    null,
  );
  const analystVerdict =
    localLabel && localLabel.id === bundle?.report.email_id
      ? localLabel.value
      : (bundle?.report.analyst_verdict ?? null);

  // Long model output is clamped to four lines; the toggle reveals the rest.
  // Short summaries get no toggle, so nothing claims to hide text it does not.
  const summaryIsLong = (summary?.length ?? 0) > 240;

  async function labelReport(value: AnalystVerdict) {
    if (!bundle || verdictSaving) return;
    // A second click on the active label clears it.
    const next = analystVerdict === value ? null : value;
    setVerdictSaving(true);
    setVerdictError('');
    try {
      const saved = await setAnalystVerdict(bundle.report.email_id, next);
      setLocalLabel({ id: bundle.report.email_id, value: saved.analyst_verdict });
      onVerdictSaved?.();
    } catch (cause: unknown) {
      if (cause instanceof ApiError) setVerdictError(cause.message);
      else {
        logTechnicalError('analyst label failed', cause);
        setVerdictError(safeApiMessage(null, 'server'));
      }
    } finally {
      setVerdictSaving(false);
    }
  }

  const labelTone =
    analystVerdict === 'malicious'
      ? ' investigation-report-card--phishing'
      : analystVerdict === 'safe'
        ? ' investigation-report-card--safe'
        : '';

  return (
    <section
      className={`surface enter investigation-report-card${labelTone}`}
      aria-labelledby="investigation-report-title"
      aria-busy={processing}
    >
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id="investigation-report-title">Investigation Report</h3>
          <p className="surface-sub">
            {source === 'mailbox'
              ? 'Opened from the mailbox inbox'
              : 'Automatically populated after upload'}
          </p>
        </div>
        <span className="surface-icon">
          <ScanLine aria-hidden="true" size={17} />
        </span>
      </div>

      {processing ? (
        <div className="report-state report-skeleton" aria-live="polite" role="status" aria-busy="true">
          <div className="report-skeleton__head">
            <div>
              <h4 className="surface-title">Investigating</h4>
              <p className="surface-sub">{stageMessage(activeStage)}</p>
            </div>
            {onCancel && (
              <button type="button" className="btn btn--ghost" onClick={onCancel}>
                Cancel
              </button>
            )}
          </div>
          <div className="report-skeleton__body" aria-hidden="true">
            <div className="report-skeleton__row">
              <span className="skeleton skeleton--score" />
              <span className="skeleton skeleton--button" />
            </div>
            <span className="skeleton skeleton--line" style={{ width: '72%' }} />
            <span className="skeleton skeleton--line" style={{ width: '48%' }} />
            <div className="report-skeleton__counts">
              <span className="skeleton skeleton--block" />
              <span className="skeleton skeleton--block" />
              <span className="skeleton skeleton--block" />
              <span className="skeleton skeleton--block" />
            </div>
            <span className="skeleton skeleton--line" style={{ width: '92%' }} />
            <span className="skeleton skeleton--line" style={{ width: '84%' }} />
            <span className="skeleton skeleton--line" style={{ width: '61%' }} />
          </div>
        </div>
      ) : bundle ? (
        <div className="investigation-report-summary" aria-live="polite">
          {/* One verdict block: the number, the band and the caveat belong
              together, not stacked as three separate rows. */}
          <div className="report-verdict">
            <div className="report-verdict__score">
              <span className="meta-label">Combined risk score</span>
              <p className="report-verdict__value">
                <strong className="risk-score">{riskScore}</strong>
                <span className="risk-score-max">/ 100</span>
                <span className={`risk-badge risk-badge--${riskBand}`}>
                  {riskBand}
                </span>
                {partial && <span className="status-chip status-chip--waiting">Partial</span>}
              </p>
              <p className="report-verdict__engines">
                Deterministic {bundle.report.score}/100 ({bundle.report.risk_band})
                {' · '}
                {aiEngineSummary(bundle.report)}
              </p>
            </div>
            <button
              type="button"
              className="btn btn--primary report-verdict__action"
              onClick={onViewFullReport}
            >
              <Search aria-hidden="true" size={15} />
              View Full Report
            </button>
          </div>

          {/* Human label: the operator's call on the message. It sits under the
              automated result and never changes the score. */}
          <div className="report-label" role="group" aria-label="Your label">
            <div className="report-label__text">
              <span className="meta-label">Your label</span>
              <p className="report-label__hint">
                {analystVerdict
                  ? 'Click the active label again to clear it.'
                  : 'Never changes the score.'}
              </p>
            </div>
            <div className="report-label__options">
              {REPORT_LABELS.map((option) => {
                const selected = analystVerdict === option.value;
                const Icon = option.value === 'malicious' ? ShieldAlert : ShieldCheck;
                return (
                  <button
                    key={option.value}
                    type="button"
                    className={`report-label__option report-label__option--${option.value}${
                      selected ? ' is-selected' : ''
                    }`}
                    aria-pressed={selected}
                    disabled={verdictSaving}
                    onClick={() => void labelReport(option.value)}
                  >
                    {verdictSaving && selected ? (
                      <LoaderCircle className="spin" aria-hidden="true" size={15} />
                    ) : selected ? (
                      <Check aria-hidden="true" size={15} />
                    ) : (
                      <Icon aria-hidden="true" size={15} />
                    )}
                    {option.label}
                  </button>
                );
              })}
            </div>
          </div>
          {verdictError && (
            <ErrorMessage className="report-label__error" title="Label not saved" message={verdictError} />
          )}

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
        <ErrorMessage
          title="Email received; investigation unavailable"
          message={safeApiMessage(error.error.status, error.error.kind, error.error.detail)}
          onRetry={onRetry}
          retryLabel="Retry"
        >
          <p className="surface-sub">Evidence {error.uuid}</p>
        </ErrorMessage>
      ) : (
        <div className="report-state report-state--empty">
          <ScanLine aria-hidden="true" size={24} color="var(--muted)" />
          <div>
            <h4 className="surface-title">No investigation yet</h4>
            <p className="surface-sub">
              {source === 'mailbox'
                ? 'Investigate a message from the mailbox inbox to open its report here.'
                : 'Upload an .eml file to automatically retrieve its investigation report.'}
            </p>
          </div>
        </div>
      )}

    </section>
  );
}
