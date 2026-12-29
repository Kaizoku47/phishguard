import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, Download, LoaderCircle, ShieldCheck } from 'lucide-react';
import type { AnalystVerdict, InvestigationBundle } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';
import { ApiError, fetchReportPdf, setAnalystVerdict } from '../../api/client';
import { safeApiMessage } from '../../utils/api-messages';
import { triggerPdfDownload } from '../../utils/pdf-download';
import { useEvidenceDetails } from '../../hooks/useEvidenceDetails';
import { formatTimestamp } from '../../utils/format';
import ErrorMessage from '../ErrorMessage';
import { EmptyReportState, ReportErrorState, ReportLoadingState } from './ReportStates';
import {
  AttachmentAnalysisSection,
  DetectionFindingsSection,
  EmailMetadataSection,
  FinalAssessmentSection,
  SenderDomainSection,
  ThreatIntelligenceSection,
  UrlAnalysisSection,
} from './ReportSections';
import EvidenceIntegritySection from './EvidenceIntegritySection';
import {
  ANALYST_VERDICTS,
  aiEngineSummary,
  analystVerdictLabel,
  combinedBand,
  combinedScore,
} from './report-utils';

const UNKNOWN = 'Not available';

type PdfExportState =
  | { status: 'idle' }
  | { status: 'loading'; uuid: string }
  | { status: 'success'; uuid: string; message: string }
  | { status: 'error'; uuid: string; message: string };

// Grouped for the sidebar. Every entry is a card on the page, in this order;
// the number is the card's index, so a reader can map list to card at a glance.
const REPORT_SECTIONS = [
  {
    id: 'report-section-overview',
    title: 'Investigation Overview',
    nav: 'Overview',
    group: 'Result',
    implemented: true,
  },
  {
    id: 'report-section-metadata',
    title: 'Email Metadata & Header Analysis',
    nav: 'Email metadata',
    group: 'The message',
    implemented: true,
  },
  {
    id: 'report-section-sender',
    title: 'Sender & Domain Analysis',
    nav: 'Sender & domain',
    group: 'The message',
    implemented: true,
  },
  {
    id: 'report-section-urls',
    title: 'URL Analysis',
    nav: 'Links',
    group: 'The message',
    implemented: true,
  },
  {
    id: 'report-section-attachments',
    title: 'Attachment Analysis',
    nav: 'Attachments',
    group: 'The message',
    implemented: true,
  },
  {
    id: 'report-section-intelligence',
    title: 'Threat Intelligence',
    nav: 'Threat intel',
    group: 'Signals',
    implemented: true,
  },
  {
    id: 'report-section-findings',
    title: 'Detection Findings',
    nav: 'Findings',
    group: 'Signals',
    implemented: true,
  },
  {
    id: 'report-section-evidence',
    title: 'Evidence & Integrity',
    nav: 'Evidence',
    group: 'Supporting detail',
    implemented: true,
  },
  {
    id: 'report-section-final',
    title: 'Final Assessment & Analyst Recommendations',
    nav: 'Assessment',
    group: 'Supporting detail',
    implemented: true,
  },
] as const;

// Preserve first-seen order so the nav reads the same way the page does.
const SECTION_GROUPS = REPORT_SECTIONS.reduce<string[]>((groups, section) => {
  if (!groups.includes(section.group)) groups.push(section.group);
  return groups;
}, []);

const sectionNumber = (id: string) =>
  String(REPORT_SECTIONS.findIndex((section) => section.id === id) + 1).padStart(2, '0');

function narrativeSummary(bundle: InvestigationBundle): string | null {
  const { narrative_status: status, narrative } = bundle.report;
  if (status === 'available' && narrative) return narrative;
  if (status === 'unavailable' || status === 'failed') {
    const base =
      'AI-generated narrative is currently unavailable. The deterministic investigation results are still available.';
    const reason = bundle.report.narrative_reason_text;
    return reason ? `${base} ${reason}` : base;
  }
  if (status === 'disabled') {
    return 'AI-generated narrative is disabled for this deployment. The deterministic investigation results are still available.';
  }
  return null;
}

export function AnalystVerdictControl({
  value,
  saving = false,
  error = null,
  onSelect,
}: {
  value: AnalystVerdict | null;
  saving?: boolean;
  error?: string | null;
  onSelect?: (verdict: AnalystVerdict | null) => void;
}) {
  const current = value ?? null;
  return (
    <div className="analyst-verdict" role="group" aria-label="Analyst verdict">
      <span className="meta-label">Analyst verdict</span>
      <span className={`analyst-verdict__current analyst-verdict__current--${current ?? 'unset'}`}>
        {analystVerdictLabel(current)}
      </span>
      <div className="analyst-verdict__actions">
        {ANALYST_VERDICTS.map((option) => (
          <button
            key={option.value}
            type="button"
            className={`btn btn--small analyst-verdict__option${current === option.value ? ' is-selected' : ''}`}
            aria-pressed={current === option.value}
            disabled={saving || !onSelect}
            onClick={() => onSelect?.(option.value)}
          >
            {option.label}
          </button>
        ))}
        {current && (
          <button
            type="button"
            className="btn btn--small btn--ghost"
            disabled={saving || !onSelect}
            onClick={() => onSelect?.(null)}
          >
            Clear
          </button>
        )}
      </div>
      <p className="panel-note analyst-verdict__note">
        A human decision, stored on the evidence row. It never changes the automated score.
      </p>
      {saving && <p role="status">Saving verdict…</p>}
      {error && (
        <ErrorMessage
          className="analyst-verdict__error"
          title="Verdict not saved"
          message={error}
        />
      )}
    </div>
  );
}

export function InvestigationOverview({
  bundle,
  status,
  sha256,
  digestLoading = false,
  onSetVerdict,
  verdictSaving = false,
  verdictError = null,
}: {
  bundle: InvestigationBundle;
  status?: string | null;
  sha256?: string | null;
  digestLoading?: boolean;
  onSetVerdict?: (verdict: AnalystVerdict | null) => void;
  verdictSaving?: boolean;
  verdictError?: string | null;
}) {
  const { report, metadata } = bundle;
  const subject = metadata.subject?.trim() ? metadata.subject : UNKNOWN;
  const sender = metadata.from_address?.trim() ? metadata.from_address : UNKNOWN;
  const summary = narrativeSummary(bundle);
  const overviewScore = combinedScore(report);
  const overviewBand = combinedBand(report);

  return (
    <section className="report-page-section report-overview" aria-labelledby="overview-title" data-implemented="true">
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id="overview-title">Investigation Overview</h3>
          <p className="surface-sub">Deterministic result with supplementary context</p>
        </div>
        {/* The verdict is the reason the page exists, so it shares the heading
            line instead of competing with the facts below it. */}
        <div className="report-overview__verdict">
          <span className="meta-label">Combined risk score</span>
          <div className="report-overview__scoreline">
            <strong className="risk-score" aria-label={`Risk score ${overviewScore} out of 100`}>
              {overviewScore}
            </strong>
            <span className="risk-score-max">/100</span>
            <span className={`risk-badge risk-badge--${overviewBand}`}>
              {overviewBand} risk band
            </span>
          </div>
          <p className="report-overview__engines">
            Deterministic {report.score}/100 ({report.risk_band})
            {' · '}
            {aiEngineSummary(report)}
          </p>
          {onSetVerdict && (
            <AnalystVerdictControl
              value={report.analyst_verdict ?? null}
              saving={verdictSaving}
              error={verdictError}
              onSelect={onSetVerdict}
            />
          )}
        </div>
      </div>

      <dl className="report-overview__grid">
        <div><dt>Investigation status</dt><dd>{status?.trim() ? status : digestLoading ? 'Retrieving evidence status…' : 'Not available for this evidence UUID'}</dd></div>
        <div><dt>Email subject</dt><dd>{subject}</dd></div>
        <div><dt>Sender</dt><dd>{sender}</dd></div>
        <div><dt>Investigation timestamp</dt><dd>{formatTimestamp(report.created_at)}</dd></div>
        <div><dt>Evidence UUID</dt><dd><code>{report.email_id}</code></dd></div>
        <div><dt>SHA-256 fingerprint</dt><dd>{sha256 ? <code>{sha256}</code> : digestLoading ? 'Retrieving digest for this UUID…' : 'Digest unavailable for this evidence UUID'}</dd></div>
      </dl>

      <div className="report-overview__summary" aria-live="polite">
        <span className="meta-label">Executive summary</span>
        {summary ? (
          <p>{summary}</p>
        ) : (
          <p className="panel-empty">No supplementary summary was provided for this investigation.</p>
        )}
      </div>

      <p className="panel-note report-overview__note">
        Risk band is an automated score range, not a phishing verdict or malware detection.
      </p>
    </section>
  );
}

export interface FullReportPageProps {
  reportState: ReportState;
  onBack: () => void;
  onRetry?: () => void;
  onCancel?: () => void;
  /** Called after a verdict is saved so the caller can reload the report. */
  onVerdictSaved?: () => void;
}

type VerdictSaveState =
  | { status: 'idle' }
  | { status: 'saving' }
  | { status: 'error'; message: string };

export default function FullReportPage({
  reportState,
  onBack,
  onRetry,
  onCancel,
  onVerdictSaved,
}: FullReportPageProps) {
  const [activeSection, setActiveSection] = useState<string>(REPORT_SECTIONS[0].id);
  const [pdfExport, setPdfExport] = useState<PdfExportState>({ status: 'idle' });
  const loading = reportState.status === 'loaded';
  const [verdictSave, setVerdictSave] = useState<VerdictSaveState>({ status: 'idle' });
  const titleRef = useRef<HTMLHeadingElement>(null);
  const pageRef = useRef<HTMLDivElement>(null);
  const exportController = useRef<AbortController | null>(null);
  const activeExportUuid = useRef<string | null>(null);
  const exportSeq = useRef(0);
  const mounted = useRef(true);

  // The heading now lives above the Overview card, so it only exists once the
  // report has loaded; focus it when it appears, not on mount.
  useEffect(() => {
    titleRef.current?.focus();
  }, [reportState.status]);

  const uuid =
    reportState.status === 'loaded' || reportState.status === 'error' ? reportState.uuid : '';

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      exportController.current?.abort();
      exportSeq.current += 1;
    };
  }, []);

  useEffect(() => {
    setPdfExport({ status: 'idle' });
    setVerdictSave({ status: 'idle' });
    return () => {
      exportController.current?.abort();
      exportSeq.current += 1;
      activeExportUuid.current = null;
    };
  }, [uuid]);

  // Keep the nav highlight in step with the scroll position. The report page
  // scrolls inside its own fixed container, not the window, so the listener
  // must sit on that element. The card nearest the top of the container wins;
  // at the very bottom the last card wins so it can be highlighted even when
  // it is too short to reach the top line.
  useEffect(() => {
    const container = pageRef.current;
    if (!loading || !container) return;
    let frame = 0;
    const update = () => {
      frame = 0;
      const threshold = container.getBoundingClientRect().top + 140;
      let current: string = REPORT_SECTIONS[0].id;
      const atBottom =
        container.scrollHeight > container.clientHeight &&
        container.scrollTop + container.clientHeight >= container.scrollHeight - 2;
      if (atBottom) {
        current = REPORT_SECTIONS[REPORT_SECTIONS.length - 1].id;
      } else {
        for (const section of REPORT_SECTIONS) {
          const el = document.getElementById(section.id);
          if (!el) continue;
          if (el.getBoundingClientRect().top <= threshold) current = section.id;
        }
      }
      setActiveSection((prev) => (prev === current ? prev : current));
    };
    const onScroll = () => {
      if (frame) return;
      frame = window.requestAnimationFrame(update);
    };
    container.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    return () => {
      if (frame) window.cancelAnimationFrame(frame);
      container.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, [loading]);

  async function handleSetVerdict(next: AnalystVerdict | null) {
    if (reportState.status !== 'loaded' || !uuid) return;
    const targetUuid = reportState.uuid;
    setVerdictSave({ status: 'saving' });
    try {
      await setAnalystVerdict(targetUuid, next);
      if (!mounted.current) return;
      setVerdictSave({ status: 'idle' });
      onVerdictSaved?.();
    } catch (caught) {
      if (!mounted.current) return;
      const apiError = caught instanceof ApiError ? caught : null;
      setVerdictSave({
        status: 'error',
        message: apiError
          ? safeApiMessage(apiError.status, apiError.kind)
          : 'The analyst verdict was not saved. Try again.',
      });
    }
  }


  const evidence = useEvidenceDetails(uuid);
  const error =
    reportState.status === 'error' ? (reportState.error as ApiError) : null;

  const isExporting =
    pdfExport.status === 'loading' && uuid.length > 0 && pdfExport.uuid === uuid;

  async function handleExportPdf() {
    if (reportState.status !== 'loaded') return;
    const initiatingUuid = reportState.uuid;
    if (!initiatingUuid || activeExportUuid.current === initiatingUuid) return;

    exportController.current?.abort();
    const controller = new AbortController();
    exportController.current = controller;
    activeExportUuid.current = initiatingUuid;
    const seq = exportSeq.current + 1;
    exportSeq.current = seq;
    setPdfExport({ status: 'loading', uuid: initiatingUuid });

    try {
      const { blob, filename } = await fetchReportPdf(initiatingUuid, controller.signal);
      if (!mounted.current || controller.signal.aborted || seq !== exportSeq.current) return;
      triggerPdfDownload(blob, filename);
      setPdfExport({ status: 'success', uuid: initiatingUuid, message: 'PDF download started.' });
    } catch (caught) {
      if (!mounted.current || controller.signal.aborted || seq !== exportSeq.current) return;
      if (caught instanceof DOMException && caught.name === 'AbortError') return;
      const apiError = caught instanceof Error ? caught : null;
      const message =
        apiError instanceof ApiError
          ? safeApiMessage(apiError.status, apiError.kind)
          : 'PDF export failed. The report is still available on screen.';
      setPdfExport({ status: 'error', uuid: initiatingUuid, message });
    } finally {
      if (mounted.current && seq === exportSeq.current) {
        exportController.current = null;
        activeExportUuid.current = null;
      }
    }
  }

  return (
    <div className="report-page" ref={pageRef}>
      <header className="report-page-header">
        {/* Same brand block as the sidebar, so the report reads as the same
            product rather than a lookalike. */}
        <div className="report-page-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={20} />
          </span>
          <div className="brand-name">PHISHGUARD</div>
        </div>
        <div className="report-page-heading">
          <h1 className="report-page-title" ref={titleRef} tabIndex={-1}>
            Full Investigation Report
          </h1>
          <p className="report-page-evidence">
            {uuid ? (
              <>
                <span className="report-page-evidence__label">Evidence</span>
                <code>{uuid}</code>
              </>
            ) : (
              'Evidence reference pending'
            )}
          </p>
        </div>
        <div className="report-page-actions">
          <button
            type="button"
            className="btn btn--primary pdf-export-button"
            onClick={() => void handleExportPdf()}
            disabled={reportState.status !== 'loaded' || !uuid || isExporting}
            aria-label="Export investigation report as PDF"
            aria-busy={isExporting}
          >
            {isExporting ? (
              <LoaderCircle className="spin" aria-hidden="true" size={15} />
            ) : (
              <Download aria-hidden="true" size={15} />
            )}
            {isExporting ? 'Generating PDF...' : 'Export PDF'}
          </button>
          <button type="button" className="btn btn--ghost" onClick={onBack}>
            <ArrowLeft aria-hidden="true" size={15} /> Back to workspace
          </button>
        </div>
      </header>

      <div className="pdf-export-status" aria-live="polite">
        {pdfExport.status === 'loading' && pdfExport.uuid === uuid && (
          <span role="status">Generating PDF...</span>
        )}
        {pdfExport.status === 'success' && pdfExport.uuid === uuid && (
          <span role="status">{pdfExport.message}</span>
        )}
        {pdfExport.status === 'error' && pdfExport.uuid === uuid && (
          <ErrorMessage
            className="pdf-export-error"
            title="Export failed"
            message={pdfExport.message}
          />
        )}
      </div>

      {reportState.status === 'loading' && (
        <ReportLoadingState uuid={reportState.uuid} onCancel={onCancel ?? (() => {})} />
      )}

      {reportState.status === 'idle' || reportState.status === 'validated' ? (
        <EmptyReportState />
      ) : null}

      {error && (
        <ReportErrorState
          uuid={uuid}
          error={error}
          onRetry={onRetry ?? (() => {})}
          onClear={onBack}
        />
      )}

      {reportState.status === 'loaded' && (
        <div className="report-page-body">
          <nav className="report-page-nav" aria-label="Report sections">
            <p className="meta-label">Report sections</p>
            {SECTION_GROUPS.map((group) => (
              <div className="report-page-nav-group" key={group}>
                <p className="report-page-nav-label">{group}</p>
                <ul className="report-page-nav-list">
                  {REPORT_SECTIONS.filter((section) => section.group === group).map((section) => (
                    <li key={section.id}>
                      <a
                        className={`report-page-nav-link${activeSection === section.id ? ' is-active' : ''}`}
                        href={`#${section.id}`}
                        aria-current={activeSection === section.id ? 'location' : undefined}
                        onClick={() => setActiveSection(section.id)}
                      >
                        <span className="report-page-nav-index" aria-hidden="true">
                          {sectionNumber(section.id)}
                        </span>
                        <span className="report-page-nav-text">{section.nav}</span>
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>

          <div className="report-page-content">
            {reportState.bundle.warnings.length > 0 && (
              <ErrorMessage
                tone="warning"
                title="Partial report data"
                message={reportState.bundle.warnings.join(' ')}
              />
            )}

            <div id="report-section-overview" className="report-page-anchor">
              <InvestigationOverview
                bundle={reportState.bundle}
                status={evidence.status}
                sha256={evidence.sha256}
                digestLoading={evidence.loading}
                verdictSaving={verdictSave.status === 'saving'}
                verdictError={verdictSave.status === 'error' ? verdictSave.message : null}
                onSetVerdict={(next) => void handleSetVerdict(next)}
              />
            </div>

            <EmailMetadataSection bundle={reportState.bundle} />
            <SenderDomainSection bundle={reportState.bundle} />
            <UrlAnalysisSection bundle={reportState.bundle} />
            <AttachmentAnalysisSection bundle={reportState.bundle} />
            <ThreatIntelligenceSection bundle={reportState.bundle} />
            <DetectionFindingsSection bundle={reportState.bundle} />
            <EvidenceIntegritySection uuid={reportState.uuid} sha256={evidence.sha256} />
            <FinalAssessmentSection bundle={reportState.bundle} />
          </div>
        </div>
      )}
    </div>
  );
}
