import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, Download, LoaderCircle, ShieldCheck } from 'lucide-react';
import type { InvestigationBundle } from '../../api/types';
import type { ReportState } from '../../hooks/useInvestigationReport';
import { ApiError, fetchReportPdf } from '../../api/client';
import { safeApiMessage } from '../../utils/api-messages';
import { triggerPdfDownload } from '../../utils/pdf-download';
import { useEvidenceDetails } from '../../hooks/useEvidenceDetails';
import { formatTimestamp } from '../../utils/format';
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

const UNKNOWN = 'Not available';

type PdfExportState =
  | { status: 'idle' }
  | { status: 'loading'; uuid: string }
  | { status: 'success'; uuid: string; message: string }
  | { status: 'error'; uuid: string; message: string };

const REPORT_SECTIONS = [
  {
    id: 'report-section-overview',
    title: 'Investigation Overview',
    description: 'Authoritative score, band, scope and evidence identity.',
    implemented: true,
  },
  {
    id: 'report-section-metadata',
    title: 'Email Metadata & Header Analysis',
    description: 'Extracted headers and observed inconsistencies.',
    implemented: true,
  },
  {
    id: 'report-section-sender',
    title: 'Sender & Domain Analysis',
    description: 'Sender-claimed identity and domain signals.',
    implemented: true,
  },
  {
    id: 'report-section-urls',
    title: 'URL Analysis',
    description: 'Extracted link evidence and provider results.',
    implemented: true,
  },
  {
    id: 'report-section-attachments',
    title: 'Attachment Analysis',
    description: 'Attachment metadata and digests.',
    implemented: true,
  },
  {
    id: 'report-section-intelligence',
    title: 'Threat Intelligence',
    description: 'Provider results, no-result states and failures.',
    implemented: true,
  },
  {
    id: 'report-section-findings',
    title: 'Detection Findings',
    description: 'Deterministic signals and score contributions.',
    implemented: true,
  },
  {
    id: 'report-section-evidence',
    title: 'Evidence & Integrity',
    description: 'Evidence identity, digest and integrity state.',
    implemented: true,
  },
  {
    id: 'report-section-final',
    title: 'Final Assessment & Analyst Recommendations',
    description: 'Supported conclusions and analyst guidance.',
    implemented: true,
  },
] as const;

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

export function InvestigationOverview({
  bundle,
  status,
  sha256,
  digestLoading = false,
}: {
  bundle: InvestigationBundle;
  status?: string | null;
  sha256?: string | null;
  digestLoading?: boolean;
}) {
  const { report, metadata } = bundle;
  const subject = metadata.subject?.trim() ? metadata.subject : UNKNOWN;
  const sender = metadata.from_address?.trim() ? metadata.from_address : UNKNOWN;
  const summary = narrativeSummary(bundle);

  return (
    <section className="report-page-section report-overview" aria-labelledby="overview-title" data-implemented="true">
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id="overview-title">Investigation Overview</h3>
          <p className="surface-sub">Deterministic result with supplementary context</p>
        </div>
      </div>

      <div className="report-overview__score">
        <span className="meta-label">Risk score</span>
        <strong className="risk-score" aria-label={`Risk score ${report.score} out of 100`}>
          {report.score}
        </strong>
        <span className="risk-score-max">/100</span>
        <span className={`risk-badge risk-badge--${report.risk_band}`}>
          {report.risk_band} risk band
        </span>
        <p className="panel-note">
          Risk band is an automated score range, not a phishing verdict or malware detection.
        </p>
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
    </section>
  );
}

export interface FullReportPageProps {
  reportState: ReportState;
  onBack: () => void;
  onRetry?: () => void;
  onCancel?: () => void;
}

export default function FullReportPage({
  reportState,
  onBack,
  onRetry,
  onCancel,
}: FullReportPageProps) {
  const [activeSection, setActiveSection] = useState<string>(REPORT_SECTIONS[0].id);
  const [pdfExport, setPdfExport] = useState<PdfExportState>({ status: 'idle' });
  const titleRef = useRef<HTMLHeadingElement>(null);
  const exportController = useRef<AbortController | null>(null);
  const activeExportUuid = useRef<string | null>(null);
  const exportSeq = useRef(0);
  const mounted = useRef(true);

  useEffect(() => {
    titleRef.current?.focus();
  }, []);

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
    return () => {
      exportController.current?.abort();
      exportSeq.current += 1;
      activeExportUuid.current = null;
    };
  }, [uuid]);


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
    <div className="report-page">
      <header className="report-page-header">
        <div className="report-page-brand">
          <span className="brand-mark" aria-hidden="true"><ShieldCheck size={20} /></span>
          <div>
            <p className="brand-name">PHISHGUARD</p>
            <span className="brand-sub">Neural Sentinel</span>
          </div>
        </div>
        <div className="report-page-heading">
          <h1 className="report-page-title" ref={titleRef} tabIndex={-1}>
            Full Investigation Report
          </h1>
          <p className="surface-sub">{uuid ? `Evidence ${uuid}` : 'Evidence reference pending'}</p>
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
          <span role="alert" className="pdf-export-error">{pdfExport.message}</span>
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
            <ul className="report-page-nav-list">
              {REPORT_SECTIONS.map((section) => (
                <li key={section.id}>
                  <a
                    className={`report-page-nav-link${activeSection === section.id ? ' is-active' : ''}`}
                    href={`#${section.id}`}
                    aria-current={activeSection === section.id ? 'location' : undefined}
                    onClick={() => setActiveSection(section.id)}
                  >
                    {section.title}
                  </a>
                </li>
              ))}
            </ul>
          </nav>

          <div className="report-page-content">
            {reportState.bundle.warnings.length > 0 && (
              <div className="feedback feedback--error" role="status" aria-live="polite">
                <strong>Partial report data</strong>
                <p>{reportState.bundle.warnings.join(' ')}</p>
              </div>
            )}

            <div id="report-section-overview" className="report-page-anchor">
              <InvestigationOverview
                bundle={reportState.bundle}
                status={evidence.status}
                sha256={evidence.sha256}
                digestLoading={evidence.loading}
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
