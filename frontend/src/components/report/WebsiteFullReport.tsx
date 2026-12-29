import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ArrowLeft, Download, LoaderCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { AnalystVerdict, WebsiteReport } from '../../api/types';
import { formatTimestamp } from '../../utils/format';
import ErrorMessage from '../ErrorMessage';
import {
  aiEngineSummary,
  combinedBand,
  combinedScore,
  defang,
  display,
  intelState,
  NA,
  providerState,
  signalStatus,
  signalTitle,
} from './report-utils';

export type WebsitePdfExportState =
  | { status: 'idle' }
  | { status: 'loading' }
  | { status: 'success'; message: string }
  | { status: 'error'; message: string };

const WEBSITE_LABELS: { value: AnalystVerdict; label: string }[] = [
  { value: 'malicious', label: 'Phishing' },
  { value: 'safe', label: 'Safe' },
];

function verdictLabel(value: AnalystVerdict | string | null | undefined): string {
  if (value === 'malicious') return 'Phishing';
  if (value === 'safe') return 'Safe';
  if (value === 'needs_review') return 'Needs review';
  return 'Not set';
}

function SectionShell({
  id,
  title,
  description,
  note,
  children,
}: {
  id: string;
  title: string;
  description: string;
  note?: string;
  children: ReactNode;
}) {
  return (
    <section
      className="report-page-section"
      id={id}
      aria-labelledby={`${id}-title`}
      data-implemented="true"
    >
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id={`${id}-title`}>
            {title}
          </h3>
          <p className="surface-sub">{description}</p>
        </div>
      </div>
      {children}
      {note && <p className="panel-note">{note}</p>}
    </section>
  );
}

function Field({
  label,
  value,
  code = false,
}: {
  label: string;
  value: ReactNode;
  code?: boolean;
}) {
  return (
    <div className="report-field">
      <dt>{label}</dt>
      <dd>{code ? <code>{value}</code> : value}</dd>
    </div>
  );
}

function EmptyLine({ children }: { children: ReactNode }) {
  return <p className="panel-empty">{children}</p>;
}

function PageExcerpt({ text }: { text: string }) {
  const [expanded, setExpanded] = useState(false);
  const isLong = text.length > 420;
  const shown = expanded || !isLong ? text : `${text.slice(0, 420).trimEnd()}…`;
  return (
    <div className="page-excerpt" id="website-page-excerpt">
      <div className="page-excerpt__text">{shown}</div>
      {isLong && (
        <button
          type="button"
          className="link-button report-summary-toggle page-excerpt__toggle"
          aria-expanded={expanded}
          aria-controls="website-page-excerpt"
          onClick={() => setExpanded((open) => !open)}
        >
          {expanded ? 'See less' : 'See more'}
        </button>
      )}
    </div>
  );
}

function NoCommunityData() {
  return (
    <span className="intel-empty">
      <span className="intel-empty-title">No community data</span>
      <span className="intel-empty-detail">
        <span className="intel-weak">Weak evidence</span> — no provider pulses for this
        indicator. It adds 0 points to the score.
      </span>
    </span>
  );
}

const REPORT_SECTIONS = [
  {
    id: 'website-section-overview',
    nav: 'Overview',
    group: 'Result',
  },
  {
    id: 'website-section-page',
    nav: 'Page evidence',
    group: 'The scan',
  },
  {
    id: 'website-section-intelligence',
    nav: 'Threat intel',
    group: 'Signals',
  },
  {
    id: 'website-section-ai',
    nav: 'AI findings',
    group: 'Signals',
  },
  {
    id: 'website-section-findings',
    nav: 'Findings',
    group: 'Signals',
  },
  {
    id: 'website-section-final',
    nav: 'Assessment',
    group: 'Supporting detail',
  },
] as const;

const SECTION_GROUPS = REPORT_SECTIONS.reduce<string[]>((groups, section) => {
  if (!groups.includes(section.group)) groups.push(section.group);
  return groups;
}, []);

const sectionNumber = (id: string) =>
  String(REPORT_SECTIONS.findIndex((section) => section.id === id) + 1).padStart(2, '0');

function narrativeText(report: WebsiteReport): string {
  if (report.narrative_status === 'available' && report.narrative) return report.narrative;
  if (report.narrative_status === 'unavailable' || report.narrative_status === 'failed') {
    const base =
      'AI-generated narrative is currently unavailable. The deterministic investigation results are still available.';
    const reason = report.narrative_reason_text;
    return reason ? `${base} ${reason}` : base;
  }
  if (report.narrative_status === 'disabled') {
    return 'AI-generated narrative is disabled. The deterministic investigation results are still available.';
  }
  return 'No supplementary narrative was returned for this investigation.';
}

export interface WebsiteFullReportProps {
  report: WebsiteReport;
  pdfExport: WebsitePdfExportState;
  onExportPdf: () => void;
  onBack: () => void;
  onSetVerdict: (verdict: AnalystVerdict) => void;
  verdictSaving?: boolean;
  verdictError?: string | null;
}

export default function WebsiteFullReport({
  report,
  pdfExport,
  onExportPdf,
  onBack,
  onSetVerdict,
  verdictSaving = false,
  verdictError = null,
}: WebsiteFullReportProps) {
  const [activeSection, setActiveSection] = useState<string>(REPORT_SECTIONS[0].id);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const pageRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    titleRef.current?.focus();
  }, []);

  useEffect(() => {
    const container = pageRef.current;
    if (!container) return;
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
      setActiveSection((previous) => (previous === current ? previous : current));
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
  }, []);

  const page = report.page_evidence ?? null;
  const signals = Array.isArray(report.signals) ? report.signals : [];
  const evaluated = signals.filter((signal) => signal.evaluated);
  const positive = evaluated.filter((signal) => signal.contribution > 0);
  const keyFindings = positive.slice(0, 5);
  const intel = report.intelligence;
  const summary = narrativeText(report);
  const overviewScore = combinedScore(report);
  const overviewBand = combinedBand(report);
  const currentVerdict = report.analyst_verdict ?? null;
  const isExporting = pdfExport.status === 'loading';

  const reputationRows = (title: string, entries: Record<string, { provider?: string | null; reputation?: number | null; pulse_count?: number | null }>) => {
    const values = Object.entries(entries || {});
    return (
      <div className="report-subblock" key={title}>
        <h4 className="surface-title">{title}</h4>
        {values.length === 0 ? (
          <EmptyLine>No results were returned. This does not mean the indicator is benign.</EmptyLine>
        ) : (
          <div className="table-scroll">
            <table className="data-table data-table--intel">
              <thead>
                <tr>
                  <th scope="col" className="col-indicator">Indicator</th>
                  <th scope="col" className="col-provider">Provider</th>
                  <th scope="col" className="col-reputation">Reputation</th>
                  <th scope="col" className="col-pulse">Pulse count</th>
                </tr>
              </thead>
              <tbody>
                {values.map(([indicator, entry]) => (
                  <tr key={indicator}>
                    <td>
                      <code>{title === 'URL indicators' ? defang(indicator) : indicator}</code>
                    </td>
                    <td>{display(entry.provider)}</td>
                    {intelState(entry) === 'no-data' ? (
                      <td colSpan={2}>
                        <NoCommunityData />
                      </td>
                    ) : (
                      <>
                        <td>{entry.reputation ?? NA}</td>
                        <td>{entry.pulse_count ?? NA}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    );
  };

  return (
    <div
      className="report-page website-report-page"
      role="dialog"
      aria-modal="true"
      aria-label="Website report"
      ref={pageRef}
    >
      <header className="report-page-header">
        <div className="report-page-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={20} />
          </span>
          <div className="brand-name">PHISHGUARD</div>
        </div>
        <div className="report-page-heading">
          <h1 className="report-page-title" ref={titleRef} tabIndex={-1}>
            Website Investigation Report
          </h1>
          <p className="report-page-evidence">
            <span className="report-page-evidence__label">URL</span>
            <code className="website-url">{defang(report.url)}</code>
          </p>
        </div>
        <div className="report-page-actions">
          <button
            type="button"
            className="btn btn--primary pdf-export-button"
            onClick={onExportPdf}
            disabled={isExporting}
            aria-label="Export website report as PDF"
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
            <ArrowLeft aria-hidden="true" size={15} /> Back to website scan
          </button>
        </div>
      </header>

      <div className="pdf-export-status" aria-live="polite">
        {pdfExport.status === 'loading' && <span role="status">Generating PDF...</span>}
        {pdfExport.status === 'success' && <span role="status">{pdfExport.message}</span>}
        {pdfExport.status === 'error' && (
          <ErrorMessage
            className="pdf-export-error"
            title="Export failed"
            message={pdfExport.message}
          />
        )}
      </div>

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
                      onClick={(event) => {
                        event.preventDefault();
                        setActiveSection(section.id);
                        document
                          .getElementById(section.id)
                          ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                      }}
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
          <section
            className="report-page-section report-overview"
            id="website-section-overview"
            aria-labelledby="website-section-overview-title"
            data-implemented="true"
          >
            <div className="surface-head">
              <div>
                <h3 className="surface-title" id="website-section-overview-title">
                  Website Overview
                </h3>
                <p className="surface-sub">Deterministic result with supplementary AI context</p>
              </div>
              <div className="report-overview__verdict">
                <span className="meta-label">Combined risk score</span>
                <div className="report-overview__scoreline">
                  <strong
                    className="risk-score"
                    aria-label={`Risk score ${overviewScore} out of 100`}
                  >
                    {overviewScore}
                  </strong>
                  <span className="risk-score-max">/100</span>
                  <span className={`risk-badge risk-badge--${overviewBand}`}>
                    {overviewBand} risk band
                  </span>
                </div>
                <p className="report-overview__engines">
                  Deterministic {report.score}/100 ({report.risk_band}){' · '}
                  {aiEngineSummary(report)}
                </p>
                <div className="analyst-verdict" role="group" aria-label="Analyst verdict">
                  <span className="meta-label">Analyst verdict</span>
                  <span
                    className={`analyst-verdict__current analyst-verdict__current--${
                      currentVerdict ?? 'unset'
                    }`}
                  >
                    {verdictLabel(currentVerdict)}
                  </span>
                  <div className="analyst-verdict__actions">
                    {WEBSITE_LABELS.map((option) => {
                      const selected = currentVerdict === option.value;
                      const Icon = option.value === 'malicious' ? ShieldAlert : ShieldCheck;
                      return (
                        <button
                          key={option.value}
                          type="button"
                          className={`btn btn--small analyst-verdict__option${
                            selected ? ' is-selected' : ''
                          }`}
                          aria-pressed={selected}
                          disabled={verdictSaving}
                          onClick={() => onSetVerdict(option.value)}
                        >
                          <Icon aria-hidden="true" size={14} />
                          {option.label}
                        </button>
                      );
                    })}
                    {currentVerdict && (
                      <button
                        type="button"
                        className="btn btn--small btn--ghost"
                        disabled={verdictSaving}
                        onClick={() => onSetVerdict(currentVerdict)}
                      >
                        Clear
                      </button>
                    )}
                  </div>
                  <p className="panel-note analyst-verdict__note">
                    A human decision. It never changes the automated score.
                  </p>
                  {verdictError && (
                    <ErrorMessage
                      className="analyst-verdict__error"
                      title="Label not saved"
                      message={verdictError}
                    />
                  )}
                </div>
              </div>
            </div>

            <dl className="report-overview__grid">
              <div>
                <dt>Scan status</dt>
                <dd>{display(report.status)}</dd>
              </div>
              <div>
                <dt>Website URL</dt>
                <dd>
                  <code className="website-url">{defang(report.url)}</code>
                </dd>
              </div>
              <div>
                <dt>Host</dt>
                <dd>{report.host}</dd>
              </div>
              <div>
                <dt>Scheme</dt>
                <dd>{report.scheme}</dd>
              </div>
              <div>
                <dt>Scan timestamp</dt>
                <dd>{formatTimestamp(report.created_at)}</dd>
              </div>
              <div>
                <dt>Scan UUID</dt>
                <dd>
                  <code>{report.website_id}</code>
                </dd>
              </div>
            </dl>

            <div className="report-overview__summary" aria-live="polite">
              <span className="meta-label">Executive summary</span>
              <p>{summary}</p>
            </div>

            <p className="panel-note report-overview__note">
              Risk band is an automated score range, not a phishing verdict.
            </p>
          </section>

          <SectionShell
            id="website-section-page"
            title="URL & Page Evidence"
            description="Bounded facts from the fetched HTML page only. Raw page bytes are never stored."
            note="The page was parsed as text only: no script ran and no link in this report is clickable. A fetch gap is not a clean result."
          >
            {!page ? (
              <EmptyLine>
                Page content was not fetched for this scan. Page signals were not evaluated.
              </EmptyLine>
            ) : (
              <>
                {page.rendered_content_gap && (
                  <div className="report-warning" role="note">
                    Static analysis gap: {page.rendered_content_gap_reason ||
                      'The browser may create content that this scanner cannot see.'}{' '}
                    No script ran and no browser rendered this page. Treat missing page content as
                    unknown, not clean.
                  </div>
                )}
                <dl className="report-field-grid">
                  <Field label="Page fetched" value={page.fetched ? 'Yes' : 'No'} />
                  <Field label="Page error gap" value={display(page.error)} />
                  <Field label="Page title" value={display(page.title)} />
                  <Field
                    label="Final URL"
                    value={
                      page.final_url ? (
                        <code className="website-url">{defang(page.final_url)}</code>
                      ) : (
                        NA
                      )
                    }
                  />
                  <Field label="HTTP status" value={display(page.status_code)} />
                  <Field label="Content type" value={display(page.content_type)} />
                  <Field label="Redirect count" value={display(page.redirect_count)} />
                  <Field label="Forms on page" value={display(page.form_count)} />
                  <Field
                    label="Password field present"
                    value={page.fetched ? String(Boolean(page.has_password_field)) : NA}
                  />
                  <Field
                    label="Password form uses GET"
                    value={page.fetched ? String(Boolean(page.has_password_get_form)) : NA}
                  />
                  <Field label="Hidden form fields" value={display(page.hidden_field_count)} />
                  <Field
                    label="Meta refresh"
                    value={page.fetched ? String(Boolean(page.meta_refresh)) : NA}
                  />
                  <Field label="Script count" value={display(page.script_count)} />
                  <Field label="External scripts" value={display(page.external_script_count)} />
                  <Field label="Frames" value={display(page.iframe_count)} />
                  <Field label="External frames" value={display(page.external_iframe_count)} />
                  <Field
                    label="Hidden authentication form"
                    value={page.fetched ? String(Boolean(page.hidden_auth_form)) : NA}
                  />
                  <Field
                    label="Password / email / username fields"
                    value={`${page.password_field_count ?? 0} / ${page.email_field_count ?? 0} / ${
                      page.username_field_count ?? 0
                    }`}
                  />
                  <Field
                    label="Hidden / off-screen / tiny elements"
                    value={`${page.hidden_element_count ?? 0} / ${
                      page.offscreen_element_count ?? 0
                    } / ${page.tiny_element_count ?? 0}`}
                  />
                  <Field
                    label="Inline scripts / external stylesheets"
                    value={`${page.inline_script_count ?? 0} / ${page.external_css_count ?? 0}`}
                  />
                  <Field
                    label="Script encoding indicators"
                    value={display(page.js_obfuscation_count)}
                  />
                  <Field
                    label="Script credential-collection pattern"
                    value={page.fetched ? String(Boolean(page.js_credential_collection)) : NA}
                  />
                  <Field
                    label="Images (external)"
                    value={`${page.image_count ?? 0} (${page.external_image_count ?? 0})`}
                  />
                  <Field label="CSS overlay rules" value={display(page.css_overlay_rule_count)} />
                  <Field label="TLS issuer" value={display(page.tls_issuer)} />
                  <Field label="TLS certificate age (days)" value={display(page.tls_cert_age_days)} />
                  <Field
                    label="TLS host name mismatch"
                    value={page.fetched ? String(Boolean(page.tls_hostname_mismatch)) : NA}
                  />
                </dl>

                {(page.form_actions ?? []).length > 0 && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Form actions (declared, not tested)</h4>
                    <ol className="report-value-list">
                      {(page.form_actions ?? []).map((action, index) => (
                        <li key={`${action}-${index}`}>
                          <code>{action}</code>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {(page.script_form_destinations ?? []).length > 0 && (
                  <div className="report-subblock">
                    <h4 className="surface-title">
                      Script form destinations (not tested)
                    </h4>
                    <ol className="report-value-list">
                      {(page.script_form_destinations ?? []).map((url, index) => (
                        <li key={`${url}-${index}`}>
                          <code>{defang(url)}</code>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {(page.script_submit_urls ?? []).length > 0 && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Script submit URLs (not tested)</h4>
                    <ol className="report-value-list">
                      {(page.script_submit_urls ?? []).map((url, index) => (
                        <li key={`${url}-${index}`}>
                          <code>{defang(url)}</code>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {(page.extracted_urls ?? []).length > 0 && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Extracted addresses (not visited)</h4>
                    <ol className="report-value-list">
                      {(page.extracted_urls ?? []).map((url, index) => (
                        <li key={`${url}-${index}`}>
                          <code>{defang(url)}</code>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {(page.images ?? []).length > 0 && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Image references (not downloaded)</h4>
                    <ol className="report-value-list">
                      {(page.images ?? []).map((image, index) => {
                        const url = typeof image.url === 'string' ? image.url : '';
                        const source = typeof image.source === 'string' ? image.source : '';
                        const mime = typeof image.mime_type === 'string' ? image.mime_type : '';
                        const width = image.width;
                        const height = image.height;
                        const dimensions =
                          width !== undefined && width !== null && height !== undefined && height !== null
                            ? `${String(width)}x${String(height)}`
                            : '';
                        return (
                          <li key={`${url || 'embedded'}-${source}-${index}`}>
                            <code>{url ? defang(url) : 'embedded image data'}</code>{' '}
                            <span>
                              {[source, mime, dimensions].filter(Boolean).join(' · ')}
                            </span>
                          </li>
                        );
                      })}
                    </ol>
                  </div>
                )}

                {(page.visual_analysis ?? null) && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Image intelligence</h4>
                    <p className="panel-note">
                      Bounded local image analysis. OCR text is untrusted page content, and a
                      logo or similarity score is supporting evidence, not proof of ownership.
                      No image is rendered and no script is run.
                    </p>
                    <dl className="report-field-grid">
                      <Field
                        label="Visual analysis status"
                        value={display(page.visual_analysis?.status)}
                      />
                      <Field
                        label="OCR engine"
                        value={page.visual_analysis?.ocr_available ? 'Available' : 'Unavailable'}
                      />
                      <Field
                        label="Images evaluated / selected"
                        value={`${page.visual_analysis?.counts?.evaluated ?? 0} / ${
                          page.visual_analysis?.counts?.selected ?? 0
                        }`}
                      />
                      <Field
                        label="Images unavailable for OCR"
                        value={display(page.visual_analysis?.counts?.ocr_unavailable ?? 0)}
                      />
                    </dl>
                    {(page.visual_analysis?.images ?? []).length === 0 ? (
                      <EmptyLine>
                        No images were evaluated. Status: {display(page.visual_analysis?.status)}.
                        This is not a clean result.
                      </EmptyLine>
                    ) : (
                      <ol className="report-value-list">
                        {(page.visual_analysis?.images ?? []).map((image, index) => {
                          const reference = image.image_reference ?? `image_${index + 1}`;
                          const dimensions =
                            image.width && image.height
                              ? `${image.width}x${image.height}`
                              : '';
                          const similarity =
                            image.visual_similarity && image.visual_similarity.brand
                              ? `${image.visual_similarity.brand} ${image.visual_similarity.score ?? NA} (${
                                  image.visual_similarity.matched ? 'matched' : 'not matched'
                                })`
                              : NA;
                          const hasSimilarity = Boolean(
                            image.visual_similarity && image.visual_similarity.brand,
                          );
                          return (
                            <li key={`${reference}-${index}`}>
                              <code>{reference}</code>{' '}
                              <span>
                                {[
                                  image.source,
                                  image.status,
                                  image.actual_format,
                                  dimensions,
                                ]
                                  .filter(Boolean)
                                  .join(' · ')}
                              </span>
                              {image.url && (
                                <div>
                                  <code>{defang(image.url)}</code>
                                </div>
                              )}
                              {image.ocr_text && (
                                <div className="panel-note">
                                  OCR text (untrusted): {image.ocr_text}
                                </div>
                              )}
                              {(image.ocr_categories ?? []).length > 0 && (
                                <div>
                                  OCR categories: {(image.ocr_categories ?? []).join(', ')}
                                </div>
                              )}
                              {image.typography?.line_count ? (
                                <div>
                                  Typography: {image.typography.alignment ?? NA},{
                                    ' '}
                                  {image.typography.line_count} OCR line(s),{' '}
                                  {image.typography.heading_line_count ?? 0} heading line(s)
                                </div>
                              ) : null}
                              {image.layout?.theme ? (
                                <div>
                                  Pixel layout: {image.layout.theme} background
                                  {image.layout.background_color
                                    ? ` ${image.layout.background_color}`
                                    : ''}
                                  , {image.layout.content_bands ?? 0} band(s),{' '}
                                  {image.layout.horizontal_dividers ?? 0} horizontal /{' '}
                                  {image.layout.vertical_dividers ?? 0} vertical divider(s)
                                </div>
                              ) : null}
                              {(image.interface_appearance?.indicators ?? []).length > 0 && (
                                <div>
                                  Interface observations:{' '}
                                  {(image.interface_appearance?.indicators ?? []).join(', ')}
                                </div>
                              )}
                              {(image.brands ?? []).length > 0 && (
                                <div>
                                  Brands:{' '}
                                  {(image.brands ?? [])
                                    .map(
                                      (brand) =>
                                        `${brand.display_name ?? brand.name ?? ''} (official domain: ${
                                          brand.official_domain ?? NA
                                        }, domain match: ${
                                          brand.domain_match ? 'yes' : 'no'
                                        }, source: ${brand.source ?? NA})`,
                                    )
                                    .join('; ')}
                                </div>
                              )}
                              {hasSimilarity && <div>Reference similarity: {similarity}</div>}
                              <div className="panel-note">
                                OCR confidence:{' '}
                                {image.ocr_confidence !== null &&
                                image.ocr_confidence !== undefined
                                  ? `${Math.round(image.ocr_confidence * 100)}%`
                                  : NA}
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </div>
                )}

                {(page.resource_analysis ?? null) && (
                  <div className="report-subblock">
                    <h4 className="surface-title">External script and stylesheet inspection</h4>
                    <p className="panel-note">
                      Referenced script and stylesheet files were fetched with the same bounded
                      rules as the page and read as text only. Nothing was executed. Minified or
                      framework code alone is not malicious.
                    </p>
                    <dl className="report-field-grid">
                      <Field
                        label="Resource analysis status"
                        value={display(page.resource_analysis?.status)}
                      />
                      <Field
                        label="Scripts / stylesheets inspected"
                        value={`${page.resource_analysis?.scripts_fetched ?? 0} / ${
                          page.resource_analysis?.stylesheets_fetched ?? 0
                        }`}
                      />
                      <Field
                        label="Skipped / failed"
                        value={`${page.resource_analysis?.skipped ?? 0} / ${
                          page.resource_analysis?.failed ?? 0
                        }`}
                      />
                      <Field
                        label="External script credential-collection pattern"
                        value={
                          page.fetched
                            ? String(Boolean(page.resource_analysis?.js_credential_collection))
                            : NA
                        }
                      />
                    </dl>
                    {(page.resource_analysis?.resource_urls ?? []).length > 0 && (
                      <div className="report-subblock">
                        <h4 className="surface-title">Resources inspected (not executed)</h4>
                        <ol className="report-value-list">
                          {(page.resource_analysis?.resource_urls ?? []).map((url, index) => (
                            <li key={`${url}-${index}`}>
                              <code>{defang(url)}</code>
                            </li>
                          ))}
                        </ol>
                      </div>
                    )}
                  </div>
                )}

                {(page.resource_relationships ?? []).length > 0 && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Resource relationships</h4>
                    <ol className="report-value-list">
                      {(page.resource_relationships ?? []).map((relationship, index) => (
                        <li key={`${String(relationship.kind)}-${String(relationship.domain)}-${index}`}>
                          <code>{String(relationship.domain ?? '')}</code>{' '}
                          <span>
                            {String(relationship.kind ?? '')}
                            {relationship.external ? ' (external)' : ' (same site)'}
                          </span>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {page.fetched && page.text_excerpt && (
                  <div className="report-subblock">
                    <h4 className="surface-title">Page text excerpt</h4>
                    <PageExcerpt text={page.text_excerpt} />
                  </div>
                )}
              </>
            )}
          </SectionShell>

          <SectionShell
            id="website-section-intelligence"
            title="Threat Intelligence"
            description="Stored provider observations: LevelBlue OTX, RDAP, DNS and read-only VirusTotal URL report."
            note="Reputation and pulse values are shown exactly as returned. Zero pulses or null values are not proof of benign status. A VirusTotal URL lookup is read-only; a missing record or provider failure is never a clean bill of health."
          >
            {reputationRows('Domain indicators', intel.domains)}
            {reputationRows('URL indicators', intel.urls)}

            <div className="report-subblock">
              <h4 className="surface-title">URL consensus (VirusTotal)</h4>
              {Object.keys(intel.vt_urls || {}).length === 0 ? (
                <EmptyLine>No VirusTotal URL results were returned.</EmptyLine>
              ) : (
                <div className="table-scroll">
                  <table className="data-table data-table--consensus">
                    <thead>
                      <tr>
                        <th scope="col">URL</th>
                        <th scope="col">Provider</th>
                        <th scope="col">Flagged</th>
                        <th scope="col">Engines</th>
                        <th scope="col">First submitted</th>
                        <th scope="col">Suggested label</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(intel.vt_urls).map(([url, entry]) => (
                        <tr key={url}>
                          <td>
                            <code>{defang(url)}</code>
                          </td>
                          <td>{display(entry.provider)}</td>
                          {entry.found === false ? (
                            <td colSpan={4}>No record of this URL — not a clean verdict</td>
                          ) : (
                            <>
                              <td>{entry.malicious ?? 0}</td>
                              <td>{entry.engines_total ?? NA}</td>
                              <td>{entry.first_submission_at ? entry.first_submission_at.slice(0, 10) : NA}</td>
                              <td>{display(entry.suggested_threat_label)}</td>
                            </>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="report-subblock">
              <h4 className="surface-title">Domain registration</h4>
              {Object.keys(intel.registrations || {}).length === 0 ? (
                <EmptyLine>No domain registration results were returned.</EmptyLine>
              ) : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Domain</th>
                        <th scope="col">Registered</th>
                        <th scope="col">Age (days)</th>
                        <th scope="col">Registrar</th>
                        <th scope="col">Registrant</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(intel.registrations).map(([domain, entry]) => (
                        <tr key={domain}>
                          <td>
                            <code>{domain}</code>
                          </td>
                          <td>{display(entry.registered_at)}</td>
                          <td>{display(entry.age_days)}</td>
                          <td>{display(entry.registrar)}</td>
                          <td>{display(entry.registrant, 'Not published')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="report-subblock">
              <h4 className="surface-title">DNS existence</h4>
              {Object.keys(intel.dns || {}).length === 0 ? (
                <EmptyLine>No DNS results were returned.</EmptyLine>
              ) : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Host</th>
                        <th scope="col">Provider</th>
                        <th scope="col">Exists</th>
                        <th scope="col">Primary address</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(intel.dns).map(([host, entry]) => (
                        <tr key={host}>
                          <td>
                            <code>{host}</code>
                          </td>
                          <td>{display(entry.provider)}</td>
                          <td>{entry.exists === undefined ? NA : String(entry.exists)}</td>
                          <td>{display(entry.primary_address)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="report-subblock">
              <h4 className="surface-title">Lookup status</h4>
              {(intel.missing || []).length === 0 ? (
                <EmptyLine>
                  No provider failures or skipped lookups were recorded. This is not a clean bill
                  of health.
                </EmptyLine>
              ) : (
                <ul className="report-status-list">
                  {intel.missing.map((item, index) => {
                    const state = providerState(item.reason, item.reason_label, item.reason_text);
                    return (
                      <li key={`${item.target}-${index}`}>
                        <span className="status-chip status-chip--waiting">{state.label}</span>
                        <code>{item.target}</code>
                        <span>{state.detail}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </SectionShell>

          <SectionShell
            id="website-section-ai"
            title="AI Findings"
            description="Bounded observations selected from a fixed findings list."
            note={aiEngineSummary(report)}
          >
            {(report.ai_findings ?? []).length === 0 ? (
              <EmptyLine>
                {report.ai_status === 'available'
                  ? 'The AI engine selected no findings for this scan.'
                  : 'No AI findings were produced for this scan.'}
              </EmptyLine>
            ) : (
              <div className="table-scroll">
                <table className="data-table data-table--findings">
                  <thead>
                    <tr>
                      <th scope="col">Finding</th>
                      <th scope="col">Category</th>
                      <th scope="col" className="is-numeric">Points</th>
                      <th scope="col">Explanation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(report.ai_findings ?? []).map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <span className="finding-name">{finding.label ?? finding.id}</span>
                          <code className="finding-id">{finding.id}</code>
                        </td>
                        <td>{display(finding.category)}</td>
                        <td className="is-numeric">{finding.points}</td>
                        <td className="finding-reason">
                          {display(finding.reason ?? finding.detail)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionShell>

          <SectionShell
            id="website-section-findings"
            title="Detection Findings"
            description="Findings the deterministic engine recorded for this scan."
            note="Only findings marked as counted change the score. A finding marked not checked means the evidence could not be established, which is neither proof of guilt nor of safety. Severity and point values are exactly what the backend recorded."
          >
            {signals.length === 0 ? (
              <EmptyLine>
                No deterministic signals were returned. The score is still authoritative for the
                scanned URL.
              </EmptyLine>
            ) : (
              <div className="table-scroll">
                <table className="data-table data-table--findings">
                  <colgroup>
                    <col className="col-finding" />
                    <col className="col-severity" />
                    <col className="col-status" />
                    <col className="col-points" />
                    <col />
                  </colgroup>
                  <thead>
                    <tr>
                      <th scope="col">Finding</th>
                      <th scope="col">Severity</th>
                      <th scope="col">Status</th>
                      <th scope="col" className="is-numeric">Points</th>
                      <th scope="col">Explanation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {signals.map((signal, index) => {
                      const status = signalStatus(signal);
                      const countedInScore = status.key === 'counted' || status.key === 'benign';
                      return (
                        <tr key={`${signal.id}-${index}`}>
                          <td>
                            <span className="finding-name">{signalTitle(signal.id)}</span>
                            <code className="finding-id">
                              {signal.id}
                              {signal.category ? ` · ${signal.category}` : ''}
                            </code>
                          </td>
                          <td>
                            <span className={`severity-badge severity-badge--${signal.severity}`}>
                              {display(signal.severity)}
                            </span>
                          </td>
                          <td>
                            <span
                              className={
                                countedInScore ? 'finding-status is-counted' : 'finding-status is-skipped'
                              }
                            >
                              {status.label}
                            </span>
                          </td>
                          <td className="is-numeric">{status.points}</td>
                          <td className="finding-reason">{display(signal.reason)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </SectionShell>

          <SectionShell
            id="website-section-final"
            title="Final Assessment & Analyst Recommendations"
            description="Summary grounded only in stored deterministic results and bounded AI findings."
            note={
              currentVerdict
                ? `The risk score and findings are automated analysis. The analyst verdict (${verdictLabel(
                    currentVerdict,
                  ).toLowerCase()}) is a recorded human decision. It is kept separate and does not change the score.`
                : 'This is automated analysis, not a human analyst conclusion. No definitive phishing verdict is issued by the backend.'
            }
          >
            <dl className="report-field-grid">
              <Field label="Combined risk score" value={`${overviewScore} / 100`} />
              <Field label="Combined risk band" value={`${overviewBand} risk band`} />
              <Field label="Deterministic risk score" value={`${report.score} / 100`} />
              <Field label="Deterministic risk band" value={`${report.risk_band} risk band`} />
              <Field label="AI engine" value={aiEngineSummary(report)} />
              <Field label="AI finding points" value={String(report.ai_score ?? 0)} />
              <Field label="Analyst verdict" value={verdictLabel(currentVerdict)} />
              <Field label="Evaluated signals" value={String(evaluated.length)} />
              <Field label="Counted indicators" value={String(positive.length)} />
              <Field label="Provider lookup gaps" value={String((intel.missing || []).length)} />
              <Field
                label="Page fetch"
                value={page ? (page.fetched ? 'Fetched' : `Gap (${page.error ?? 'not available'})`) : 'Not fetched'}
              />
              <Field label="Scan status" value={display(report.status)} />
            </dl>

            <div className="report-subblock">
              <h4 className="surface-title">Key findings</h4>
              {keyFindings.length === 0 ? (
                <EmptyLine>No evaluated signals with positive contributions were returned.</EmptyLine>
              ) : (
                <ul className="report-signal-list">
                  {keyFindings.map((signal, index) => (
                    <li key={`${signal.id}-${index}`}>
                      {`${signalTitle(signal.id)} · ${signal.severity} · ${signal.contribution} points`}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="report-subblock">
              <h4 className="surface-title">Important limitations</h4>
              <ul className="report-note-list">
                <li>Risk band is an automated score range, not a phishing verdict.</li>
                <li>
                  Threat-intelligence results are advisory observations; absence of a result is not
                  a clean verdict.
                </li>
                <li>
                  The page was parsed as text only: no script ran and no raw page bytes are stored.
                </li>
                <li>A page fetch gap is not proof of benign status.</li>
              </ul>
            </div>

            <div className="report-subblock">
              <h4 className="surface-title">Suggested analyst next steps</h4>
              <ul className="report-note-list">
                <li>
                  Open the URL only in an isolated environment if manual review is needed; this
                  report does not open it.
                </li>
                <li>Set the analyst label after human review; it never changes the score.</li>
                <li>
                  Correlate the scan UUID with internal incident records before taking action.
                </li>
              </ul>
            </div>

            <div className="report-subblock">
              <h4 className="surface-title">Supplementary narrative</h4>
              <p>{summary}</p>
            </div>
          </SectionShell>
        </div>
      </div>
    </div>
  );
}
