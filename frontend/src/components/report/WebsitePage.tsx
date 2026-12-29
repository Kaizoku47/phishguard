import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  ChevronDown,
  Globe,
  LoaderCircle,
  RefreshCw,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  ApiError,
  createWebsiteScan,
  deleteWebsiteScan,
  fetchWebsiteList,
  fetchWebsiteReport,
  fetchWebsiteReportPdf,
  setWebsiteVerdict,
} from '../../api/client';
import type { AnalystVerdict, WebsiteListItem, WebsiteReport } from '../../api/types';
import { logTechnicalError, safeApiMessage } from '../../utils/api-messages';
import { triggerPdfDownload } from '../../utils/pdf-download';
import ErrorMessage from '../ErrorMessage';
import ModelPicker from '../ModelPicker';
import WebsiteFullReport, { type WebsitePdfExportState } from './WebsiteFullReport';
import { aiEngineSummary, defang } from './report-utils';

const PAGE_SIZE = 25;
const AI_NARRATIVE_UNAVAILABLE =
  'AI-generated narrative is currently unavailable. The deterministic investigation results are still available.';

type Filter = 'all' | AnalystVerdict | 'none';

function narrativeSummary(report: WebsiteReport): string {
  if (report.narrative_status === 'available' && report.narrative) {
    return report.narrative;
  }
  if (report.narrative_status === 'unavailable' || report.narrative_status === 'failed') {
    const reason = report.narrative_reason_text;
    return reason ? `${AI_NARRATIVE_UNAVAILABLE} ${reason}` : AI_NARRATIVE_UNAVAILABLE;
  }
  if (report.narrative_status === 'disabled') {
    return 'AI-generated narrative is disabled. The deterministic investigation results are still available.';
  }
  return 'No supplementary narrative was returned for this investigation.';
}

const WEBSITE_LABELS: { value: AnalystVerdict; label: string }[] = [
  { value: 'malicious', label: 'Phishing' },
  { value: 'safe', label: 'Safe' },
];

function verdictLabel(value: AnalystVerdict | null | undefined): string {
  if (value === 'malicious') return 'Phishing';
  if (value === 'safe') return 'Safe';
  if (value === 'needs_review') return 'Needs review';
  return 'Unlabeled';
}

function when(value?: string | null): string {
  if (!value) return 'unknown time';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return 'unknown time';
  return parsed.toLocaleString();
}

function errorMessage(cause: unknown, fallbackLabel: string): string {
  if (cause instanceof ApiError) {
    return safeApiMessage(cause.status, cause.kind, cause.detail);
  }
  logTechnicalError(fallbackLabel, cause);
  return safeApiMessage(null, 'server');
}

export default function WebsitePage() {
  const [url, setUrl] = useState('');
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [items, setItems] = useState<WebsiteListItem[] | null>(null);
  const [listError, setListError] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [refresh, setRefresh] = useState(0);
  const [report, setReport] = useState<WebsiteReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState('');
  const [fullOpen, setFullOpen] = useState(false);
  const [verdictSaving, setVerdictSaving] = useState(false);
  const [verdictError, setVerdictError] = useState('');
  const [pdfState, setPdfState] = useState<WebsitePdfExportState>({ status: 'idle' });
  const [summaryExpanded, setSummaryExpanded] = useState(false);
  const reportCardRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const active = new AbortController();
    setListError('');
    fetchWebsiteList(
      { limit: PAGE_SIZE, ...(filter === 'all' ? {} : { verdict: filter }) },
      active.signal,
    )
      .then((response) => {
        if (!active.signal.aborted) setItems(response.items);
      })
      .catch((cause: unknown) => {
        if (active.signal.aborted) return;
        setItems([]);
        setListError(errorMessage(cause, 'website history fetch failed'));
      });
    return () => active.abort();
  }, [filter, refresh]);

  const openReport = useCallback(async (uuid: string) => {
    setReportLoading(true);
    setReportError('');
    try {
      const loaded = await fetchWebsiteReport(uuid);
      setReport(loaded);
      setVerdictError('');
      setPdfState({ status: 'idle' });
      setSummaryExpanded(false);
    } catch (cause) {
      setReportError(errorMessage(cause, 'website report fetch failed'));
    } finally {
      setReportLoading(false);
    }
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (scanning) return;
    const value = url.trim();
    if (!value) {
      setError('Add a URL to scan.');
      return;
    }
    setScanning(true);
    setError('');
    setReportError('');
    try {
      const created = await createWebsiteScan(value);
      const loaded = await fetchWebsiteReport(created.id);
      setReport(loaded);
      setUrl('');
      setVerdictError('');
      setPdfState({ status: 'idle' });
      setSummaryExpanded(false);
      setRefresh((value) => value + 1);
      window.requestAnimationFrame(() => {
        reportCardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    } catch (cause) {
      setError(errorMessage(cause, 'website scan failed'));
    } finally {
      setScanning(false);
    }
  }

  async function labelReport(value: AnalystVerdict) {
    if (!report || verdictSaving) return;
    const next = report.analyst_verdict === value ? null : value;
    setVerdictSaving(true);
    setVerdictError('');
    try {
      const saved = await setWebsiteVerdict(report.website_id, next);
      setReport({
        ...report,
        analyst_verdict: saved.analyst_verdict,
        analyst_verdict_at: saved.analyst_verdict_at,
      });
      setRefresh((value) => value + 1);
    } catch (cause) {
      setVerdictError(errorMessage(cause, 'website label failed'));
    } finally {
      setVerdictSaving(false);
    }
  }

  async function remove(uuid: string) {
    try {
      await deleteWebsiteScan(uuid);
      if (report?.website_id === uuid) {
        setReport(null);
        setFullOpen(false);
      }
      setRefresh((value) => value + 1);
    } catch (cause) {
      setListError(errorMessage(cause, 'website delete failed'));
    }
  }

  async function exportPdf() {
    if (!report) return;
    setPdfState({ status: 'loading' });
    try {
      const { blob, filename } = await fetchWebsiteReportPdf(report.website_id);
      triggerPdfDownload(blob, filename);
      setPdfState({ status: 'success', message: 'PDF download started.' });
    } catch (cause) {
      if (cause instanceof ApiError) {
        setPdfState({
          status: 'error',
          message: safeApiMessage(cause.status, cause.kind, cause.detail),
        });
      } else {
        logTechnicalError('website PDF export failed', cause);
        setPdfState({
          status: 'error',
          message: 'PDF export failed. The report is still available on screen.',
        });
      }
    }
  }

  const countedSignals =
    report?.signals.filter((signal) => signal.evaluated && signal.contribution > 0).length ?? 0;
  const page = report?.page_evidence ?? null;
  const summary = report ? narrativeSummary(report) : null;
  const summaryIsLong = (summary?.length ?? 0) > 240;

  return (
    <div className="website-page">
      <section className="surface enter" aria-labelledby="website-scan-title">
        <div className="surface-head">
          <div>
            <h3 className="surface-title" id="website-scan-title">Website scan</h3>
            <p className="surface-sub">
              Public URL · passive checks · page fetch only when enabled
            </p>
          </div>
          <span className="surface-icon"><Globe aria-hidden="true" size={17} /></span>
        </div>
        <form className="website-form" onSubmit={(event) => void submit(event)}>
          <label className="meta-label" htmlFor="website-url">Website URL</label>
          <input
            id="website-url"
            className="input"
            type="text"
            value={url}
            onChange={(event) => setUrl(event.currentTarget.value)}
            placeholder="https://example.com/login"
            autoComplete="off"
            spellCheck={false}
            disabled={scanning}
          />
          <div className="actions">
            <button type="submit" className="btn btn--primary" disabled={scanning}>
              {scanning ? (
                <LoaderCircle className="spin" aria-hidden="true" size={15} />
              ) : (
                <ShieldCheck aria-hidden="true" size={15} />
              )}
              {scanning ? 'Scanning…' : 'Scan website'}
            </button>
          </div>
        </form>
        {scanning && (
          <p role="status" className="surface-sub">
            Scanning the website. Passive checks run first, then the page fetch when enabled.
          </p>
        )}
        {error && <ErrorMessage title="Scan not started" message={error} />}
      </section>

      <ModelPicker disabled={scanning} />

      {reportLoading && (
        <p role="status" className="surface-sub">Loading the website report…</p>
      )}
      {reportError && (
        <ErrorMessage title="Report unavailable" message={reportError} />
      )}

      {report && (
        <div ref={reportCardRef}>
          <section
            className="surface enter investigation-report-card"
            aria-labelledby="website-report-title"
          >
            <div className="surface-head">
              <div>
                <h3 className="surface-title" id="website-report-title">Website Report</h3>
                <p className="surface-sub">URL shown as plain defanged text, never a link</p>
              </div>
              <span className="surface-icon"><ScanLine aria-hidden="true" size={17} /></span>
            </div>

            <div className="investigation-report-summary">
              <div className="report-verdict">
                <div className="report-verdict__score">
                  <span className="meta-label">Combined risk score</span>
                  <p className="report-verdict__value">
                    <strong className="risk-score">{report.combined_score ?? report.score}</strong>
                    <span className="risk-score-max">/ 100</span>
                    <span className={`risk-badge risk-badge--${report.combined_band ?? report.risk_band}`}>
                      {report.combined_band ?? report.risk_band}
                    </span>
                  </p>
                  <p className="report-verdict__engines">
                    Deterministic {report.score}/100 ({report.risk_band})
                    {' · '}
                    {aiEngineSummary(report)}
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn--primary report-verdict__action"
                  onClick={() => setFullOpen(true)}
                >
                  View Full Report
                </button>
              </div>

              <div className="report-label" role="group" aria-label="Your label">
                <div className="report-label__text">
                  <span className="meta-label">Your label</span>
                  <p className="report-label__hint">
                    {report.analyst_verdict
                      ? 'Click the active label again to clear it.'
                      : 'Never changes the score.'}
                  </p>
                </div>
                <div className="report-label__options">
                  {WEBSITE_LABELS.map((option) => {
                    const selected = report.analyst_verdict === option.value;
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
                <ErrorMessage
                  className="report-label__error"
                  title="Label not saved"
                  message={verdictError}
                />
              )}

              <dl className="report-facts">
                <div>
                  <dt>Website URL</dt>
                  <dd><code className="website-url">{defang(report.url)}</code></dd>
                </div>
                <div>
                  <dt>Host</dt>
                  <dd>{report.host}</dd>
                </div>
              </dl>

              <dl className="report-counts">
                <div><dt>Indicators</dt><dd>{countedSignals}</dd></div>
                <div><dt>Lookup gaps</dt><dd>{report.intelligence.missing.length}</dd></div>
                <div>
                  <dt>Page</dt>
                  <dd>{page ? (page.fetched ? 'Fetched' : 'Gap') : 'Not fetched'}</dd>
                </div>
                <div><dt>Label</dt><dd>{verdictLabel(report.analyst_verdict)}</dd></div>
              </dl>

              <div className="report-reference">
                <dt>Scan UUID</dt>
                <dd><code title={report.website_id}>{report.website_id}</code></dd>
              </div>

              {/* The narrative is model output and can run to thousands of
                  characters. Clamped here; the full text is on the report page. */}
              {summary && (
                <div className="report-summary-text">
                  <p className="meta-label">AI summary</p>
                  <p
                    className={`investigation-summary${summaryExpanded ? ' is-expanded' : ''}`}
                    id="website-report-summary-body"
                  >
                    {summary}
                  </p>
                  {summaryIsLong && (
                    <button
                      type="button"
                      className="link-button report-summary-toggle"
                      onClick={() => setSummaryExpanded((open) => !open)}
                      aria-expanded={summaryExpanded}
                      aria-controls="website-report-summary-body"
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
          </section>
        </div>
      )}

      <section className="surface surface--full enter" aria-labelledby="website-history-title">
        <div className="surface-head">
          <div>
            <h3 className="surface-title" id="website-history-title">Website history</h3>
            <p className="surface-sub">Scanned URLs · newest first</p>
          </div>
          <span className="surface-icon"><RefreshCw aria-hidden="true" size={17} /></span>
        </div>

        <div className="website-filter">
          <label className="meta-label" htmlFor="website-filter">Filter website history</label>
          <select
            id="website-filter"
            className="input"
            value={filter}
            onChange={(event) => setFilter(event.currentTarget.value as Filter)}
          >
            <option value="all">All</option>
            <option value="malicious">Phishing</option>
            <option value="safe">Safe</option>
            <option value="none">Unlabeled</option>
          </select>
        </div>

        {listError && <ErrorMessage title="List unavailable" message={listError} />}
        {!listError && items === null && <p className="field-hint">Loading website history…</p>}
        {!listError && items !== null && items.length === 0 && (
          <p className="field-hint">
            {filter === 'all' ? 'No website scans yet. Scan a URL to start.' : 'No scans match this filter.'}
          </p>
        )}
        {!listError && items !== null && items.length > 0 && (
          <ul className="website-list">
            {items.map((item) => {
              const combined =
                typeof item.combined_score === 'number' ? item.combined_score : item.score;
              const band = item.combined_band ?? item.risk_band ?? 'low';
              const scored = typeof combined === 'number';
              return (
                <li key={item.id} className="website-row">
                  <div className="website-row__main">
                    <code className="website-url">{defang(item.url)}</code>
                    <span className="website-row__meta">
                      {verdictLabel(item.analyst_verdict)}
                      {' · '}
                      {when(item.received_at)}
                      {' · '}
                      {item.status === 'failed' ? 'Scan failed' : item.status}
                    </span>
                  </div>
                  <div className="website-row__score">
                    {scored ? (
                      <>
                        <span className="mailbox-inbox__score">
                          {combined}
                          <span className="mailbox-inbox__score-max">/100</span>
                        </span>
                        <span className={`mailbox-inbox__band mailbox-inbox__band--${band}`}>
                          {band}
                        </span>
                      </>
                    ) : (
                      <span className="mailbox-inbox__pending">
                        {item.status === 'failed' ? 'No result' : 'Not scanned'}
                      </span>
                    )}
                  </div>
                  <div className="website-row__actions">
                    <button
                      type="button"
                      className="btn btn--ghost btn--small"
                      onClick={() => void openReport(item.id)}
                      aria-label={`Open report for ${defang(item.url)}`}
                    >
                      Open report
                    </button>
                    <button
                      type="button"
                      className="btn btn--ghost btn--small"
                      onClick={() => void remove(item.id)}
                      aria-label={`Delete scan for ${defang(item.url)}`}
                    >
                      <Trash2 aria-hidden="true" size={14} />
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {fullOpen && report && (
        <WebsiteFullReport
          report={report}
          pdfExport={pdfState}
          onExportPdf={() => void exportPdf()}
          onBack={() => setFullOpen(false)}
          onSetVerdict={(value) => void labelReport(value)}
          verdictSaving={verdictSaving}
          verdictError={verdictError}
        />
      )}
    </div>
  );
}
