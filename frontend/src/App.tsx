import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type ReactNode } from 'react';
import { API_BASE, kindForStatus } from './api/client';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Cpu,
  FileText,
  Inbox,
  LayoutDashboard,
  LoaderCircle,
  ChevronDown,
  LockKeyhole,
  Mail,
  Menu,
  RotateCcw,
  ScanLine,
  ScrollText,
  Settings2,
  ShieldCheck,
  UploadCloud,
  X,
} from 'lucide-react';
import InvestigationLookup from './components/report/InvestigationLookup';
import MailboxInbox from './components/report/MailboxInbox';
import MailboxConnection from './components/report/MailboxConnection';
import LandingPage from './components/report/LandingPage';
import { useRoute } from './hooks/useRoute';
import ReportView from './components/report/ReportView';
import FullReportPage from './components/report/FullReportPage';
import InvestigationReportCard from './components/report/InvestigationReportCard';
import { useInvestigationReport } from './hooks/useInvestigationReport';
import { formatBytes } from './utils/format';
import { safeApiMessage } from './utils/api-messages';

type Phase = 'idle' | 'uploading' | 'analyzing' | 'success' | 'error';

interface UploadResult {
  id: string;
  status: string;
  sha256?: string;
  sizeBytes?: number;
}

type ChipTone = 'neutral' | 'ready' | 'waiting' | 'busy';

export { API_BASE };

// Mirrors PHISHGUARD_MAX_UPLOAD_BYTES in backend/app/core/config.py and
// Architecture Revision 5.2.2 §10.2. The backend remains authoritative.
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const MAX_UPLOAD_LABEL = '10 MiB';

function Chip({ icon, children, tone = 'neutral' }: { icon: ReactNode; children: ReactNode; tone?: ChipTone }) {
  return (
    <span className={`status-chip status-chip--${tone}`}>
      {icon}
      {children}
    </span>
  );
}

function App() {
  const [file, setFile] = useState<File | null>(null);
  const [phase, setPhase] = useState<Phase>('idle');
  const [progress, setProgress] = useState(0);
  const [message, setMessage] = useState('');
  const [result, setResult] = useState<UploadResult | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [lookupKey, setLookupKey] = useState(0);
  const [route, navigate] = useRoute();
  const [investigateOpen, setInvestigateOpen] = useState(true);
  const [fullReportOpen, setFullReportOpen] = useState(false);

  const fileInput = useRef<HTMLInputElement>(null);
  const request = useRef<XMLHttpRequest | null>(null);
  const reportRef = useRef<HTMLElement>(null);
  const fullReportRef = useRef<HTMLDivElement>(null);
  const report = useInvestigationReport();
  const mounted = useRef(true);
  const uploadSettled = useRef(false);
  const uploadCancelled = useRef(false);
  const dragDepth = useRef(0);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      request.current?.abort();
      request.current = null;
    };
  }, []);

  const busy = phase === 'uploading' || phase === 'analyzing';
  const reportRetrievalFailed = phase === 'success' && report.state.status === 'error';
  const displayMessage =
    phase === 'success' && report.state.status === 'loaded'
      ? 'Investigation completed. Report ready.'
      : reportRetrievalFailed
        ? 'Upload accepted. Investigation report unavailable.'
        : message;

  function handleFileSelection(candidate: File | undefined) {
    if (!candidate) {
      setFile(null);
      setPhase('error');
      setProgress(0);
      setMessage('No file selected. Choose a valid .eml file.');
      setResult(null);
      setCopied(false);
      return;
    }
    const isEml = candidate.name.toLowerCase().endsWith('.eml') || candidate.type === 'message/rfc822';
    if (!isEml) {
      setFile(null);
      setPhase('error');
      setProgress(0);
      setMessage('Unsupported file format. Please select a valid .eml file.');
      setResult(null);
      setCopied(false);
      return;
    }
    if (candidate.size > MAX_UPLOAD_BYTES) {
      setFile(null);
      setPhase('error');
      setProgress(0);
      setMessage(`File exceeds the ${MAX_UPLOAD_LABEL} limit. Choose a smaller .eml file.`);
      setResult(null);
      setCopied(false);
      return;
    }
    setFile(candidate);
    setPhase('idle');
    setProgress(0);
    setMessage('');
    setResult(null);
    setCopied(false);
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const selected = input.files?.[0];
    handleFileSelection(selected);
    // Reset input value after capturing File so the same file can fire change again.
    input.value = '';
  }

  function clearSelectedFile() {
    if (fileInput.current) fileInput.current.value = '';
    setFile(null);
    setProgress(0);
    setMessage('');
    setCopied(false);
    setPhase((current) => (current === 'success' ? 'success' : 'idle'));
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    event.stopPropagation();
    dragDepth.current = 0;
    setDragActive(false);
    if (busy) return;
    handleFileSelection(event.dataTransfer.files?.[0]);
  }

  function reset() {
    dragDepth.current = 0;
    setDragActive(false);
    uploadCancelled.current = true;
    request.current?.abort();
    request.current = null;
    if (fileInput.current) fileInput.current.value = '';
    setFile(null);
    setPhase('idle');
    setProgress(0);
    setMessage('');
    setResult(null);
    setCopied(false);
    report.reset();
    setLookupKey((value) => value + 1);
  }

  function submit() {
    if (!file || busy) return;

    const xhr = new XMLHttpRequest();
    request.current = xhr;
    uploadSettled.current = false;
    uploadCancelled.current = false;
    setPhase('uploading');
    setProgress(0);
    setMessage('');
    setResult(null);
    setCopied(false);
    report.reset();

    xhr.upload.onprogress = (event) => {
      if (!mounted.current || uploadSettled.current) return;
      if (event.lengthComputable) {
        setProgress(Math.min(100, Math.round((event.loaded / event.total) * 100)));
      }
    };
    xhr.upload.onload = () => {
      if (!mounted.current || uploadSettled.current) return;
      setPhase('analyzing');
      setProgress(100);
    };
    xhr.onload = () => {
      if (!mounted.current || uploadSettled.current) return;
      uploadSettled.current = true;
      if (request.current === xhr) request.current = null;
      try {
        const body = JSON.parse(xhr.responseText) as Record<string, unknown>;
        if (xhr.status === 201 && typeof body.id === 'string') {
          setResult({
            id: body.id,
            status: typeof body.status === 'string' ? body.status : 'unknown',
            sha256: typeof body.sha256 === 'string' ? body.sha256 : undefined,
            sizeBytes: typeof body.size_bytes === 'number' ? body.size_bytes : undefined,
          });
          setPhase('success');
          setMessage('Upload accepted. Retrieving the investigation report…');
          void report.load(body.id);
          return;
        }
      } catch {
        // Fall through to the safe status-based message below.
      }
      setPhase('error');
      setMessage(safeApiMessage(xhr.status, kindForStatus(xhr.status)));
    };
    xhr.onerror = () => {
      if (!mounted.current || uploadSettled.current) return;
      uploadSettled.current = true;
      if (request.current === xhr) request.current = null;
      setPhase('error');
      setMessage(safeApiMessage(null, 'network'));
    };
    xhr.onabort = () => {
      if (request.current === xhr) request.current = null;
      if (!mounted.current || uploadCancelled.current) {
        uploadCancelled.current = false;
        return;
      }
      if (uploadSettled.current) return;
      uploadSettled.current = true;
      setPhase('idle');
      setMessage('Upload cancelled.');
    };

    xhr.open('POST', `${API_BASE}/api/v1/emails`);
    xhr.setRequestHeader('Content-Type', 'message/rfc822');
    xhr.send(file);
  }

  async function copyId() {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.id);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  // "Investigate" is a parent entry that expands into the two ways of getting
  // a message in. Collapsed it is still clickable: the first click opens it.
  const investigateChildren = [
    {
      label: 'Upload .eml',
      route: 'upload' as const,
      icon: <UploadCloud aria-hidden="true" size={16} />,
      hint: 'A file you provide',
    },
    {
      label: 'Connect email',
      route: 'mailbox' as const,
      icon: <Mail aria-hidden="true" size={16} />,
      hint: 'A mailbox PHISHGUARD polls',
    },
  ];

  const secondaryNav = [
    {
      label: 'Report',
      icon: <ScrollText aria-hidden="true" size={18} />,
      active: false,
      disabled: report.state.status !== 'loaded',
      onClick: () => reportRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    },
    {
      label: 'Settings',
      icon: <Settings2 aria-hidden="true" size={18} />,
      active: false,
      disabled: true,
      onClick: () => {},
    },
  ];

  return (
    <>
      <div className="ambient-grid" aria-hidden="true" />
      <div className="ambient-glow ambient-glow--cyan" aria-hidden="true" />
      <div className="ambient-glow ambient-glow--violet" aria-hidden="true" />
      {navOpen && <div className="scrim" onClick={() => setNavOpen(false)} aria-hidden="true" />}

      <div className={`app-shell${fullReportOpen ? ' app-shell--background' : ''}`} aria-hidden={fullReportOpen}>
        <aside className={`sidebar${navOpen ? ' is-open' : ''}`} aria-label="Primary navigation">
          <div className="brand">
            <span className="brand-mark">
              <ShieldCheck aria-hidden="true" size={21} />
            </span>
            <div>
              <div className="brand-name">PHISHGUARD</div>
              <span className="brand-sub">Neural Sentinel</span>
            </div>
            <button
              type="button"
              className="icon-button close-nav"
              onClick={() => setNavOpen(false)}
              aria-label="Close navigation"
            >
              <X aria-hidden="true" size={18} />
            </button>
          </div>

          <div className="sidebar-section">
            <p className="nav-label">Command</p>
            <ul className="nav-list">
              <li>
                <button
                  type="button"
                  className={`nav-item${route === 'home' ? ' active' : ''}`}
                  aria-current={route === 'home' ? 'page' : undefined}
                  onClick={() => {
                    navigate('home');
                    setNavOpen(false);
                  }}
                >
                  <LayoutDashboard aria-hidden="true" size={18} />
                  Overview
                  <span className="nav-index">00</span>
                </button>
              </li>
              <li>
                {/* Buttons, not anchors: the report UI is asserted to contain
                    no links at all, and a nav anchor would break that. */}
                <button
                  type="button"
                  className={`nav-item${investigateOpen ? ' active' : ''}`}
                  aria-expanded={investigateOpen}
                  aria-controls="investigate-subnav"
                  onClick={() => setInvestigateOpen((open) => !open)}
                >
                  <LayoutDashboard aria-hidden="true" size={18} />
                  Investigate
                  <span className="nav-index">01</span>
                  <ChevronDown
                    aria-hidden="true"
                    size={14}
                    className={`nav-caret${investigateOpen ? ' is-open' : ''}`}
                  />
                </button>
                {investigateOpen && (
                  <ul className="nav-sublist" id="investigate-subnav">
                    {investigateChildren.map((child, index) => {
                      const selected = route === child.route;
                      return (
                        <li key={child.route}>
                          <button
                            type="button"
                            className={`nav-item nav-item--sub${selected ? ' active' : ''}`}
                            aria-current={selected ? 'page' : undefined}
                            onClick={() => {
                              navigate(child.route);
                              setNavOpen(false);
                            }}
                          >
                            {child.icon}
                            <span className="nav-sub-text">
                              {child.label}
                              <small>{child.hint}</small>
                            </span>
                            <span className="nav-index">{`01.${index + 1}`}</span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </li>
              {secondaryNav.map((item, index) => (
                <li key={item.label}>
                  <button
                    type="button"
                    className={`nav-item${item.active ? ' active' : ''}`}
                    aria-current={item.active ? 'page' : undefined}
                    disabled={item.disabled}
                    onClick={item.onClick}
                  >
                    {item.icon}
                    {item.label}
                    <span className="nav-index">{item.disabled ? 'LATER' : `0${index + 2}`}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>

          <div className="sidebar-foot">
            <span className="sidebar-foot-label">Pass 2 · Report review</span>
            Stored reports are retrieved on demand. No investigation history is kept.
          </div>
        </aside>

        <div className="main">
          <header className="topbar">
            <button
              type="button"
              className="menu-button"
              onClick={() => setNavOpen(true)}
              aria-label="Open navigation"
              aria-expanded={navOpen}
            >
              <Menu aria-hidden="true" size={18} />
            </button>
            <div>
              <h1 className="topbar-title">Investigation command</h1>
              <p className="topbar-sub">Neural Sentinel · Threat intake</p>
            </div>
            <div className="topbar-status">
              <Chip tone="neutral" icon={<LockKeyhole aria-hidden="true" size={13} />}>
                Local API
              </Chip>
              {busy && (
                <Chip tone="busy" icon={<span className="live-dot live-dot--pulse" aria-hidden="true" />}>
                  {phase === 'uploading' ? 'Uploading' : 'Awaiting server'}
                </Chip>
              )}
              {report.state.status === 'loading' && (
                <Chip tone="busy" icon={<span className="live-dot live-dot--pulse" aria-hidden="true" />}>
                  Loading report
                </Chip>
              )}
            </div>
          </header>

          <main className="workspace">
            <div className="command-header" hidden={route === 'home'}>
              <div>
                <p className="command-kicker">
                  {route === 'mailbox' ? (
                    <><Inbox aria-hidden="true" size={15} /> Mailbox intake / continuous collection</>
                  ) : (
                    <><UploadCloud aria-hidden="true" size={15} /> Manual intake / single evidence file</>
                  )}
                </p>
                <h2 className="command-title">
                  {route === 'mailbox' ? <>Watch. Collect. Verify.</> : <>Drop. Parse. Explain.</>}
                </h2>
                <p className="command-desc">
                  {route === 'mailbox'
                    ? 'Connect one mailbox over IMAPS. PHISHGUARD polls it at a fixed interval, ingests new messages, and only accepts SPF, DKIM and DMARC results written by the receiving server it authenticated to.'
                    : 'Hand PHISHGUARD one raw .eml file. It is preserved as evidence, parsed without execution, scored by the deterministic engine, and explained in plain language.'}
                </p>
              </div>
              <div className="command-meta">
                <div className="meta-item">
                  <span className="meta-label">Engine</span>
                  <span className="meta-value"><Activity aria-hidden="true" size={12} /> Deterministic</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">Scope</span>
                  <span className="meta-value">
                    {route === 'mailbox' ? 'Whole mailbox' : 'Single evidence'}
                  </span>
                </div>
              </div>
            </div>

            {route === 'home' && <LandingPage onNavigate={navigate} />}

            <div className="workspace-grid" hidden={route === 'home'}>
              <section
                className="surface surface--upload enter"
                aria-busy={busy}
                aria-labelledby="upload-title"
                hidden={route !== 'upload'}
              >
                <div className="surface-head">
                  <div>
                    <h3 className="surface-title" id="upload-title">Evidence workspace</h3>
                    <p className="surface-sub">Raw .eml · maximum 10 MiB</p>
                  </div>
                  <span className="surface-icon"><ScanLine aria-hidden="true" size={17} /></span>
                </div>

                <input
                  ref={fileInput}
                  type="file"
                  accept=".eml"
                  className="sr-only"
                  onChange={onFileChange}
                  tabIndex={-1}
                  aria-hidden="true"
                />
                <div
                  className={`upload-frame${dragActive ? ' is-active' : ''}${busy ? ' is-busy' : ''}`}
                  aria-label="Email upload drop zone. Drag and drop a .eml file, or choose a file."
                  onDragOver={(event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    if (!busy) setDragActive(true);
                  }}
                  onDragEnter={(event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    dragDepth.current += 1;
                    if (!busy) setDragActive(true);
                  }}
                  onDragLeave={(event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    dragDepth.current = Math.max(0, dragDepth.current - 1);
                    if (dragDepth.current === 0) setDragActive(false);
                  }}
                  onDrop={onDrop}
                >
                  <span className="upload-icon">
                    {busy ? <Cpu aria-hidden="true" size={26} /> : <UploadCloud aria-hidden="true" size={26} />}
                  </span>
                  <h4 className="upload-title">{file ? 'Evidence acquired' : 'Deploy an .eml file'}</h4>
                  <p className="upload-help">
                    Drag a message into the scan field, or use the file picker below. The button is
                    the keyboard-accessible alternative to dragging.
                  </p>
                  {file && (
                    <span className="file-chip file-chip--ready" aria-live="polite">
                      <FileText aria-hidden="true" size={14} />
                      <span className="file-name">{file.name}</span>
                      <span className="file-meta">{formatBytes(file.size)} · Ready to investigate</span>
                      <button
                        type="button"
                        className="icon-button file-clear"
                        onClick={clearSelectedFile}
                        aria-label="Remove selected file"
                      >
                        <X aria-hidden="true" size={13} />
                      </button>
                    </span>
                  )}
                </div>

                <div className="actions">
                  <button
                    type="button"
                    className="btn btn--ghost"
                    onClick={() => fileInput.current?.click()}
                    disabled={busy}
                  >
                    Choose .eml file
                  </button>
                  <button
                    type="button"
                    className="btn btn--primary"
                    onClick={submit}
                    disabled={!file || busy}
                  >
                    {busy ? <LoaderCircle aria-hidden="true" size={16} /> : <ShieldCheck aria-hidden="true" size={16} />}
                    {phase === 'uploading' ? 'Uploading…' : phase === 'analyzing' ? 'Awaiting server…' : 'Start investigation'}
                  </button>
                  <button type="button" className="btn btn--ghost" onClick={reset} disabled={!file && !message}>
                    <RotateCcw aria-hidden="true" size={15} />
                    Reset
                  </button>
                </div>

                {(phase === 'uploading' || phase === 'analyzing') && (
                  <div className="progress-block">
                    <div className="progress-label">
                      <span>{phase === 'analyzing' ? 'Server analysis' : 'Transfer'}</span>
                      <span>{phase === 'analyzing' ? 'Waiting' : `${progress}%`}</span>
                    </div>
                    <div
                      className="progress-track"
                      role="progressbar"
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={phase === 'analyzing' ? 100 : progress}
                      aria-label="Upload progress"
                    >
                      <div className="progress-fill" style={{ width: `${phase === 'analyzing' ? 100 : progress}%` }} />
                    </div>
                    {phase === 'analyzing' && (
                      <div className="processing">
                        <p>Awaiting the analysis response. No live detection events are shown.</p>
                      </div>
                    )}
                  </div>
                )}

                {message && (
                  <div
                    className={`feedback ${phase === 'error' || reportRetrievalFailed ? 'feedback--error' : 'feedback--success'}`}
                    role={phase === 'error' || reportRetrievalFailed ? 'alert' : 'status'}
                    aria-live="polite"
                  >
                    {phase === 'error' || reportRetrievalFailed ? <AlertTriangle aria-hidden="true" size={17} /> : <CheckCircle2 aria-hidden="true" size={17} />}
                    <div>
                      <strong>{phase === 'error' || reportRetrievalFailed ? 'Request failed' : 'Status'}</strong>
                      <p>{displayMessage}</p>
                    </div>
                  </div>
                )}
              </section>

              {/* Rendered only in mailbox mode: mounting it would fire the
                  status and list requests on an untouched page. */}
              {route === 'mailbox' && (
              <section
                className="surface surface--mount enter"
                aria-labelledby="mailbox-title"
              >
                <div className="surface-head">
                  <div>
                    <h3 className="surface-title" id="mailbox-title">Mailbox workspace</h3>
                    <p className="surface-sub">IMAPS · app password · polled every 60 s</p>
                  </div>
                  <span className="surface-icon"><Mail aria-hidden="true" size={17} /></span>
                </div>

                <MailboxConnection onChanged={() => setLookupKey((value) => value + 1)} />

                <div className="mailbox-workspace__list">
                  <MailboxInbox
                    refreshKey={lookupKey}
                    disabled={busy}
                    onSelect={(uuid) => {
                      void report.load(uuid);
                    }}
                  />
                </div>
              </section>
              )}

              <InvestigationReportCard
                reportState={report.state}
                uploadBusy={busy}
                onViewFullReport={() => {
                  setFullReportOpen(true);
                }}
                onRetry={() => {
                  if (report.state.status === 'error') void report.load(report.state.uuid);
                }}
                onCancel={report.cancel}
              />
            </div>

            <section
              className="uuid-panel enter"
              ref={reportRef}
              aria-labelledby="investigation-id-title"
              hidden={route !== 'upload'}
            >
              <div className="surface-head">
                <div>
                  <h3 className="surface-title" id="investigation-id-title">Evidence reference</h3>
                  <p className="surface-sub">Automatic UUID · advanced manual lookup · in-memory only</p>
                </div>
                <span className="surface-icon surface-icon--violet"><FileText aria-hidden="true" size={17} /></span>
              </div>

              {result ? (
                <>
                  <div className="feedback feedback--success" role="status" aria-live="polite">
                    <CheckCircle2 aria-hidden="true" size={17} />
                    <div>
                      <strong>Upload accepted · status {result.status}</strong>
                      <p>The investigation report was requested automatically. This UUID is retained for advanced recovery.</p>
                    </div>
                  </div>
                  <div className="uuid-row">
                    <code className="uuid-code">{result.id}</code>
                    <button type="button" className="link-button" onClick={copyId}>
                      <Copy aria-hidden="true" size={13} /> {copied ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  {(result.sha256 || result.sizeBytes !== undefined) && (
                    <div className="meta-grid">
                      {result.sha256 && <span>SHA-256 · {result.sha256}</span>}
                      {result.sizeBytes !== undefined && <span>RECEIVED · {formatBytes(result.sizeBytes)}</span>}
                    </div>
                  )}
                </>
              ) : (
                <div className="empty-state">
                  <h3>No investigation ID yet</h3>
                  <p>
                    A successful upload shows its UUID above. You can also enter any known evidence
                    UUID in the lookup below to retrieve its stored report. Failed uploads never
                    produce an ID here.
                  </p>
                </div>
              )}

              <details className="advanced-lookup">
                <summary>Advanced: retrieve an existing evidence UUID</summary>
                <InvestigationLookup
                  loading={report.state.status === 'loading' || busy}
                  resetKey={lookupKey}
                  onLoad={(uuid) => {
                    void report.load(uuid);
                  }}
                />
              </details>
            </section>

            {report.state.status === 'loaded' && (
              <div className="full-report-wrapper" ref={fullReportRef} id="full-report">
                <ReportView bundle={report.state.bundle} />
              </div>
            )}
          </main>
        </div>
      </div>

      {fullReportOpen && (
        <FullReportPage
          reportState={report.state}
          onBack={() => setFullReportOpen(false)}
          onRetry={() => {
            if (report.state.status === 'error') void report.load(report.state.uuid);
          }}
          onCancel={report.cancel}
        />
      )}
    </>
  );
}

export default App;
