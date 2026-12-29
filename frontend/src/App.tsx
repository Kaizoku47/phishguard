import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type ReactNode } from 'react';
import { API_BASE, kindForStatus, setMailboxFolder as setMailboxFolderName } from './api/client';
import {
  Activity,
  CheckCircle2,
  Cpu,
  FileText,
  Inbox,
  LayoutDashboard,
  LoaderCircle,
  ChevronDown,
  Globe,
  LockKeyhole,
  Mail,
  Menu,
  RotateCcw,
  ScanLine,
  Search,
  ScrollText,
  Settings2,
  ShieldCheck,
  UploadCloud,
  X,
} from 'lucide-react';
import MailboxInbox from './components/report/MailboxInbox';
import MailboxConnection from './components/report/MailboxConnection';
import ModelPicker from './components/ModelPicker';
import type { MailboxStatus } from './api/types';
import LandingPage from './components/report/LandingPage';
import { useRoute } from './hooks/useRoute';
import FullReportPage from './components/report/FullReportPage';
import WebsitePage from './components/report/WebsitePage';
import SettingsPage from './components/settings/SettingsPage';
import InvestigationReportCard, { type CardStage } from './components/report/InvestigationReportCard';
import { useInvestigationReport } from './hooks/useInvestigationReport';
import { useInvestigationProgress } from './hooks/useInvestigationProgress';
import { formatBytes } from './utils/format';
import { logTechnicalError, safeApiMessage } from './utils/api-messages';
import ErrorMessage from './components/ErrorMessage';

type Phase = 'idle' | 'uploading' | 'analyzing' | 'success' | 'error';

type ChipTone = 'neutral' | 'ready' | 'waiting' | 'busy';

export { API_BASE };

// Mirrors PHISHGUARD_MAX_UPLOAD_BYTES in backend/app/core/config.py and
// Architecture Revision 5.2.2 §10.2. The backend remains authoritative.
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const MAX_UPLOAD_LABEL = '10 MiB';

/** How long the inbox keeps asking for mail after a folder switch.
 *
 * The poller collects in the background, ten messages per cycle, so a fresh
 * folder fills up over several seconds. Polling briefly keeps the list in step
 * with that instead of leaving the operator to reload the page.
 */
const FOLDER_SETTLE_INTERVAL_MS = 3000;
const FOLDER_SETTLE_TICKS = 10;

/** Random key the upload request uses so the UI can poll its live stage. */
function newProgressKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (char) => {
    const value = Math.floor(Math.random() * 16);
    const digit = char === 'x' ? value : (value & 0x3) | 0x8;
    return digit.toString(16);
  });
}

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
  const [uploadProgressKey, setUploadProgressKey] = useState<string | null>(null);
  const uploadStage = useInvestigationProgress(uploadProgressKey);
  const [progress, setProgress] = useState(0);
  const [message, setMessage] = useState('');
  const [dragActive, setDragActive] = useState(false);
  // Desktop: the sidebar collapses to zero width. Mobile: it slides over the
  // content behind a scrim. One state drives both.
  const [navOpen, setNavOpen] = useState(false);
  const [navCollapsed, setNavCollapsed] = useState(false);
  const [isMobile, setIsMobile] = useState(false);
  const [lookupKey, setLookupKey] = useState(0);
  // The resumed connection state, reported by the connection card. Collected
  // mail is only meaningful once a mailbox is actually connected; a passing
  // credential test proves the login works, it does not collect anything.
  const [mailboxConnected, setMailboxConnected] = useState(false);
  // The folder currently being listed. The inbox owns the picker; the
  // connection card owns the list of folders.
  const [mailboxFolders, setMailboxFolderList] = useState<string[]>([]);
  const [activeMailboxFolder, setActiveMailboxFolder] = useState<string | null>(null);
  // The settle poll after a folder switch. Kept in a ref so leaving the page
  // can stop it instead of polling a component that is no longer there.
  const folderSettleTimer = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (folderSettleTimer.current !== null) {
        window.clearInterval(folderSettleTimer.current);
      }
    },
    [],
  );

  // Changing folder from the inbox saves it on the server, then reloads the
  // list, because the new folder holds different mail.
  async function changeMailboxFolder(folder: string) {
    const previous = activeMailboxFolder;
    if (folder === previous) return;
    // Switch the inbox at once so the skeleton appears while the save call is
    // in flight. Waiting for the server here left the old folder on screen.
    setActiveMailboxFolder(folder);
    setLookupKey((value) => value + 1);
    try {
      const updated = await setMailboxFolderName(folder);
      const saved = updated.folder ?? folder;
      if (saved !== folder) {
        setActiveMailboxFolder(saved);
        setLookupKey((value) => value + 1);
      }
      // The poller collects in the background, a batch at a time, so the first
      // fetch after a switch can still be empty. Keep asking for a while: the
      // operator should not have to reload the browser to see the mail arrive.
      let ticks = 0;
      if (folderSettleTimer.current !== null) {
        window.clearInterval(folderSettleTimer.current);
      }
      folderSettleTimer.current = window.setInterval(() => {
        ticks += 1;
        setLookupKey((value) => value + 1);
        if (ticks >= FOLDER_SETTLE_TICKS && folderSettleTimer.current !== null) {
          window.clearInterval(folderSettleTimer.current);
          folderSettleTimer.current = null;
        }
      }, FOLDER_SETTLE_INTERVAL_MS);
    } catch {
      // The save failed, so the mailbox still collects the old folder. Put the
      // list back on it; the connection card shows the failed state.
      setActiveMailboxFolder(previous);
      setLookupKey((value) => value + 1);
    }
  }
  // The whole status, so the inbox panel can stay on the page and say why it is
  // not collecting rather than vanishing when something is wrong.
  const [mailboxStatus, setMailboxStatus] = useState<MailboxStatus | null>(null);
  const [route, navigate] = useRoute();
  const [investigateOpen, setInvestigateOpen] = useState(false);
  // Desktop rail only: a labeled panel beside the Investigate icon. Hover with
  // intent delay, focus, or click all open it; leaving or Escape closes it.
  const [flyoutOpen, setFlyoutOpen] = useState(false);
  const flyoutTimers = useRef<{ open?: ReturnType<typeof setTimeout>; close?: ReturnType<typeof setTimeout> }>({});
  const railCollapsed = !isMobile && navCollapsed;
  const [fullReportOpen, setFullReportOpen] = useState(false);

  const fileInput = useRef<HTMLInputElement>(null);
  const request = useRef<XMLHttpRequest | null>(null);
  const reportHostRef = useRef<HTMLDivElement>(null);

  // The summary card is the only place a loaded result renders, so every entry
  // point scrolls to it rather than leaving the user where they clicked.
  function scrollToReport() {
    reportHostRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  // One report controller per page. A single shared controller meant a report
  // opened on the upload page stayed visible on the mailbox page (and back).
  const uploadReport = useInvestigationReport();
  const mailboxReport = useInvestigationReport();
  const report = route === 'mailbox' ? mailboxReport : uploadReport;
  const mounted = useRef(true);
  const uploadSettled = useRef(false);
  const uploadCancelled = useRef(false);
  const dragDepth = useRef(0);

  // The two layouts need different behaviour from one button, so the breakpoint
  // is tracked rather than duplicated in CSS-only media queries.
  useEffect(() => {
    const query = window.matchMedia('(max-width: 820px)');
    const sync = () => {
      setIsMobile(query.matches);
      // Leaving mobile clears the overlay state; entering it clears the
      // desktop collapse, so neither leaves the other's state stuck.
      if (query.matches) setNavCollapsed(false);
      else setNavOpen(false);
    };
    sync();
    query.addEventListener('change', sync);
    return () => query.removeEventListener('change', sync);
  }, []);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      clearTimeout(flyoutTimers.current.open);
      clearTimeout(flyoutTimers.current.close);
      request.current?.abort();
      request.current = null;
    };
  }, []);

  // Investigate starts collapsed on a first visit (the overview page is what a
  // new visitor sees), but a deep link to either child route, or arriving on
  // one from the landing page, must expand the group so the active child is
  // visible. A deliberate collapse by the operator is preserved: this only
  // reacts to route changes.
  useEffect(() => {
    if (route === 'upload' || route === 'mailbox' || route === 'website') setInvestigateOpen(true);
  }, [route]);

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
        return;
    }
    const isEml = candidate.name.toLowerCase().endsWith('.eml') || candidate.type === 'message/rfc822';
    if (!isEml) {
      setFile(null);
      setPhase('error');
      setProgress(0);
      setMessage('Unsupported file format. Please select a valid .eml file.');
        return;
    }
    if (candidate.size > MAX_UPLOAD_BYTES) {
      setFile(null);
      setPhase('error');
      setProgress(0);
      setMessage(`File exceeds the ${MAX_UPLOAD_LABEL} limit. Choose a smaller .eml file.`);
        return;
    }
    setFile(candidate);
    setPhase('idle');
    setProgress(0);
    setMessage('');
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
    setUploadProgressKey(null);
    setProgress(0);
    setMessage('');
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
    const progressKey = newProgressKey();
    setUploadProgressKey(progressKey);
    setProgress(0);
    setMessage('');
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
      setUploadProgressKey(null);
      let detail: string | null = null;
      try {
        const body = JSON.parse(xhr.responseText) as Record<string, unknown>;
        if (xhr.status === 201 && typeof body.id === 'string') {
          setPhase('success');
          setMessage('Upload accepted. Retrieving the investigation report…');
          // The new message is already stored, so the history list must reload to
          // show it. Without this it stays stale until the Refresh button is used.
          setLookupKey((value) => value + 1);
          void report.load(body.id);
          return;
        }
        if (typeof body.detail === 'string') detail = body.detail;
      } catch {
        // Fall through to the safe status-based message below.
      }
      setPhase('error');
      logTechnicalError(`upload returned status ${xhr.status}`, xhr.responseText);
      setMessage(safeApiMessage(xhr.status, kindForStatus(xhr.status), detail));
    };
    xhr.onerror = () => {
      if (!mounted.current || uploadSettled.current) return;
      uploadSettled.current = true;
      if (request.current === xhr) request.current = null;
      setUploadProgressKey(null);
      setPhase('error');
      logTechnicalError('upload failed: network error');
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
      setUploadProgressKey(null);
      setPhase('idle');
      setMessage('Upload cancelled.');
    };

    xhr.open('POST', `${API_BASE}/api/v1/emails`);
    xhr.setRequestHeader('Content-Type', 'message/rfc822');
    xhr.setRequestHeader('X-Investigation-Progress', progressKey);
    xhr.send(file);
  }

  function openFlyout(immediate = false) {
    clearTimeout(flyoutTimers.current.close);
    clearTimeout(flyoutTimers.current.open);
    if (immediate) setFlyoutOpen(true);
    else flyoutTimers.current.open = setTimeout(() => setFlyoutOpen(true), 150);
  }

  function closeFlyout(delayed = false) {
    clearTimeout(flyoutTimers.current.open);
    clearTimeout(flyoutTimers.current.close);
    if (delayed) flyoutTimers.current.close = setTimeout(() => setFlyoutOpen(false), 250);
    else setFlyoutOpen(false);
  }

  // The rail is collapsed: clicking the parent icon opens the flyout instead of
  // silently expanding a sublist the rail cannot show.
  function onInvestigateClick() {
    if (railCollapsed) setFlyoutOpen((open) => !open);
    else setInvestigateOpen((open) => !open);
  }

  // "Investigate" is a parent entry that expands into the two ways of getting
  // a message in. Collapsed it is still clickable: the first click opens it.
  // The parent is "current" whenever one of its children is the open page, and
  // the flyout's open state does not make it look like the current page.
  const investigateCurrent = route === 'upload' || route === 'mailbox' || route === 'website';

  const investigateChildren = [
    {
      label: 'Upload .eml',
      route: 'upload' as const,
      icon: <UploadCloud aria-hidden="true" size={16} />,
    },
    {
      label: 'Connect email',
      route: 'mailbox' as const,
      icon: <Mail aria-hidden="true" size={16} />,
    },
  ];
  // Each source tab owns its own sub-list. The Website tab must not show the
  // email-only entries, and its own entry carries the active state.
  const visibleInvestigateChildren =
    route === 'website'
      ? [
          {
            label: 'Website check',
            route: 'website' as const,
            icon: <Globe aria-hidden="true" size={16} />,
          },
        ]
      : investigateChildren;

  const secondaryNav = [
    {
      label: 'Settings',
      icon: <Settings2 aria-hidden="true" size={18} />,
      active: route === 'settings',
      disabled: false,
      onClick: () => {
        navigate('settings');
        setNavOpen(false);
      },
    },
  ];

  return (
    <>
      <div className="ambient-grid" aria-hidden="true" />
      <div className="ambient-glow ambient-glow--cyan" aria-hidden="true" />
      <div className="ambient-glow ambient-glow--violet" aria-hidden="true" />
      {navOpen && <div className="scrim" onClick={() => setNavOpen(false)} aria-hidden="true" />}

      <div
        className={`app-shell${fullReportOpen ? ' app-shell--background' : ''}${
          !isMobile && navCollapsed ? ' app-shell--collapsed' : ''
        }`}
        aria-hidden={fullReportOpen}
      >
        <aside className={`sidebar${navOpen ? ' is-open' : ''}`} aria-label="Primary navigation">
          <div className="brand">
            <button
              type="button"
              className="brand-home"
              onClick={() => {
                navigate('home');
                setNavOpen(false);
              }}
              aria-label="PHISHGUARD home"
            >
              <span className="brand-mark" aria-hidden="true">
                <ShieldCheck aria-hidden="true" size={21} />
              </span>
              <span className="brand-name nav-text">PHISHGUARD</span>
            </button>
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
            <p className="nav-label nav-text">Command</p>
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
                  <span className="nav-text">Overview</span>
                </button>
              </li>
              <li
                className="nav-flyout-host"
                onMouseEnter={() => railCollapsed && openFlyout()}
                onMouseLeave={() => railCollapsed && closeFlyout(true)}
              >
                {/* Buttons, not anchors: the report UI is asserted to contain
                    no links at all, and a nav anchor would break that. */}
                <button
                  type="button"
                  className={`nav-item${investigateCurrent ? ' active' : ''}`}
                  aria-current={investigateCurrent ? 'page' : undefined}
                  aria-expanded={railCollapsed ? flyoutOpen : investigateOpen}
                  aria-controls={railCollapsed ? 'investigate-flyout' : 'investigate-subnav'}
                  onFocus={() => railCollapsed && openFlyout(true)}
                  onClick={onInvestigateClick}
                >
                  <Search aria-hidden="true" size={18} />
                  <span className="nav-text">Investigate</span>
                  <ChevronDown
                    aria-hidden="true"
                    size={14}
                    className={`nav-caret${investigateOpen ? ' is-open' : ''}`}
                  />
                </button>
                {investigateOpen && !railCollapsed && (
                  <div className="nav-subnav" id="investigate-subnav">
                    {/* Email / Website split. Each tab navigates to its own
                        scanner page; the email children stay under Email. */}
                    <div className="nav-mode-switch" role="tablist" aria-label="Investigate source">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={route !== 'website'}
                        className={`nav-mode${route !== 'website' ? ' is-active' : ''}`}
                        onClick={() => {
                          navigate('upload');
                          setNavOpen(false);
                        }}
                      >
                        <Mail aria-hidden="true" size={13} />
                        Email
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={route === 'website'}
                        className={`nav-mode${route === 'website' ? ' is-active' : ''}`}
                        onClick={() => {
                          navigate('website');
                          setNavOpen(false);
                        }}
                      >
                        <Globe aria-hidden="true" size={13} />
                        Website
                      </button>
                    </div>
                    <ul className="nav-sublist">
                      {visibleInvestigateChildren.map((child) => {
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
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}
                  {railCollapsed && flyoutOpen && (
                    <div
                      className="nav-flyout"
                      id="investigate-flyout"
                      onMouseEnter={() => openFlyout(true)}
                      onMouseLeave={() => closeFlyout(true)}
                      onKeyDown={(event) => {
                        if (event.key === 'Escape') {
                          closeFlyout();
                          (document.querySelector('.nav-flyout-host .nav-item') as HTMLElement)?.focus();
                        }
                      }}
                    >
                      <p className="nav-flyout__title">Investigate</p>
                      {route !== 'website' && (
                        <>
                          <p className="nav-flyout__sub">Email</p>
                          <ul className="nav-flyout__list">
                            {investigateChildren.map((child) => {
                              const selected = route === child.route;
                              return (
                                <li key={child.route}>
                                  <button
                                    type="button"
                                    className={`nav-flyout__item${selected ? ' is-active' : ''}`}
                                    aria-current={selected ? 'page' : undefined}
                                    onClick={() => {
                                      navigate(child.route);
                                      setNavOpen(false);
                                      closeFlyout();
                                    }}
                                  >
                                    {child.icon}
                                    {child.label}
                                  </button>
                                </li>
                              );
                            })}
                          </ul>
                        </>
                      )}
                      <p className="nav-flyout__sub">Website</p>
                      <ul className="nav-flyout__list">
                        <li>
                          <button
                            type="button"
                            className={`nav-flyout__item${route === 'website' ? ' is-active' : ''}`}
                            aria-current={route === 'website' ? 'page' : undefined}
                            onClick={() => {
                              navigate('website');
                              setNavOpen(false);
                              closeFlyout();
                            }}
                          >
                            <Globe aria-hidden="true" size={16} />
                            Website check
                          </button>
                        </li>
                      </ul>
                    </div>
                  )}
              </li>
              {secondaryNav.map((item) => (
                <li key={item.label}>
                  <button
                    type="button"
                    className={`nav-item${item.active ? ' active' : ''}`}
                    aria-current={item.active ? 'page' : undefined}
                    disabled={item.disabled}
                    onClick={item.onClick}
                  >
                    {item.icon}
                    <span className="nav-text">{item.label}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </aside>

        <div className="main">
          <header className="topbar">
            <button
              type="button"
              className="menu-button"
              onClick={() => {
                if (isMobile) setNavOpen(true);
                else setNavCollapsed((collapsed) => !collapsed);
              }}
              aria-label={
                isMobile
                  ? 'Open navigation'
                  : navCollapsed
                    ? 'Show navigation'
                    : 'Hide navigation'
              }
              aria-expanded={isMobile ? navOpen : !navCollapsed}
            >
              <Menu aria-hidden="true" size={18} />
            </button>
            <div className="topbar-status">
              <Chip tone="neutral" icon={<LockKeyhole aria-hidden="true" size={13} />}>
                Local API
              </Chip>
              {route === 'upload' && busy && (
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
            <div className="command-header" hidden={route === 'home' || route === 'settings' || route === 'website'}>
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
            {route === 'settings' && <SettingsPage />}
            {route === 'website' && <WebsitePage />}

            <div className="workspace-grid" hidden={route === 'home' || route === 'settings' || route === 'website'}>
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

                {message && (phase === 'error' || reportRetrievalFailed ? (
                  <ErrorMessage
                    title={reportRetrievalFailed ? 'Investigation unavailable' : 'Request failed'}
                    message={displayMessage}
                  />
                ) : (
                  <div className="feedback feedback--success" role="status" aria-live="polite">
                    <CheckCircle2 aria-hidden="true" size={17} />
                    <div>
                      <strong>Status</strong>
                      <p>{displayMessage}</p>
                    </div>
                  </div>
                ))}
              </section>

              {/* Rendered only in mailbox mode: mounting it would fire the
                  status and list requests on an untouched page. */}
              {route === 'mailbox' && (
              <section
                className="surface surface--mount surface--connect enter"
                aria-labelledby="mailbox-title"
              >
                <div className="surface-head">
                  <div>
                    <h3 className="surface-title" id="mailbox-title">Mailbox connection</h3>
                    <p className="surface-sub">IMAPS · app password · polled every 60 s</p>
                  </div>
                  <span className="surface-icon"><Mail aria-hidden="true" size={17} /></span>
                </div>

                <MailboxConnection
                  onChanged={() => setLookupKey((value) => value + 1)}
                  onStatusChange={setMailboxConnected}
                  onStatus={setMailboxStatus}
                  refreshKey={lookupKey}
                  onFoldersChange={(folders, current) => {
                    // Only fill in the folder on first load. Re-applying the
                    // server value on every poll reset the picker while the
                    // operator was choosing a folder.
                    setMailboxFolderList((previous) =>
                      previous.length === folders.length &&
                      previous.every((name, index) => name === folders[index])
                        ? previous
                        : folders,
                    );
                    setActiveMailboxFolder((previous) => previous ?? current);
                  }}
                />
              </section>
              )}

              {/* The report state survives a route change, so gate on the current
                  route: without this, a result from the upload page stays visible
                  on the mailbox page and vice versa. */}
              {(route === 'upload' || route === 'mailbox') && (
              <div className="report-slot" ref={reportHostRef}>
              <InvestigationReportCard
                reportState={report.state}
                source={route === 'mailbox' ? 'mailbox' : 'upload'}
                uploadBusy={route === 'upload' && busy}
                processingStage={
                  (route === 'upload' && phase === 'uploading'
                    ? 'uploading'
                    : route === 'upload' && busy
                      ? uploadStage
                      : report.state.status === 'loading'
                        ? report.state.stage ?? null
                        : null) as CardStage | null
                }
                onViewFullReport={() => {
                  setFullReportOpen(true);
                }}
                onRetry={() => {
                  if (report.state.status === 'error') void report.load(report.state.uuid);
                }}
                onCancel={report.cancel}
                onVerdictSaved={() => {
                  if (report.state.status === 'loaded') void report.load(report.state.uuid);
                  // The inbox row shows the label too, so reload the list.
                  setLookupKey((value) => value + 1);
                }}
              />
              </div>
              )}

              {/* Below the report card: the provider and model in use for the
                  next investigation. */}
              {(route === 'upload' || route === 'mailbox') && (
                <ModelPicker
                  disabled={route === 'upload' ? busy : report.state.status === 'loading'}
                />
              )}

              {/* Uploads are this page's own history: mailbox mail is listed on
                  the mailbox page, and neither panel shows the other's rows. */}
              {route === 'upload' && (
              <section
                className="surface surface--full enter"
                aria-labelledby="report-history-title"
              >
                <div className="surface-head">
                  <div>
                    <h3 className="surface-title" id="report-history-title">Report history</h3>
                    <p className="surface-sub">Uploaded evidence · newest first</p>
                  </div>
                  <span className="surface-icon"><ScrollText aria-hidden="true" size={17} /></span>
                </div>

                <MailboxInbox
                  source="upload"
                  refreshKey={lookupKey}
                  disabled={busy || report.state.status === 'loading'}
                  onInvestigate={(uuid) => {
                    // Investigating creates the score, so the row must reload after
                    // it finishes; otherwise it stays "Not investigated" until
                    // the browser refreshes.
                    void report.investigate(uuid).then(() => {
                      setLookupKey((value) => value + 1);
                      scrollToReport();
                    });
                  }}
                  onOpenReport={(uuid) => {
                    void report.load(uuid).then(() => scrollToReport());
                  }}
                  onViewReport={(uuid) => {
                    if (report.state.status !== 'loaded' || report.state.uuid !== uuid) {
                      void report.load(uuid);
                    }
                    setFullReportOpen(true);
                  }}
                  activeUuid={report.state.status === 'idle' ? null : report.state.uuid}
                  investigatingUuid={
                    report.state.status === 'loading' ? report.state.uuid : null
                  }
                />
              </section>
              )}

              {/* Full-width row beneath the connection and report cards. It
                  only lists evidence; investigation starts per message.
                  It stays rendered when collection is not working: hiding it
                  left the operator with no panel and no reason, which is what
                  this state exists to fix. */}
              {route === 'mailbox' && (
              <section
                className="surface surface--mount surface--full enter"
                aria-labelledby="mailbox-inbox-title"
              >
                <div className="surface-head">
                  <div>
                    <h3 className="surface-title" id="mailbox-inbox-title">Mailbox inbox</h3>
                    <p className="surface-sub">
                      {mailboxConnected
                        ? 'Mail collected from the connected mailbox · newest first'
                        : 'Nothing is being collected right now'}
                    </p>
                  </div>
                  <span className="surface-icon"><Inbox aria-hidden="true" size={17} /></span>
                </div>

                {mailboxConnected ? (
                  <MailboxInbox
                    source="mailbox"
                    refreshKey={lookupKey}
                    folder={activeMailboxFolder}
                    folderOptions={mailboxFolders}
                    onFolderChange={(folder) => void changeMailboxFolder(folder)}
                    disabled={report.state.status === 'loading'}
                    onInvestigate={(uuid) => {
                      // Collection does not investigate, so this is the action that
                      // produces the score. The report endpoint is read afterwards,
                      // and the card is brought into view so the result is visible.
                      // Reload the list too so the row shows the new score.
                      void report.investigate(uuid).then(() => {
                        setLookupKey((value) => value + 1);
                        scrollToReport();
                      });
                    }}
                    onOpenReport={(uuid) => {
                      void report.load(uuid).then(() => scrollToReport());
                    }}
                    onViewReport={(uuid) => {
                      if (report.state.status !== 'loaded' || report.state.uuid !== uuid) {
                        void report.load(uuid);
                      }
                      setFullReportOpen(true);
                    }}
                    activeUuid={report.state.status === 'idle' ? null : report.state.uuid}
                    investigatingUuid={
                      report.state.status === 'loading' ? report.state.uuid : null
                    }
                  />
                ) : (
                  <ErrorMessage
                    title={
                      mailboxStatus?.failure_reason === 'not_configured'
                        ? 'No mailbox connected'
                        : 'Mail collection is not working'
                    }
                    message={
                      mailboxStatus?.failure_detail ??
                      'The mailbox connection could not be read, so no mail is being collected.'
                    }
                  />
                )}
              </section>
              )}

            </div>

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
          onVerdictSaved={() => {
            if (report.state.status === 'loaded') void report.load(report.state.uuid);
            // The inbox row shows the label too, so reload the list.
            setLookupKey((value) => value + 1);
          }}
        />
      )}
    </>
  );
}

export default App;
