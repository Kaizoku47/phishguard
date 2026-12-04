import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  FileText,
  Link2,
  Radar,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import type {
  AttachmentItem,
  Intelligence,
  LinkItem,
  MissingEvidence,
  RegistrationEntry,
  ReputationEntry,
  Report,
  Signal,
} from '../../api/types';
import { formatBytes, formatTimestamp } from '../../utils/format';

const RISK_BANDS = ['low', 'medium', 'high', 'critical'];

function bandClass(value: string): string {
  return RISK_BANDS.includes(value) ? value : 'unknown';
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="panel-empty">{children}</p>;
}

export function ReportHeader({ report }: { report: Report }) {
  return (
    <div className="report-header">
      <div>
        <p className="command-kicker"><Radar aria-hidden="true" size={14} /> Stored investigation report</p>
        <h3 className="surface-title">Evidence {report.email_id}</h3>
        <p className="surface-sub">
          Created {formatTimestamp(report.created_at)} · Engine {report.engine_version}
        </p>
      </div>
      <span className={`risk-badge risk-badge--${bandClass(report.risk_band)}`}>
        {report.risk_band}
      </span>
    </div>
  );
}

export function RiskScoreCard({ report }: { report: Report }) {
  return (
    <div className="risk-card" aria-label="Deterministic analysis result">
      <div>
        <span className="meta-label">Deterministic score</span>
        <div className="risk-score">{report.score}</div>
        <span className="risk-score-max">/ 100</span>
      </div>
      <div className="risk-card-side">
        <span className="meta-label">Risk band</span>
        <span className={`risk-badge risk-badge--${bandClass(report.risk_band)}`}>
          {report.risk_band}
        </span>
        <p>Authoritative result from the deterministic engine. The AI narrative cannot change it.</p>
      </div>
    </div>
  );
}

export function SignalList({ signals }: { signals: Signal[] }) {
  return (
    <section className="panel-block" aria-labelledby="signals-title">
      <div className="surface-head">
        <div>
          <h4 className="surface-title" id="signals-title">Deterministic signals</h4>
          <p className="surface-sub">{signals.length} finding(s) returned by the backend</p>
        </div>
        <Activity aria-hidden="true" size={17} color="var(--cyan)" />
      </div>
      {signals.length === 0 ? (
        <Empty>No signals were returned for this evidence.</Empty>
      ) : (
        <ul className="signal-list">
          {signals.map((signal, index) => (
            <li
              key={`${signal.id}-${index}`}
              className={`signal-item${signal.evaluated ? '' : ' signal-item--unevaluated'}`}
            >
              <div className="signal-head">
                <span className="signal-id">{signal.id}</span>
                <span className="signal-severity">{signal.severity}</span>
                <span className="signal-contribution">
                  {signal.evaluated ? `${signal.contribution} pts` : 'contributes 0'}
                </span>
                <span className="signal-state">
                  {signal.evaluated ? 'Evaluated' : 'Unevaluated'}
                </span>
              </div>
              <p className="signal-reason">{signal.reason}</p>
              {!signal.evaluated && (
                <p className="panel-note">
                  Unevaluated means the evidence could not be established. It is not a positive or
                  negative verdict.
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function MissingEvidencePanel({ items }: { items: MissingEvidence[] }) {
  return (
    <section className="panel-block" aria-labelledby="missing-title">
      <div className="surface-head">
        <div>
          <h4 className="surface-title" id="missing-title">Missing evidence</h4>
          <p className="surface-sub">Unverifiable inputs are reported, not assumed clean</p>
        </div>
        <ShieldAlert aria-hidden="true" size={17} color="var(--warning)" />
      </div>
      {items.length === 0 ? (
        <Empty>No missing-evidence records were returned. This does not imply all inputs were verified.</Empty>
      ) : (
        <ul className="evidence-list">
          {items.map((item, index) => (
            <li key={`${item.target}-${index}`} className="evidence-item">
              <code className="evidence-target">{item.target}</code>
              {item.reason_label ? <p className="evidence-label">{item.reason_label}</p> : null}
              <p>{item.reason_text ?? item.reason}</p>
            </li>
          ))}
        </ul>
      )}
      <p className="panel-note">
        Missing or unverifiable evidence is not proof of a clean result. Sender-controlled
        authentication headers never establish SPF, DKIM or DMARC outcomes.
      </p>
    </section>
  );
}

function ReputationTable({
  title,
  entries,
}: {
  title: string;
  entries: Record<string, ReputationEntry>;
}) {
  const rows = Object.entries(entries || {});
  return (
    <div className="intel-group">
      <h5 className="intel-title">{title}</h5>
      {rows.length === 0 ? (
        <Empty>No {title.toLowerCase()} results returned.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr><th>Indicator</th><th>Provider</th><th>Reputation</th><th>Pulses</th><th>Validation</th></tr>
            </thead>
            <tbody>
              {rows.map(([key, entry]) => (
                <tr key={key}>
                  <td><code>{key}</code></td>
                  <td>{entry.provider ?? '—'}</td>
                  <td>{entry.reputation === null || entry.reputation === undefined ? '—' : String(entry.reputation)}</td>
                  <td>{entry.pulse_count ?? '—'}</td>
                  <td>{(entry.validation && entry.validation.length > 0) ? entry.validation.join(', ') : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function RegistrationTable({ entries }: { entries: Record<string, RegistrationEntry> }) {
  const rows = Object.entries(entries || {});
  return (
    <div className="intel-group">
      <h5 className="intel-title">Domain registration (RDAP)</h5>
      {rows.length === 0 ? (
        <Empty>No registration data returned.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr><th>Domain</th><th>Registered</th><th>Age (days)</th><th>Registrar</th></tr>
            </thead>
            <tbody>
              {rows.map(([key, entry]) => (
                <tr key={key}>
                  <td><code>{key}</code></td>
                  <td>{entry.registered_at ?? '—'}</td>
                  <td>{entry.age_days ?? '—'}</td>
                  <td>{entry.registrar ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}


export function IntelligencePanel({ intelligence }: { intelligence: Intelligence }) {
  return (
    <section className="panel-block" aria-labelledby="intel-title">
      <div className="surface-head">
        <div>
          <h4 className="surface-title" id="intel-title">Threat intelligence</h4>
          <p className="surface-sub">Stored provider results and lookup failures</p>
        </div>
        <Radar aria-hidden="true" size={17} color="var(--violet)" />
      </div>
      <ReputationTable title="Domains" entries={intelligence.domains || {}} />
      <ReputationTable title="URLs" entries={intelligence.urls || {}} />
      <ReputationTable title="Hashes" entries={intelligence.hashes || {}} />
      <RegistrationTable entries={intelligence.registrations || {}} />
      <div className="intel-group">
        <h5 className="intel-title">Missing lookups</h5>
        {(intelligence.missing || []).length === 0 ? (
          <Empty>No missing lookups were recorded.</Empty>
        ) : (
          <ul className="evidence-list">
            {intelligence.missing.map((item, index) => (
              <li key={`${item.target}-${index}`} className="evidence-item">
                <code className="evidence-target">{item.target}</code>
                <p>{item.reason_text ?? item.reason}</p>
                <p className="panel-note">Code: {item.reason}</p>
              </li>
            ))}
          </ul>
        )}
      </div>
      <p className="panel-note">
        Provider failures are distinct from clean results. Reputation values are shown exactly as
        returned; the frontend assigns no classification.
      </p>
    </section>
  );
}

export function AttachmentTable({ items }: { items: AttachmentItem[] }) {
  return (
    <section className="panel-block" aria-labelledby="attachments-title">
      <div className="surface-head">
        <div>
          <h4 className="surface-title" id="attachments-title">Attachment metadata</h4>
          <p className="surface-sub">Names and digests only · no attachment bytes</p>
        </div>
        <FileText aria-hidden="true" size={17} color="var(--cyan)" />
      </div>
      {items.length === 0 ? (
        <Empty>No attachment metadata was returned.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Part</th><th>Category</th><th>Filename</th><th>Declared</th>
                <th>Detected</th><th>Size</th><th>SHA-256</th><th>Decoded</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.part_index}>
                  <td>{item.part_index}</td>
                  <td>{item.category}</td>
                  <td>{item.filename ?? '—'}</td>
                  <td>{item.declared_content_type ?? '—'}</td>
                  <td>{item.detected_content_type ?? '—'}</td>
                  <td>{formatBytes(item.size_bytes)}</td>
                  <td><code>{item.sha256 ?? '—'}</code></td>
                  <td>{item.decode_ok ? 'yes' : 'no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="panel-note">
        Filenames are untrusted text. No preview, execution, extraction or download control is
        provided.
      </p>
    </section>
  );
}

export function ExtractedLinksPanel({ links }: { links: LinkItem[] }) {
  return (
    <section className="panel-block" aria-labelledby="links-title">
      <div className="surface-head">
        <div>
          <h4 className="surface-title" id="links-title">Extracted links</h4>
          <p className="surface-sub">Untrusted evidence · displayed as text only</p>
        </div>
        <Link2 aria-hidden="true" size={17} color="var(--violet)" />
      </div>
      {links.length === 0 ? (
        <Empty>No extracted links were returned.</Empty>
      ) : (
        <ul className="link-list">
          {links.map((link, index) => (
            <li key={index} className="link-item">
              <code className="link-url">{link.url ?? '—'}</code>
              <span className="link-host">host · {link.host ?? 'unknown'}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="panel-note">
        Extracted URLs are never visited, resolved, previewed or fetched by this interface.
      </p>
    </section>
  );
}

export function NarrativePanel({ report }: { report: Report }) {
  const status = report.narrative_status;

  return (
    <section className="panel-block narrative-panel" aria-labelledby="narrative-title">
      <div className="surface-head">
        <div>
          <h4 className="surface-title" id="narrative-title">Supplementary AI narrative</h4>
          <p className="surface-sub">Explanation only · never the authoritative verdict</p>
        </div>
        <BrainCircuit aria-hidden="true" size={17} color="var(--violet)" />
      </div>

      {status === 'available' && report.narrative ? (
        <p className="narrative-text">{report.narrative}</p>
      ) : status === 'unavailable' ? (
        <div className="feedback feedback--error" role="status">
          <AlertTriangle aria-hidden="true" size={16} />
          <div>
            <strong>Narrative unavailable</strong>
            <p>
              AI-generated narrative is currently unavailable. The deterministic
              investigation results are still available.
            </p>
          </div>
        </div>
      ) : status === 'disabled' ? (
        <p className="panel-empty">The AI narrative is disabled for this deployment.</p>
      ) : status === 'failed' ? (
        <div className="feedback feedback--error" role="status">
          <AlertTriangle aria-hidden="true" size={16} />
          <div>
            <strong>Narrative generation failed</strong>
            <p>
              AI-generated narrative is currently unavailable. The deterministic
              investigation results are still available.
            </p>
          </div>
        </div>
      ) : (
        <p className="panel-empty">Narrative status: {status}. No narrative is displayed.</p>
      )}

      <p className="panel-note">
        <Sparkles aria-hidden="true" size={13} /> The deterministic score and signals remain valid
        regardless of narrative availability.
      </p>
    </section>
  );
}
