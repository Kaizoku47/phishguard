import type { ReactNode } from 'react';
import { useState } from 'react';
import type { InvestigationBundle, Signal } from '../../api/types';
import ErrorMessage from '../ErrorMessage';
import { formatBytes, formatTimestamp } from '../../utils/format';
import {
  aiEngineSummary,
  aiStatusLabel,
  analystVerdictLabel,
  authenticationMissing,
  combinedBand,
  combinedScore,
  byDomain,
  defang,
  display,
  fileExtension,
  headerValues,
  intelState,
  NA,
  NO_COMMUNITY_DATA,
  NO_RESULT,
  providerState,
  senderDomain,
  signalStatus,
  signalTitle,
  WEAK_EVIDENCE,
  type IntelEntry,
} from './report-utils';

// Named once so the two report places that show VirusTotal agree on the label.
const VT_LABEL = 'VirusTotal';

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
    <section className="report-page-section" id={id} aria-labelledby={`${id}-title`} data-implemented="true">
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id={`${id}-title`}>{title}</h3>
          <p className="surface-sub">{description}</p>
        </div>
      </div>
      {children}
      {note && <p className="panel-note">{note}</p>}
    </section>
  );
}

function Field({ label, value, code = false }: { label: string; value: ReactNode; code?: boolean }) {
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

/**
 * One state for a reputation entry the provider has no pulses for.
 *
 * A zero is not a clean result and not a score input; it reads as its own
 * state, with a weak-evidence note, in every place a reputation is shown.
 */
function NoCommunityData() {
  return (
    <span className="intel-empty">
      <span className="intel-empty-title">{NO_COMMUNITY_DATA}</span>
      <span className="intel-empty-detail">
        <span className="intel-weak">{WEAK_EVIDENCE}</span> — no provider pulses for this indicator. It adds 0 points to the score.
      </span>
    </span>
  );
}

function HitDetail({ entry }: { entry: IntelEntry }) {
  return (
    <span className="intel-detail">
      reputation {entry.reputation ?? NA} · pulses {entry.pulse_count ?? NA}
    </span>
  );
}

const AUTH_VERIFIED_SIGNALS = new Set(['auth_results_verified', 'dmarc_fail', 'spf_fail', 'dkim_fail']);

export function EmailMetadataSection({ bundle }: { bundle: InvestigationBundle }) {
  const { metadata } = bundle;
  const received = headerValues(metadata.headers, 'received');
  const authResults = headerValues(metadata.headers, 'authentication-results');
  const returnPath = headerValues(metadata.headers, 'return-path');
  const addresses = (values: string[] | null | undefined) =>
    Array.isArray(values) && values.length > 0 ? values.join(', ') : NA;

  // The receiving server can only vouch for mail it actually delivered. For a
  // manually uploaded .eml there is no such server, so the caution applies; for
  // mailbox ingestion the auth_results_verified signal says it was checked.
  const authVerified = bundle.report.signals.some(
    (signal) => signal.evaluated && AUTH_VERIFIED_SIGNALS.has(signal.id),
  );
  const note = authVerified
    ? undefined
    : 'Header values are written by the sender, so they are shown but never counted. This message did not arrive through a mailbox PHISHGUARD authenticated to, so SPF, DKIM and DMARC could not be checked here. A missing result is not a pass.';

  return (
    <SectionShell
      id="report-section-metadata"
      title="Email Metadata & Header Analysis"
      description="Extracted values and explicitly unverifiable authentication inputs."
      note={note}
    >
      <dl className="report-field-grid">
        <Field label="Subject" value={display(metadata.subject)} />
        <Field label="From" value={display(metadata.from_address)} />
        <Field label="Display name" value={display(metadata.from_display_name)} />
        <Field label="To" value={addresses(metadata.to_addresses)} />
        <Field label="Cc" value={addresses(metadata.cc_addresses)} />
        <Field label="Reply-To" value={addresses(metadata.reply_to_addresses)} />
        <Field label="Message-ID" value={display(metadata.message_id)} />
        <Field label="Date header" value={display(metadata.date_header)} />
        <Field label="Parsed date" value={metadata.date_parsed ? formatTimestamp(metadata.date_parsed) : NA} />
        <Field label="Return-Path" value={returnPath.length ? returnPath.join(', ') : 'Header not present'} />
        <Field label="Authentication-Results" value={authResults.length ? authResults.join(', ') : 'Header not present'} />
        <Field label="Body charset" value={display(metadata.body_charset)} />
        <Field label="Multipart" value={metadata.multipart === undefined ? NA : String(metadata.multipart)} />
        <Field label="MIME parts" value={metadata.part_count === undefined ? NA : String(metadata.part_count)} />
        <Field label="Maximum depth" value={metadata.max_depth === undefined ? NA : String(metadata.max_depth)} />
        <Field label="Parser version" value={display(metadata.parser_version)} />
      </dl>

      <div className="report-subblock">
        <h4 className="surface-title">Received headers</h4>
        {received.length === 0 ? (
          <EmptyLine>No Received header was returned by the metadata endpoint.</EmptyLine>
        ) : (
          <ol className="report-value-list">
            {received.map((value, index) => <li key={index}><code>{value}</code></li>)}
          </ol>
        )}
      </div>

      <details className="report-details">
        <summary>Raw stored headers</summary>
        {metadata.headers && Object.keys(metadata.headers).length > 0 ? (
          <dl className="report-field-grid">
            {Object.entries(metadata.headers).map(([name, values]) => (
              <Field key={name} label={name} value={Array.isArray(values) ? values.join(' | ') : NA} />
            ))}
          </dl>
        ) : (
          <EmptyLine>No stored headers were returned.</EmptyLine>
        )}
      </details>
    </SectionShell>
  );
}

export function SenderDomainSection({ bundle }: { bundle: InvestigationBundle }) {
  const { report, metadata } = bundle;
  const intelligence = report.intelligence;
  const domain = senderDomain(metadata.from_address);
  // Every signal that is about the sender domain belongs here, including the
  // evidence-backed ones. Omitting them let this block say "no sender signals"
  // directly under a Findings table that listed a scored domain signal.
  const related = report.signals.filter((signal) =>
    [
      'reply_to_mismatch',
      'lookalike_sender_domain',
      'free_mail_sender',
      'suspicious_tld',
      'display_name_brand_mismatch',
      'newly_registered_domain',
      'recently_registered_domain',
      'benign_domain_whitelisted',
    ].includes(signal.id),
  );
  const domainEntry = domain === NA ? undefined : intelligence.domains[domain];
  const dnsEntry = domain === NA ? undefined : intelligence.dns?.[domain];
  const registration = byDomain(intelligence.registrations, domain);
  const geoEntry = domain === NA ? undefined : intelligence.geo?.[domain];
  const auth = authenticationMissing(report.missing_evidence);

  return (
    <SectionShell
      id="report-section-sender"
      title="Sender & Domain Analysis"
      description="Sender-claimed identity, derived domain and stored domain observations."
      note="Sender values are claims, not verified identity. Registration data comes from the registry's RDAP service, the HTTPS replacement for WHOIS; the sender domain's mail exchanger, reverse record and mail host location are checked. Port-43 WHOIS, message routing and the real sending host are not."
    >
      <dl className="report-field-grid">
        <Field label="Sender address" value={display(metadata.from_address)} />
        <Field label="Sender display name" value={display(metadata.from_display_name)} />
        <Field label="Sender domain (derived)" value={domain} />
        <Field label="Reply-To" value={metadata.reply_to_addresses?.join(', ') || 'Header not present'} />
        <Field label="Authentication outcome" value="Not confirmed — written by the sender, so it cannot be checked" />
      </dl>

      <div className="report-subblock">
        <h4 className="surface-title">Domain observations</h4>
        {domainEntry ? (
          <dl className="report-field-grid">
            <Field label="Provider" value={display(domainEntry.provider)} />
            {intelState(domainEntry) === 'no-data' ? (
              <Field label="Community data" value={<NoCommunityData />} />
            ) : (
              <>
                <Field label="Reputation" value={domainEntry.reputation ?? NA} />
                <Field label="Pulse count" value={domainEntry.pulse_count ?? 'No value returned'} />
              </>
            )}
          </dl>
        ) : (
          <EmptyLine>{`No reputation result was returned for ${domain}. This is not a verdict.`}</EmptyLine>
        )}
        {auth && (
          <ErrorMessage
            tone="warning"
            title="Authentication could not be checked"
            message={auth.reason ?? 'The message does not carry checkable authentication results.'}
          />
        )}
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">Registration record (WHOIS data via RDAP)</h4>
        {registration ? (
          <dl className="report-field-grid">
            <Field label="Registered" value={display(registration.registered_at)} />
            <Field
              label="Age"
              value={
                registration.age_days === null || registration.age_days === undefined
                  ? NA
                  : `${registration.age_days} day(s)`
              }
            />
            <Field label="Registrar" value={display(registration.registrar)} />
            {/* Most registries redact this now. Saying so keeps an empty field
                from reading like a lookup failure. */}
            <Field
              label="Registrant"
              value={display(registration.registrant, 'Not published by the registry')}
            />
            <Field label="Expires" value={display(registration.expires_at)} />
            <Field
              label="Registry status"
              value={
                registration.status?.length
                  ? registration.status.join(', ')
                  : 'No status returned'
              }
            />
            <Field
              label="Nameservers"
              value={
                registration.nameservers?.length
                  ? registration.nameservers.join(', ')
                  : 'No nameservers returned'
              }
            />
          </dl>
        ) : (
          <EmptyLine>
            {`No registration record was returned for ${domain}. This is not a verdict.`}
          </EmptyLine>
        )}
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">DNS observations</h4>
        {dnsEntry ? (
          <dl className="report-field-grid">
            <Field
              label="Domain resolves"
              value={
                dnsEntry.exists === false
                  ? 'No — the domain publishes no records'
                  : dnsEntry.exists === true
                    ? 'Yes'
                    : NA
              }
            />
            {/* [] is an answer ("no record"); null is a gap. The two read
                differently so a failed lookup never looks like a finding. */}
            <Field
              label="Mail exchanger"
              value={
                dnsEntry.mail_exchangers === null || dnsEntry.mail_exchangers === undefined
                  ? 'Not determined'
                  : dnsEntry.mail_exchangers.length > 0
                    ? dnsEntry.mail_exchangers.join(', ')
                    : 'No mail exchanger record — not a verdict'
              }
            />
            <Field label="Mail host address" value={display(dnsEntry.primary_address)} />
            <Field
              label="Reverse record (primary mail host)"
              value={
                dnsEntry.reverse_names === null || dnsEntry.reverse_names === undefined
                  ? 'Not determined'
                  : dnsEntry.reverse_names.length > 0
                    ? dnsEntry.reverse_names.join(', ')
                    : 'No reverse record — not a verdict'
              }
            />
          </dl>
        ) : (
          <EmptyLine>
            {domain === NA
              ? 'No sender domain was returned, so no DNS check ran.'
              : `No DNS result was returned for ${domain}. This is not a verdict.`}
          </EmptyLine>
        )}
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">Mail host location</h4>
        {geoEntry ? (
          <dl className="report-field-grid">
            <Field
              label="Country"
              value={[display(geoEntry.country_name), geoEntry.country_code ?? ''].filter(Boolean).join(' · ')}
            />
            <Field label="City" value={display(geoEntry.city)} />
            <Field label="Network" value={display(geoEntry.network)} />
            <Field label="ASN" value={geoEntry.asn === null || geoEntry.asn === undefined ? NA : `AS${geoEntry.asn}`} />
          </dl>
        ) : (
          <EmptyLine>
            {dnsEntry?.primary_address
              ? 'No location result was returned for the mail host. This is not a verdict.'
              : 'No mail host address was returned, so no location check ran.'}
          </EmptyLine>
        )}
        <p className="report-subnote">
          This describes the mail server's network, not the person who sent the message.
        </p>
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">Related findings</h4>
        {related.length === 0 ? (
          <EmptyLine>No sender or domain signals were returned. No verdict is inferred.</EmptyLine>
        ) : (
          <ul className="report-signal-list">
            {related.map((signal, index) => <li key={`${signal.id}-${index}`}>{`${signalTitle(signal.id)} · ${signal.severity} · ${signalStatus(signal).points}`}</li>)}
          </ul>
        )}
      </div>
    </SectionShell>
  );
}

export function UrlAnalysisSection({ bundle }: { bundle: InvestigationBundle }) {
  const { metadata, report } = bundle;
  const intelligence = report.intelligence;
  const links = Array.isArray(metadata.links) ? metadata.links : [];
  // url_reputation_hit is the provider evidence this section exists to show;
  // leaving it out made a pulse hit invisible next to its own URL row.
  const urlSignals = report.signals.filter((signal) =>
    [
      'link_host_count',
      'url_credential_scheme',
      'punycode_host',
      'suspicious_tld',
      'url_reputation_hit',
      'url_credential_path',
      'url_ip_literal',
      'url_shortener',
      'anchor_text_brand_mismatch',
    ].includes(signal.id),
  );

  return (
    <SectionShell
      id="report-section-urls"
      title="URL Analysis"
      description="URLs extracted from message bodies as text evidence."
      note="These URLs are never fetched, resolved or visited. Only the link text is sent to the reputation provider as an indicator. A missing reputation result is not a safety verdict."
    >
      {links.length === 0 ? (
        <EmptyLine>No URLs were returned by the metadata endpoint. This is not a safety verdict.</EmptyLine>
      ) : (
        <div className="table-scroll">
          {/* The defanged form is a copy-paste aid, not a fact about the link, so
              it lives under the URL instead of in a column of its own: four
              columns of near-identical monospace strings could not be scanned. */}
          <table className="data-table data-table--urls">
            <colgroup>
              <col className="col-url" />
              <col className="col-host" />
              <col className="col-reputation" />
            </colgroup>
            <thead>
              <tr><th scope="col">URL</th><th scope="col">Host</th><th scope="col">Reputation</th></tr>
            </thead>
            <tbody>
              {links.map((link, index) => {
                const raw = display(link.url, NA);
                const host = display(link.host, NA);
                // URLs are keyed by the plain link minus the fragment (the
                // same normalization the collector applies), so a pulse hit on
                // the link itself can be shown next to the link.
                const urlEntry =
                  raw !== NA ? intelligence.urls?.[raw.split('#')[0]] : undefined;
                const domainEntry = host === NA ? undefined : intelligence.domains[host];
                const entry = urlEntry ?? domainEntry;
                return (
                  <tr key={index}>
                    <td>
                      <code className="url-raw">{raw}</code>
                      {raw !== NA && <span className="url-defanged">safe form {defang(raw)}</span>}
                    </td>
                    <td><code className="url-host">{host}</code></td>
                    <td>
                      {entry && intelState(entry) !== 'absent' ? (
                        intelState(entry) === 'no-data' ? (
                          <NoCommunityData />
                        ) : (
                          <span className="intel-result">
                            <span className="intel-provider">{display(entry.provider)}</span>
                            <HitDetail entry={entry} />
                          </span>
                        )
                      ) : (
                        <span className="intel-empty">
                          <span className="intel-empty-title">{NO_RESULT}</span>
                          <span className="intel-empty-detail">
                            Checked against OTX, no record found. The link was never visited.
                          </span>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="report-subblock">
        <h4 className="surface-title">Related findings</h4>
        {urlSignals.length === 0 ? (
          <EmptyLine>No URL-related deterministic signals were returned.</EmptyLine>
        ) : (
          <ul className="report-signal-list">
            {urlSignals.map((signal, index) => <li key={`${signal.id}-${index}`}>{`${signalTitle(signal.id)} · ${signal.severity} · ${signalStatus(signal).points}`}</li>)}
          </ul>
        )}
      </div>
    </SectionShell>
  );
}

export function AttachmentAnalysisSection({ bundle }: { bundle: InvestigationBundle }) {
  const { attachments, report } = bundle;
  const intelligence = report.intelligence;
  const items = Array.isArray(attachments.items) ? attachments.items : [];
  const related = report.signals.filter((signal) =>
    [
      'attachment_type_mismatch',
      'archive_attachment',
      'attachment_risky_extension',
      'attachment_hash_reputation_hit',
    ].includes(signal.id),
  );

  return (
    <SectionShell
      id="report-section-attachments"
      title="Attachment Analysis"
      description="Part metadata and digests recorded during parsing."
      note="Metadata inspection and digest lookup are not malware scanning. No attachment is opened, extracted or downloaded by this interface."
    >
      {items.length === 0 ? (
        <EmptyLine>No attachment metadata was returned. This is not a malware verdict.</EmptyLine>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr><th scope="col">Part</th><th scope="col">Filename</th><th scope="col">Extension</th><th scope="col">Declared</th><th scope="col">Detected</th><th scope="col">Size</th><th scope="col">SHA-256</th><th scope="col">Decoded</th><th scope="col">Intelligence</th></tr>
            </thead>
            <tbody>
              {items.map((item) => {
                const entry = item.sha256 ? intelligence.hashes[item.sha256] : undefined;
                const consensus = item.sha256
                  ? intelligence.vt_hashes?.[item.sha256]
                  : undefined;
                // Two providers answer different questions. OTX reports pulses;
                // VirusTotal reports how many engines flagged the digest. Neither
                // is a verdict, so both lines stay descriptive.
                const engineLine = consensus
                  ? consensus.found === false
                    ? `${VT_LABEL} no record of this digest — not a clean verdict`
                    : consensus.engines_total
                      ? `${VT_LABEL} ${consensus.malicious ?? 0} of ${consensus.engines_total} engines flagged it`
                      : `${VT_LABEL} counts unavailable`
                  : null;
                const pulseLine = !entry
                  ? null
                  : intelState(entry) === 'no-data'
                    ? null
                    : `${display(entry.provider)} · reputation ${entry.reputation ?? NA} · pulses ${entry.pulse_count ?? NA}`;
                return (
                  <tr key={item.part_index}>
                    <td>{item.part_index}</td>
                    <td><code>{display(item.filename)}</code></td>
                    <td>{fileExtension(item.filename)}</td>
                    <td>{display(item.declared_content_type)}</td>
                    <td>{display(item.detected_content_type)}</td>
                    <td>{formatBytes(item.size_bytes)}</td>
                    <td>{item.sha256 ? <code>{item.sha256}</code> : 'Digest unavailable — decoding failed'}</td>
                    <td>{item.decode_ok ? 'Yes' : 'No'}</td>
                    <td>
                      {!entry && !engineLine ? (
                        `${NO_RESULT} — not a malware verdict`
                      ) : (
                        <>
                          {entry &&
                            (intelState(entry) === 'no-data' ? <NoCommunityData /> : pulseLine)}
                          {engineLine && (
                            <div className="attachment-intel-second">{engineLine}</div>
                          )}
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="report-subblock">
        <h4 className="surface-title">Related findings</h4>
        {related.length === 0 ? (
          <EmptyLine>No attachment-related deterministic signals were returned.</EmptyLine>
        ) : (
          <ul className="report-signal-list">
            {related.map((signal, index) => <li key={`${signal.id}-${index}`}>{`${signalTitle(signal.id)} · ${signal.severity} · ${signalStatus(signal).points}`}</li>)}
          </ul>
        )}
      </div>
    </SectionShell>
  );
}

export function ThreatIntelligenceSection({ bundle }: { bundle: InvestigationBundle }) {
  const intelligence = bundle.report.intelligence;
  const entries = (values: Record<string, { provider?: string | null; reputation?: number | null; pulse_count?: number | null }>) =>
    Object.entries(values || {});

  // A zero or a null is the provider saying nothing about the indicator. Printed
  // alone it reads like a measurement, so it gets the same two-line state as the
  // URL table: the value, then what it does and does not mean.
  const value = (raw: number | null | undefined) => {
    if (raw === null || raw === undefined) {
      return (
        <span className="intel-empty">
          <span className="intel-empty-title">No value returned</span>
          <span className="intel-empty-detail">The provider sent no value for this indicator.</span>
        </span>
      );
    }
    if (raw === 0) {
      return (
        <span className="intel-empty">
          <span className="intel-empty-title">0</span>
          <span className="intel-empty-detail">Zero is not proof of benign status.</span>
        </span>
      );
    }
    return String(raw);
  };

  const table = (title: string, values: ReturnType<typeof entries>) => (
    <div className="report-subblock">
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
                  <td><code>{indicator}</code></td>
                  <td>{display(entry.provider)}</td>
                  {intelState(entry) === 'no-data' ? (
                    <td colSpan={2}><NoCommunityData /></td>
                  ) : (
                    <>
                      <td>{value(entry.reputation)}</td>
                      <td>{value(entry.pulse_count)}</td>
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

  const consensus = Object.entries(intelligence.vt_hashes ?? {});

  return (
    <SectionShell
      id="report-section-intelligence"
      title="Threat Intelligence"
      description="Stored provider observations: LevelBlue OTX pulses and VirusTotal digest consensus. No frontend provider calls are made."
      note="Reputation and pulse values are shown exactly as returned. Zero pulses or null values are not proof of benign status. A VirusTotal lookup sends only the SHA-256 digest, never the file. A missing record, zero flagged engines or a provider failure is never a clean bill of health."
    >
      {table('Domain indicators', entries(intelligence.domains))}
      {table('URL indicators', entries(intelligence.urls ?? {}))}
      {table('Hash indicators', entries(intelligence.hashes))}

      {consensus.length > 0 && (
        <div className="report-subblock">
          <h4 className="surface-title">Digest consensus ({VT_LABEL})</h4>
          <div className="table-scroll">
            <table className="data-table data-table--consensus">
              <thead>
                <tr>
                  <th scope="col" className="col-digest">Digest</th>
                  <th scope="col" className="col-provider">Provider</th>
                  <th scope="col" className="col-flagged">Flagged</th>
                  <th scope="col" className="col-submitted">First submitted</th>
                  <th scope="col" className="col-submissions">Submissions</th>
                  <th scope="col" className="col-label">Suggested label</th>
                </tr>
              </thead>
              <tbody>
                {consensus.map(([digest, entry]) => (
                  <tr key={digest}>
                    <td><code>{digest}</code></td>
                    <td>{display(entry.provider)}</td>
                    {entry.found === false ? (
                      <td colSpan={4}>No record of this digest — not a clean verdict</td>
                    ) : (
                      <>
                        <td>{value(entry.malicious)} of {entry.engines_total ?? NA} engines</td>
                        <td>{entry.first_submission_at ? entry.first_submission_at.slice(0, 10) : NA}</td>
                        <td>{value(entry.times_submitted)}</td>
                        <td>{display(entry.suggested_threat_label)}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="report-subblock">
        <h4 className="surface-title">Lookup status</h4>
        {(intelligence.missing || []).length === 0 ? (
          <EmptyLine>No provider failures or skipped lookups were recorded. This is not a clean bill of health.</EmptyLine>
        ) : (
          <ul className="report-status-list">
            {intelligence.missing.map((item, index) => {
              const state = providerState(item.reason, item.reason_label, item.reason_text);
              return (
                <li key={`${item.target}-${index}`}>
                  <span className={`status-chip status-chip--waiting`}>{state.label}</span>
                  <code>{item.target}</code>
                  <span>{state.detail}</span>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </SectionShell>
  );
}

const CATEGORY_ORDER = ["sender", "authentication", "url", "attachment", "content", "domain", "benign", "other"] as const;

export function DetectionFindingsSection({ bundle }: { bundle: InvestigationBundle }) {
  const { report } = bundle;
  const signals: Signal[] = Array.isArray(report.signals) ? report.signals : [];
  const [active, setActive] = useState<string>("all");

  // One chip per category actually present, "other" last, plus "All". Old
  // payloads carry no category; those rows render under "All" and land in no
  // chip, so the default view is unchanged.
  const categories = CATEGORY_ORDER.filter((category) =>
    signals.some((signal) => signal.category === category),
  );
  const visible = active === "all" ? signals : signals.filter((signal) => signal.category === active);

  return (
    <SectionShell
      id="report-section-findings"
      title="Detection Findings"
      description="Findings the deterministic engine recorded for this message."
      note="Only findings marked as counted change the score. A finding marked not checked means the evidence could not be established, which is neither proof of guilt nor of safety. A neutral or cap-reached finding was checked and added no points. Severity and point values are exactly what the backend recorded."
    >
      {signals.length === 0 ? (
        <EmptyLine>No deterministic signals were returned. The score is still authoritative for the stored evidence.</EmptyLine>
      ) : (
        <>
          {(categories.length > 1 || active !== "all") && (
            <div className="filter-chips" role="group" aria-label="Filter findings by category">
              <button
                type="button"
                className={`filter-chip${active === "all" ? " is-active" : ""}`}
                aria-pressed={active === "all"}
                onClick={() => setActive("all")}
              >
                All
              </button>
              {categories.map((category) => (
                <button
                  key={category}
                  type="button"
                  className={`filter-chip${active === category ? " is-active" : ""}`}
                  aria-pressed={active === category}
                  onClick={() => setActive(category)}
                >
                  {display(category)}
                </button>
              ))}
            </div>
          )}
          <div className="table-scroll">
            {/* Fixed column widths: left to the engine, the explanation took two
                thirds of the row and squeezed the finding name into one narrow
                column where the id and its label collided. */}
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
                {visible.map((signal, index) => {
                  const status = signalStatus(signal);
                  // Only a finding that moved the score gets the "counted"
                  // highlight; neutral, capped and not-checked rows stay quiet.
                  const countedInScore = status.key === 'counted' || status.key === 'benign';
                  return (
                    <tr key={`${signal.id}-${index}`}>
                      <td>
                        <span className="finding-name">{signalTitle(signal.id)}</span>
                        <code className="finding-id">
                          {signal.id}
                          {signal.category ? ` · ${signal.category}` : ""}
                        </code>
                      </td>
                      <td>
                        <span className={`severity-badge severity-badge--${signal.severity}`}>
                          {display(signal.severity)}
                        </span>
                      </td>
                      <td>
                        <span className={countedInScore ? 'finding-status is-counted' : 'finding-status is-skipped'}>
                          {status.label}
                        </span>
                      </td>
                      <td className="is-numeric">
                        {status.points}
                      </td>
                      <td className="finding-reason">{display(signal.reason)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
      <p className="panel-note">
        All findings were recorded at the analysis time shown above. Category and rule identifier come from the deterministic engine; severity and point values are exactly what the backend recorded.
      </p>
    </SectionShell>
  );
}

export function FinalAssessmentSection({ bundle }: { bundle: InvestigationBundle }) {
  const { report, metadata, attachments } = bundle;
  const intelligence = report.intelligence;
  const signals: Signal[] = Array.isArray(report.signals) ? report.signals : [];
  const evaluated = signals.filter((signal) => signal.evaluated);
  const keyFindings = evaluated.filter((signal) => signal.contribution > 0).slice(0, 5);
  const urlCount = Array.isArray(metadata.links) ? metadata.links.length : 0;
  const attachmentCount = Array.isArray(attachments.items) ? attachments.items.length : 0;
  const missingAuth = authenticationMissing(report.missing_evidence);
  const providerFailures = Array.isArray(intelligence.missing) ? intelligence.missing.length : 0;
  const analystVerdict = report.analyst_verdict ?? null;
  // Keep the honesty note accurate: without a human verdict the report is
  // automated only; with one, the human decision is named and stays separate
  // from the automated score.
  const note = analystVerdict
    ? `The risk score and findings are automated analysis. The analyst verdict (${analystVerdictLabel(analystVerdict).toLowerCase()}) is a recorded human decision. It is kept separate and does not change the score.`
    : 'This is automated analysis, not a human analyst conclusion. No definitive phishing or malware verdict is issued by the backend.';
  const narrative =
    report.narrative_status === 'available' && report.narrative
      ? report.narrative
      : report.narrative_status === 'unavailable' || report.narrative_status === 'failed'
        ? 'AI-generated narrative is currently unavailable. The deterministic investigation results are still available.'
        : report.narrative_status === 'disabled'
          ? 'AI-generated narrative is disabled for this deployment. The deterministic investigation results are still available.'
          : 'No supplementary narrative was returned for this investigation.';

  return (
    <SectionShell
      id="report-section-final"
      title="Final Assessment & Analyst Recommendations"
      description="Summary grounded only in stored deterministic results."
      note={note}
    >
      <dl className="report-field-grid">
        <Field label="Combined risk score" value={`${combinedScore(report)} / 100`} />
        <Field label="Combined risk band" value={`${combinedBand(report)} risk band`} />
        <Field label="Deterministic risk score" value={`${report.score} / 100`} />
        <Field label="Deterministic risk band" value={`${report.risk_band} risk band`} />
        <Field label="AI engine" value={aiStatusLabel(report)} />
        <Field label="AI finding points" value={String(report.ai_score ?? 0)} />
        <Field
          label="Analyst verdict"
          value={
            analystVerdict
              ? `${analystVerdictLabel(analystVerdict)} (human decision)`
              : 'Not set'
          }
        />
        <Field label="Evaluated signals" value={String(evaluated.length)} />
        <Field label="Extracted URLs" value={String(urlCount)} />
        <Field label="Attachments" value={String(attachmentCount)} />
        <Field label="Provider lookup gaps" value={String(providerFailures)} />
      </dl>

      <div className="report-subblock">
        <h4 className="surface-title">Key findings</h4>
        {keyFindings.length === 0 ? (
          <EmptyLine>No evaluated signals with positive contributions were returned.</EmptyLine>
        ) : (
          <ul className="report-signal-list">
            {keyFindings.map((signal, index) => <li key={`${signal.id}-${index}`}>{`${signalTitle(signal.id)} · ${signal.severity} · ${signal.contribution} points`}</li>)}
          </ul>
        )}
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">AI detection findings</h4>
        <p className="panel-note">{aiEngineSummary(report)}</p>
        {(report.ai_findings ?? []).length === 0 ? (
          <EmptyLine>
            {report.ai_status === 'available'
              ? 'The AI engine selected no findings for this message.'
              : 'No AI findings were produced for this message.'}
          </EmptyLine>
        ) : (
          <ul className="report-signal-list">
            {(report.ai_findings ?? []).map((finding) => (
              <li key={finding.id}>
                {`${finding.label ?? finding.id} · `}
                {finding.counted
                  ? `${finding.points} points`
                  : '0 points'}
                {(finding.shared_signals ?? []).length > 0
                  ? ` (reduced from ${finding.base_points ?? finding.points} for shared evidence)`
                  : ''}
                {finding.reason ? ` · ${finding.reason}` : ''}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">Important limitations</h4>
        <ul className="report-note-list">
          <li>Risk band is an automated score range, not a phishing verdict.</li>
          <li>{missingAuth ? 'SPF, DKIM and DMARC outcomes could not be verified from uploaded headers.' : 'No authentication missing-evidence record was returned; this is not proof of authentication success.'}</li>
          <li>Threat-intelligence results are advisory observations; absence of a result is not a clean verdict.</li>
          <li>Attachment metadata inspection is not malware scanning.</li>
        </ul>
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">Suggested analyst next steps</h4>
        <ul className="report-note-list">
          {urlCount > 0 && <li>Review the extracted URLs manually in an isolated environment; this report does not visit them.</li>}
          {attachmentCount > 0 && <li>Check attachment SHA-256 digests against an approved external sandbox; no malware scan is performed here.</li>}
          {missingAuth && <li>Verify SPF, DKIM and DMARC at the real receiving mail gateway.</li>}
          <li>Correlate the evidence UUID and digest with internal incident records before taking action.</li>
        </ul>
      </div>

      <div className="report-subblock">
        <h4 className="surface-title">Supplementary narrative</h4>
        <p>{narrative}</p>
      </div>
    </SectionShell>
  );
}
