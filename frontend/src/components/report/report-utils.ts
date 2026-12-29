import type { AnalystVerdict, MissingEvidence, ParsedMetadata } from '../../api/types';

export const NA = 'Not available';
export interface SignalStatusInput {
  evaluated: boolean;
  contribution: number;
  severity?: string | null;
}

export type SignalStatusKey = 'not-checked' | 'counted' | 'benign' | 'neutral' | 'capped';

export interface SignalStatus {
  key: SignalStatusKey;
  label: string;
  points: string;
}

/**
 * Status and points wording for one finding.
 *
 * `evaluated` alone cannot separate a neutral pass (`auth_results_verified`,
 * zero weight, severity `none`) from a failed authentication method that the
 * 30-point cap reduced to zero: both are evaluated with contribution 0. The
 * cap keeps severity high/medium, so severity separates them without reading
 * free-text reasons. Mirrored by `signal_status` in the PDF renderer; keep the
 * two wordings in step.
 */
export function signalStatus(signal: SignalStatusInput): SignalStatus {
  if (!signal.evaluated) {
    return { key: 'not-checked', label: 'Not checked — evidence missing', points: '0 points — not checked' };
  }
  if (signal.contribution > 0) {
    return { key: 'counted', label: 'Counted in the score', points: `${signal.contribution} points` };
  }
  if (signal.contribution < 0) {
    return { key: 'benign', label: 'Checked — benign', points: `${signal.contribution} points` };
  }
  if (signal.severity === 'none') {
    return { key: 'neutral', label: 'Checked — neutral', points: '0 points' };
  }
  return { key: 'capped', label: 'Checked — cap reached', points: '0 points' };
}
export const ANALYST_VERDICTS: { value: AnalystVerdict; label: string }[] = [
  { value: 'malicious', label: 'Malicious' },
  { value: 'safe', label: 'Safe' },
  { value: 'needs_review', label: 'Needs review' },
];

/**
 * Wording for the human analyst verdict. Mirrored by `analyst_verdict_label`
 * in the PDF renderer; keep the two in step. An unset verdict is its own
 * state, never "safe".
 */
export function analystVerdictLabel(value: AnalystVerdict | string | null | undefined): string {
  return ANALYST_VERDICTS.find((item) => item.value === value)?.label ?? 'Not set';
}

export const NO_RESULT = 'No matching record';

export function display(value: string | number | null | undefined, fallback = NA): string {
  if (value === null || value === undefined) return fallback;
  const text = String(value);
  return text.trim() ? text : fallback;
}

export function headerValues(headers: ParsedMetadata['headers'], name: string): string[] {
  if (!headers || typeof headers !== 'object') return [];
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== target || !Array.isArray(value)) continue;
    return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
  }
  return [];
}

export function senderDomain(fromAddress: string | null | undefined): string {
  const match = display(fromAddress, '').match(/@([^\s<>]+)/);
  if (!match) return NA;
  return match[1].replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
}

/**
 * Entry for ``host`` in a bucket keyed by registrable domain.
 *
 * RDAP registration is keyed by the registrable domain (``example.test`` for
 * ``mail.example.test``), and the browser must not re-implement the suffix
 * heuristic the backend uses. A suffix match finds the key the collector chose;
 * an exact hit wins, so a bucket keyed by the full domain also works.
 */
export function byDomain<T>(
  bucket: Record<string, T> | undefined,
  host: string,
): T | undefined {
  if (!bucket || host === NA) return undefined;
  if (bucket[host]) return bucket[host];
  const key = Object.keys(bucket).find((candidate) => host.endsWith(`.${candidate}`));
  return key === undefined ? undefined : bucket[key];
}

export function fileExtension(filename: string | null | undefined): string {
  const name = display(filename, '');
  const base = name.split(/[\\/]/).pop() ?? '';
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot).toLowerCase() : NA;
}

/** Presentation-only transform. Never used for navigation or requests. */
export function defang(url: string): string {
  return url
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/\./g, '[.]');
}

export interface IntelEntry {
  provider?: string | null;
  reputation?: number | null;
  pulse_count?: number | null;
}

export type IntelState = 'hit' | 'no-data' | 'absent';

export const NO_COMMUNITY_DATA = 'No community data';
export const WEAK_EVIDENCE = 'weak evidence';

/**
 * Classify one reputation entry for display.
 *
 * A zero or missing value is the provider saying nothing, not saying "clean".
 * Printed as `reputation 0 · pulses 0` a thin record read like a measured
 * result, so every table uses this one rule: a pulse or a non-zero reputation
 * is a hit; a present entry with neither is "no community data"; no entry at
 * all is "no matching record".
 */
export function intelState(entry: IntelEntry | null | undefined): IntelState {
  if (!entry) return 'absent';
  const pulses = entry.pulse_count ?? 0;
  const reputation = entry.reputation ?? 0;
  if (pulses > 0 || reputation !== 0) return 'hit';
  return 'no-data';
}

export interface ProviderState {
  label: string;
  detail: string;
}

/**
 * Human state for one lookup result.
 *
 * The backend supplies the wording (`reason_label` / `reason_text`) so the web
 * report, the PDF and stored evidence always agree. The local fallbacks only
 * cover reports produced before the wording existed.
 */
const FALLBACK_LABELS: Record<string, string> = {
  api_key_not_configured: 'Intelligence key not set',
  invalid_api_key: 'Intelligence key rejected',
  unauthorized: 'Intelligence key rejected',
  invalid_indicator: 'Value not checkable',
  lookup_limit_reached: 'Skipped — per-message limit',
  not_found: 'No record held',
  provider_http_error: 'Provider has no answer for it',
  rdap_not_supported: 'No registry for this TLD',
  no_registration_event: 'Registry has no creation date',
  provider_rate_limited: 'Provider busy — try later',
  provider_timeout: 'Provider too slow',
  provider_connection_failed: 'Provider unreachable',
  provider_server_error: 'Provider internal error',
  provider_error: 'Provider error',
  malformed_response: 'Provider reply unreadable',
  response_too_large: 'Provider reply too large',
  dns_resolution_failed: 'Provider hostname not found',
  unsafe_dns_answer: 'Blocked by a safety rule',
  redirect_refused: 'Blocked by a safety rule',
  tls_failure: 'Secure connection failed',
};

export function providerState(
  reason: string,
  reasonLabel?: string | null,
  reasonText?: string | null,
): ProviderState {
  const code = display(reason, 'unknown reason');
  if (reasonLabel && reasonText) {
    return { label: reasonLabel, detail: reasonText };
  }
  if (reasonLabel) {
    return { label: reasonLabel, detail: code };
  }
  // Reports stored before the backend supplied wording still need a readable
  // state rather than one generic catch-all.
  const fallback = FALLBACK_LABELS[code];
  if (fallback) {
    return { label: fallback, detail: code };
  }
  return { label: 'Could not be checked', detail: code };
}

const SIGNAL_TITLES: Record<string, string> = {
  reply_to_mismatch: 'Replies would go to a different domain',
  lookalike_sender_domain: 'Sender domain imitates a known brand',
  auth_results_unverifiable: 'Authentication cannot be verified',
  link_host_count: 'Many different link hosts',
  url_credential_scheme: 'Username and password inside a link',
  punycode_host: 'Link host uses encoded (punycode) characters',
  free_mail_sender: 'Sent from a free-mail domain',
  attachment_type_mismatch: 'Attachment is not the type it claims',
  archive_attachment: 'Attached archive (.zip or .rar)',
  html_form_count: 'Form embedded in the message body',
  suspicious_tld: 'Domain ends in a commonly abused suffix',
  missing_date: 'Date header missing or unreadable',
  display_name_brand_mismatch: 'Display name claims a different brand',
  anchor_text_brand_mismatch: 'Link text names a different brand than its target',
  url_credential_path: 'Link path names a credential action',
  url_ip_literal: 'Link points at a bare IP address',
  deceptive_domain_keyword: 'Sender domain built from credential wording',
  url_shortener: 'Link uses a URL shortener',
  attachment_risky_extension: 'Attachment name is executable or double-extensioned',
  benign_list_unsubscribe: 'Carries a mailing-list unsubscribe header',
  benign_domain_whitelisted: 'Sender domain is on the provider whitelist',
  url_reputation_hit: 'Link appears in threat-intelligence pulses',
  attachment_hash_reputation_hit: 'Attachment digest appears in threat-intelligence pulses',
  newly_registered_domain: 'Sender domain registered in the last 30 days',
  recently_registered_domain: 'Sender domain registered in the last 90 days',
};

export function signalTitle(id: string): string {
  return SIGNAL_TITLES[id] ?? display(id);
}

export function authenticationMissing(items: MissingEvidence[]): MissingEvidence | undefined {
  return items.find((item) => item.target === 'auth:spf_dkim_dmarc');
}

/** Combined score, falling back to the deterministic score on older reports. */
export function combinedScore(report: { score: number; combined_score?: number }): number {
  return report.combined_score ?? report.score;
}

export function combinedBand(report: { risk_band: string; combined_band?: string }): string {
  return report.combined_band ?? report.risk_band;
}

/** One plain sentence for the AI engine state. Never calls it a verdict. */
export function aiEngineSummary(report: {
  ai_status?: string;
  ai_score?: number | null;
  ai_reason?: string | null;
}): string {
  const status = report.ai_status ?? 'disabled';
  if (status === 'available') {
    return `AI engine added ${report.ai_score ?? 0} point(s) from its findings.`;
  }
  if (status === 'unavailable') {
    return 'AI engine was unavailable, so the combined score equals the deterministic score.';
  }
  if (status === 'failed') {
    return 'AI output was rejected, so the combined score equals the deterministic score.';
  }
  return 'AI engine is disabled, so the combined score equals the deterministic score.';
}

export function aiStatusLabel(report: { ai_status?: string }): string {
  const status = report.ai_status ?? 'disabled';
  if (status === 'available') return 'Available';
  if (status === 'unavailable') return 'Unavailable';
  if (status === 'failed') return 'Output rejected';
  return 'Disabled';
}
