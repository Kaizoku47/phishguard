/** Frontend types mirroring the authoritative backend Pydantic response models. */

export interface Signal {
  id: string;
  severity: string;
  contribution: number;
  reason: string;
  evaluated: boolean;
  /** Absent on report payloads written before signal categories existed. */
  category?: string | null;
}

export interface MissingEvidence {
  target: string;
  reason: string;
  /** Plain-language category and explanation supplied by the backend. */
  reason_label?: string | null;
  reason_text?: string | null;
}

export interface ReputationEntry {
  provider?: string | null;
  reputation?: number | null;
  pulse_count?: number | null;
  validation?: string[] | null;
  false_positive?: boolean | null;
}

export interface RegistrationEntry {
  provider?: string | null;
  registered_at?: string | null;
  age_days?: number | null;
  registrar?: string | null;
  registrant?: string | null;
  expires_at?: string | null;
  status?: string[] | null;
  nameservers?: string[] | null;
}

export interface GeoEntry {
  provider?: string | null;
  ip?: string | null;
  country_code?: string | null;
  country_name?: string | null;
  city?: string | null;
  asn?: number | null;
  network?: string | null;
}

export interface DnsEntry {
  provider?: string | null;
  exists?: boolean | null;
  mail_exchangers?: string[] | null;
  primary_address?: string | null;
  reverse_names?: string[] | null;
}

export interface Intelligence {
  domains: Record<string, ReputationEntry>;
  hashes: Record<string, ReputationEntry>;
  urls?: Record<string, ReputationEntry>;
  registrations?: Record<string, RegistrationEntry>;
  dns?: Record<string, DnsEntry>;
  geo?: Record<string, GeoEntry>;
  missing: MissingEvidence[];
}

export type AnalystVerdict = 'malicious' | 'safe' | 'needs_review';

export interface AnalystVerdictResponse {
  email_id: string;
  analyst_verdict: AnalystVerdict | null;
  analyst_verdict_at: string | null;
}

export interface Report {
  email_id: string;
  score: number;
  risk_band: string;
  signals: Signal[];
  missing_evidence: MissingEvidence[];
  intelligence: Intelligence;
  narrative: string | null;
  narrative_status: string;
  narrative_reason: string | null;
  narrative_reason_text?: string | null;
  /** Human decision stored beside the score; never an input to it. */
  analyst_verdict?: AnalystVerdict | null;
  analyst_verdict_at?: string | null;
  engine_version: string;
  created_at: string;
}

export interface AttachmentItem {
  part_index: number;
  category: string;
  filename?: string | null;
  declared_content_type?: string | null;
  detected_content_type?: string | null;
  content_disposition?: string | null;
  content_transfer_encoding?: string | null;
  size_bytes?: number | null;
  sha256?: string | null;
  decode_ok: boolean;
}

export interface AttachmentList {
  items: AttachmentItem[];
}

export interface LinkItem {
  url?: string | null;
  host?: string | null;
  [key: string]: unknown;
}

export interface ParsedMetadata {
  subject?: string | null;
  from_address?: string | null;
  from_display_name?: string | null;
  to_addresses?: string[] | null;
  cc_addresses?: string[] | null;
  reply_to_addresses?: string[] | null;
  date_header?: string | null;
  date_parsed?: string | null;
  message_id?: string | null;
  headers?: Record<string, string[]> | null;
  body_charset?: string | null;
  links?: LinkItem[] | null;
  multipart?: boolean;
  part_count?: number;
  max_depth?: number;
  defect_count?: number;
  defect_types?: string[] | null;
  parser_version?: string | null;
}

export interface EmailStatus {
  id: string;
  status: string;
  size_bytes: number;
  sha256: string;
  received_at: string | null;
  parser_version?: string | null;
  defect_count?: number | null;
  limit_exceeded?: string | null;
  failure_reason?: string | null;
  deleted_at?: string | null;
}

export interface MailboxStatus {
  enabled: boolean;
  connected: boolean;
  host?: string | null;
  port?: number | null;
  user?: string | null;
  folder?: string | null;
  authserv_ids?: string | null;
  poll_seconds: number;
}

export interface MailboxConnectRequest {
  host: string;
  user: string;
  app_password: string;
  port?: number;
  folder?: string;
  authserv_ids?: string;
}

export interface EmailListItem {
  id: string;
  subject?: string | null;
  from_address?: string | null;
  from_display_name?: string | null;
  to_addresses?: string[] | null;
  received_at?: string | null;
  status: string;
  source: string;
  score?: number | null;
  risk_band?: string | null;
  /** 'verified' only when authentication came from a trusted mailbox. */
  auth_status: string;
}

export interface EmailListResponse {
  items: EmailListItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface IntegrityStatus {
  evidence_present: boolean;
  verified: boolean | null;
}

export interface PdfDownload {
  blob: Blob;
  filename: string;
}

export interface InvestigationBundle {
  report: Report;
  attachments: AttachmentList;
  metadata: ParsedMetadata;
  warnings: string[];
}
