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

export interface VtHashEntry {
  provider?: string | null;
  /** false means the provider holds no record, which is not a clean verdict. */
  found?: boolean | null;
  malicious?: number | null;
  suspicious?: number | null;
  harmless?: number | null;
  undetected?: number | null;
  engines_total?: number | null;
  first_submission_at?: string | null;
  times_submitted?: number | null;
  reputation?: number | null;
  suggested_threat_label?: string | null;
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
  vt_hashes?: Record<string, VtHashEntry>;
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

export interface AiFinding {
  id: string;
  category?: string | null;
  base_points?: number;
  points: number;
  deducted_points?: number;
  /** False only when the finding adds no points. */
  counted: boolean;
  shared_signals?: string[];
  label?: string | null;
  detail?: string | null;
  covers?: string[];
  reason?: string | null;
}

export interface Report {
  email_id: string;
  score: number;
  risk_band: string;
  /** Combined assessment. Absent on reports written before the AI engine existed. */
  combined_score?: number;
  combined_band?: string;
  combined_override?: string | null;
  coverage?: string;
  ai_status?: string;
  ai_reason?: string | null;
  ai_score?: number | null;
  ai_findings?: AiFinding[];
  ai_policy_version?: string | null;
  ai_engine_version?: string | null;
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
  /**
   * Why the mailbox is not collecting, when it is not. `connected` alone cannot
   * separate "never set up" from "stored credential unreadable" from "last poll
   * failed", and the panel has to name the cause.
   */
  failure_reason?: string | null;
  /** The plain sentence for `failure_reason`, already curated by the backend. */
  failure_detail?: string | null;
}

/** The result of a credential test. The password is never echoed back. */
export interface MailboxTestResult {
  ok: boolean;
  host?: string | null;
  port?: number | null;
  user?: string | null;
  folders?: string[];
}

/** Folders offered by the connected mailbox. */
export interface MailboxFolders {
  folders: string[];
  current?: string | null;
  error?: string | null;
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
  /** The IMAP folder a mailbox message was collected from. */
  mailbox_folder?: string | null;
  score?: number | null;
  risk_band?: string | null;
  combined_score?: number | null;
  combined_band?: string | null;
  ai_status?: string | null;
  /** Human label set from the inbox; never an input to the score. */
  analyst_verdict?: AnalystVerdict | null;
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

export type ProviderKeyName = 'otx' | 'vt';

export type AIApiMode = 'auto' | 'openai' | 'claude';

export interface AIModel {
  id: string;
  context_tokens: number | null;
}

export interface AIProbeResponse {
  api_mode: 'openai' | 'claude';
  models: AIModel[];
}

export interface AIProviderState {
  id: string;
  name: string;
  base_url: string;
  api_mode: AIApiMode;
  resolved_api_mode: 'openai' | 'claude';
  context_tokens: number | null;
  model: string;
  needs_api_key: boolean;
  key: { configured: boolean; masked: string | null };
  configured: boolean;
  /** False only for the provider that comes from the environment file. */
  saved: boolean;
}

export interface AIProbeRequest {
  base_url: string;
  api_mode: AIApiMode;
  api_key?: string;
  provider_id?: string;
}

export interface AIConfigRequest {
  id?: string;
  name: string;
  base_url: string;
  api_mode: AIApiMode;
  model: string;
  context_tokens: number | null;
  needs_api_key: boolean;
  api_key?: string;
}

export interface SettingsView {
  /** `masked` shows only the first and last 4 characters of a connected key. */
  keys: Record<ProviderKeyName, { configured: boolean; masked: string | null }>;
  /** Ordered: position 1 is active, the rest are fallbacks. */
  ai_providers: AIProviderState[];
}

export const INVESTIGATION_STAGES = [
  'preflight',
  'signals',
  'intelligence_reputation',
  'intelligence_files',
  'intelligence_dns',
  'intelligence_geo',
  'intelligence_registration',
  'scoring',
  'ai_scoring',
  'narrative',
  'website_page',
  'report',
] as const;

export type InvestigationStage = (typeof INVESTIGATION_STAGES)[number];

export function isInvestigationStage(value: unknown): value is InvestigationStage {
  return typeof value === 'string' && (INVESTIGATION_STAGES as readonly string[]).includes(value);
}

export interface WebsiteVisualBrand {
  name?: string;
  display_name?: string;
  official_domain?: string;
  source?: string;
  domain_match?: boolean;
  similarity?: number | null;
}

export interface WebsiteVisualLayout {
  background_color?: string;
  theme?: string;
  whitespace_ratio?: number;
  edge_density?: number;
  colorfulness?: number;
  content_bands?: number;
  content_columns?: number;
  horizontal_dividers?: number;
  vertical_dividers?: number;
}

export interface WebsiteVisualTypography {
  line_count?: number;
  tallest_line_height_ratio?: number;
  median_line_height_ratio?: number;
  line_height_spread?: number;
  text_coverage_ratio?: number;
  alignment?: string;
  centered_line_ratio?: number;
  uppercase_line_ratio?: number;
  heading_line_count?: number;
}

export interface WebsiteVisualInterface {
  theme?: string;
  background_color?: string;
  colorfulness?: number;
  indicators?: string[];
}

export interface WebsiteVisualImage {
  image_reference?: string;
  source?: string;
  url?: string;
  embedded?: boolean;
  status?: string;
  status_reason?: string | null;
  actual_format?: string | null;
  mime_type?: string | null;
  width?: number | null;
  height?: number | null;
  perceptual_hash?: string | null;
  dominant_colors?: string[];
  ocr_status?: string;
  ocr_text?: string;
  ocr_confidence?: number | null;
  ocr_categories?: string[];
  brands?: WebsiteVisualBrand[];
  visual_similarity?: {
    brand?: string;
    score?: number;
    threshold?: number;
    matched?: boolean;
    source?: string;
  };
  layout?: WebsiteVisualLayout;
  typography?: WebsiteVisualTypography;
  interface_appearance?: WebsiteVisualInterface;
}

export interface WebsiteVisualAnalysis {
  engine?: string;
  status?: string;
  enabled?: boolean;
  ocr_available?: boolean;
  counts?: Record<string, number>;
  limits?: Record<string, number>;
  images?: WebsiteVisualImage[];
}

export interface WebsiteResourceAnalysis {
  status?: string;
  scripts_fetched?: number;
  stylesheets_fetched?: number;
  skipped?: number;
  failed?: number;
  script_text_chars?: number;
  css_text_chars?: number;
  js_obfuscation_indicators?: number;
  js_eval_count?: number;
  js_dynamic_script_count?: number;
  js_redirect_count?: number;
  js_credential_collection?: boolean;
  resource_urls?: string[];
  extracted_urls?: string[];
  css_overlay_rules?: number;
  errors?: string[];
}

export interface WebsitePageEvidence {
  fetched: boolean;
  final_url?: string | null;
  status_code?: number | null;
  content_type?: string | null;
  title?: string;
  text_excerpt?: string;
  form_count?: number;
  form_actions?: string[];
  script_form_destinations?: string[];
  script_submit_urls?: string[];
  has_password_field?: boolean;
  meta_refresh?: boolean;
  script_count?: number;
  redirect_count?: number;
  hidden_field_count?: number;
  has_password_get_form?: boolean;
  external_script_count?: number;
  iframe_count?: number;
  tls_issuer?: string;
  tls_cert_age_days?: number | null;
  tls_hostname_mismatch?: boolean;
  error?: string | null;
  rendered_content_gap?: boolean;
  rendered_content_gap_reason?: string;
  password_field_count?: number;
  email_field_count?: number;
  username_field_count?: number;
  hidden_element_count?: number;
  offscreen_element_count?: number;
  tiny_element_count?: number;
  hidden_auth_form?: boolean;
  external_iframe_count?: number;
  meta_refresh_target?: string;
  event_handler_count?: number;
  suspicious_event_handler_count?: number;
  inline_script_count?: number;
  external_css_count?: number;
  js_obfuscation_count?: number;
  js_encoded_string_count?: number;
  js_decoded_url_count?: number;
  js_eval_count?: number;
  js_document_write_count?: number;
  js_dynamic_script_count?: number;
  js_dynamic_external_script_count?: number;
  js_redirect_count?: number;
  js_external_redirect_count?: number;
  js_cookie_storage_count?: number;
  js_credential_collection?: boolean;
  extracted_urls?: string[];
  image_count?: number;
  external_image_count?: number;
  image_domains?: string[];
  images?: Array<Record<string, unknown>>;
  resource_relationships?: Array<Record<string, unknown>>;
  external_resource_domains?: string[];
  css_hidden_rule_count?: number;
  css_offscreen_rule_count?: number;
  css_overlay_rule_count?: number;
  visual_analysis?: WebsiteVisualAnalysis | null;
  script_sources?: string[];
  stylesheet_sources?: string[];
  resource_analysis?: WebsiteResourceAnalysis | null;
}

export interface WebsiteIntelligence {
  domains: Record<string, ReputationEntry>;
  urls: Record<string, ReputationEntry>;
  vt_urls: Record<string, VtHashEntry>;
  registrations: Record<string, RegistrationEntry>;
  dns: Record<string, DnsEntry>;
  missing: MissingEvidence[];
}

export interface WebsiteReport {
  website_id: string;
  url: string;
  host: string;
  scheme: string;
  status: string;
  received_at?: string | null;
  analyst_verdict?: AnalystVerdict | null;
  analyst_verdict_at?: string | null;
  score: number;
  risk_band: string;
  combined_score?: number;
  combined_band?: string;
  combined_override?: string | null;
  coverage?: string;
  ai_status?: string;
  ai_reason?: string | null;
  ai_score?: number | null;
  ai_findings?: AiFinding[];
  ai_policy_version?: string | null;
  ai_engine_version?: string | null;
  signals: Signal[];
  missing_evidence: MissingEvidence[];
  intelligence: WebsiteIntelligence;
  page_evidence?: WebsitePageEvidence | null;
  narrative?: string | null;
  narrative_status?: string;
  narrative_reason?: string | null;
  narrative_reason_text?: string | null;
  engine_version: string;
  created_at: string;
}

export interface WebsiteListItem {
  id: string;
  url: string;
  host: string;
  scheme: string;
  received_at?: string | null;
  status: string;
  failure_reason?: string | null;
  score?: number | null;
  risk_band?: string | null;
  combined_score?: number | null;
  combined_band?: string | null;
  ai_status?: string | null;
  analyst_verdict?: AnalystVerdict | null;
}

export interface WebsiteListResponse {
  items: WebsiteListItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface WebsiteScanCreated {
  id: string;
  status: string;
  url: string;
  score: number;
  risk_band: string;
}

export interface WebsiteVerdictResponse {
  website_id: string;
  analyst_verdict: AnalystVerdict | null;
  analyst_verdict_at: string | null;
}

export interface InvestigationBundle {
  report: Report;
  attachments: AttachmentList;
  metadata: ParsedMetadata;
  warnings: string[];
}
