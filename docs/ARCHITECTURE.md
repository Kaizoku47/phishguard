# PHISHGUARD Architecture (historical design note)

> **Status: superseded where it conflicts with Revision 5.2.2.** This file is a
> preserved design record, not a statement of current implementation. The
> authoritative reference is
> `PHISHGUARD-Milestone-2.3-Architecture-Design-Revision-5.2.2.md`.
> Backend, frontend, five-table schema, analysis and agent code now exist.
>
> The deployment model below (sections 3, 4 and 8) still mentions a queue,
> worker and Redis. That was an early proposal and is **not implemented**:
> Revision 5.2.2 §3.3 requires one Python process, one worker, one PostgreSQL
> database, one local evidence filesystem, and no Redis, Celery, broker or
> background job system. Ingest, parse, score and the optional agent run inline.
>
> Section 5 lists eight planned entities and per-run history. The implemented
> schema is exactly five tables with one current analysis result per evidence
> row; there is no history table. Section 6's example signals must not be read
> as implemented rules: sender-supplied SPF/DKIM/DMARC headers are never
> interpreted, and threat-intelligence results never change the score.
> Current status and deviations are recorded in section 12 below.

## Contents

1. [How to read this document](#1-how-to-read-this-document)
2. [System context](#2-system-context)
3. [Components and responsibilities](#3-components-and-responsibilities)
4. [Data flow](#4-data-flow)
5. [Planned data model](#5-planned-data-model)
6. [Explainable risk scoring](#6-explainable-risk-scoring)
7. [AI investigation agent](#7-ai-investigation-agent)
8. [Deployment topology](#8-deployment-topology)
9. [Failure handling](#9-failure-handling)
10. [Out of scope for the first release](#10-out-of-scope-for-the-first-release)
11. [Open questions](#11-open-questions)

---

## 1. How to read this document

A short glossary for readers who are new to this stack.

| Term | Plain meaning |
|---|---|
| API | The public boundary of the system: a defined set of requests a caller can make. |
| FastAPI | A Python web framework used to build that boundary. |
| ORM | A layer that lets code work with database rows as normal objects instead of raw SQL. |
| Migration | A versioned, repeatable script that changes the database schema. |
| Queue | A holding area for work that must not block a user's request. |
| Worker | A separate process that takes jobs from the queue and runs them. |
| SSRF | Server-Side Request Forgery: tricking a server into making a request the attacker chooses, often to reach internal systems. |
| Intel | Threat intelligence: external services that report reputation data for domains, URLs and file hashes. |
| Agent | An LLM that chooses which tools to call and in what order, within limits we set. |

Two rules shape every component below: untrusted input never executes, and
nothing outbound happens without an allow-list check.

## 2. System context

```mermaid
flowchart TB
  Analyst["Analyst (human)"] -->|"uploads a suspicious message"| UI["React frontend"]
  UI -->|"HTTPS JSON"| API["FastAPI service"]
  API --> DB[("PostgreSQL")]
  API -->|"guarded, allow-listed calls"| Intel["Threat intel providers"]
  API --> Agent["AI investigation agent"]
  Agent -->|"read-only tool calls"| DB
  Agent -->|"completion request"| LLM["NVIDIA NIM"]
```

The MVP runs in one Python process with one Uvicorn worker. There is no Redis,
queue or separate worker service; an earlier diagram describing those was
stale.

Trust boundaries, marked explicitly:

- **Browser to API.** Untrusted. Every field validated by a schema; uploads size
  capped.
- **Email content to parser.** Untrusted and hostile. Parsed as data only.
- **Worker to intel providers.** Outbound. Allow-listed hosts, guarded by an SSRF
  check, sized and timed out.
- **Agent to LLM provider.** Outbound. Email content is sent as data inside a
  prompt, never as instructions.

## 3. Components and responsibilities

| Component | Responsibility | Explicitly not responsible for |
|---|---|---|
| React frontend | Upload a message, show progress, render the report, score breakdown and agent trail | Analysis, scoring, any direct database access |
| FastAPI service | Authenticate the caller, validate input, store the raw message, enqueue work, serve results | Parsing logic, scoring logic, calling intel providers |
| Worker | Run the analysis pipeline: parse, analyse, enrich, score, invoke the agent | Accepting inbound traffic from users |
| Ingestion module | Decode the uploaded bytes into headers, body parts, link list and attachment metadata | Executing, opening, decompressing or rendering anything |
| Static analysis modules | Produce signals: authentication results, header forensics, URL structure, lookalike domains, attachment identifiers | Deciding the final verdict on their own |
| Intel adapters | Query one provider each, behind the shared SSRF guard and response limits, with caching | Trusting a provider's answer unconditionally |
| Scoring engine | Turn signals into a weighted score with a reason per signal | Using a signal it cannot explain |
| AI investigation agent | Plan an investigation, call a fixed set of read-only tools, synthesise a narrative grounded in collected evidence | Writing to the database, making network calls, deciding the score, taking any remediation action |
| Audit trail | Append-only record of pipeline steps, tool calls and agent decisions | Being editable after the fact |

## 4. Data flow

1. **Upload.** The analyst submits a message file. The API checks size against
   `PHISHGUARD_MAX_UPLOAD_BYTES`, checks the declared content type, assigns a
   content hash, and stores the raw bytes unmodified. Nothing is parsed at this
   point.
2. **Enqueue.** The API creates an analysis run and enqueues a job. The response
   returns an identifier the frontend can poll.
3. **Parse.** The worker decodes the message using Python's standard `email`
   package. It extracts header fields, the text and HTML bodies, the list of
   links, and attachment metadata: filename, declared type, size, SHA-256 hash.
   Attachments are never opened. Archives are not expanded in the first release.
4. **Analyse.** Static modules run over the parsed representation and emit
   signals. Each signal has an identifier, a severity, and a short
   human-readable explanation.
5. **Enrich.** For each domain, URL and file hash that survives a normalization
   and de-duplication pass, the worker consults the applicable intel adapters.
   `src/` responses are cached with a time to live, and every response is stored
   with its timestamp so a report can be reproduced.
6. **Score.** The scoring engine combines signals into a score with a
   per-signal contribution and reason.
7. **Investigate.** The agent receives the signals and enrichment as data,
   investigates within its tool budget, and writes a narrative. It cannot change
   the score.
8. **Report.** The run is marked complete. The frontend renders the score
   breakdown, signal list, enrichment evidence and agent narrative.

Every step writes an audit record: what ran, on what input identifier, when, and
with what outcome.

## 5. Planned data model

Entity sketch, subject to change during implementation:

| Entity | Purpose | Notes |
|---|---|---|
| `message` | The uploaded raw message | Stores content hash, size, received timestamp. Raw bytes stored unmodified. |
| `parsed_artifact` | Extracted headers, bodies, links, attachments | JSONB, one row per run so history is preserved |
| `analysis_run` | One execution of the pipeline | Status, timing, tool and software versions |
| `signal` | One observation with a reason | Links to the module that produced it |
| `score` | The computed risk score | Stores the per-signal contribution used at the time |
| `intel_lookup` | One provider query and its response | Stores provider, target, timestamp, cached response |
| `agent_step` | One agent decision or tool call | Append-only; the basis of the audit trail |
| `audit_event` | Cross-cutting record of pipeline actions | Append-only |

Sensitive content stays in `message` and `parsed_artifact`; the rest references
it by identifier, so logs can stay free of raw message content.

## 6. Explainable risk scoring

The score exists to support a human decision, not to replace it. The design rule
is: **no contribution without a reason.**

Shape of the intended output:

```json
{
  "score": 78,
  "band": "high",
  "contributions": [
    {
      "signal": "dmarc_fail",
      "weight": 30,
      "reason": "The receiving server recorded a DMARC failure for the sending domain."
    },
    {
      "signal": "reply_to_mismatch",
      "weight": 20,
      "reason": "Reply-To points to a different registered domain than the From address."
    },
    {
      "signal": "link_domain_lookalike",
      "weight": 18,
      "reason": "A link host resembles a well-known brand domain but is not it. Edit distance 1."
    },
    {
      "signal": "intel_hash_known_malicious",
      "weight": 10,
      "reason": "An attachment hash matches a provider's record of known malicious samples."
    }
  ],
  "missing_evidence": [
    "A provider was unavailable, so its signals were not evaluated."
  ]
}
```

Design rules:

- Weights are declared in one reviewable place, not scattered through modules.
- Signals that could not be evaluated are reported in `missing_evidence`, so an
  incomplete analysis never looks like a clean one.
- The score is a summary of evidence. It is never presented without its reasons.
- An unavailable provider degrades the analysis visibly rather than silently.

## 7. AI investigation agent

The agent adds narrative and follow-up questions. It does not add authority.

**Loop.** Plan, call one allowed tool, read the result, repeat within a step
budget, then synthesise. The budget is `PHISHGUARD_AGENT_MAX_STEPS`; exhausting it
ends the investigation with what has been gathered.

**Tool surface (read-only, no general network access):**

| Tool | Returns |
|---|---|
| `get_headers` | Header fields already extracted |
| `get_links` | Normalized links and their registered domains |
| `get_attachments` | Filenames, types, sizes, hashes |
| `get_signals` | Signals produced so far |
| `lookup_domain` | An already-cached domain reputation result; no network |
| `lookup_hash` | An already-cached hash reputation result; no network |
| `record_finding` | Appends a narrative finding to the report |

There is no shell tool, no file-write tool, and no fetch-any-URL tool.

**Prompt-injection stance.** Email content, headers and provider responses are
rendered into the prompt inside clearly delimited data blocks. Any instruction
found inside that data is reported as a finding, not followed. The agent's
abilities are bounded by the tool list, so a successful injection still cannot
reach the network or the database.

**Auditability.** Tool calls are restricted to the fixed allow-list and their
results are returned to the model as data. Per-step persistent audit storage is
a later milestone; the current narrative and its status are stored on the
analysis result row.

## 8. Deployment topology

Local development, once implementation reaches the container step:

| Service | Purpose | Notes |
|---|---|---|
| `frontend` | Serves the built React application | Non-root, no database access |
| `api` | FastAPI service | Non-root, read/write database, no egress except the queue |
| `worker` | Analysis pipeline and agent host | Non-root, egress only through the intel allow-list |
| `db` | PostgreSQL 16 | Not published on a public interface; credentials from environment |
| `cache` | Redis for queue and caches | Not published publicly |

Production topology is deliberately undecided. The first release target is a
reproducible local stack plus CI, and nothing more.

## 9. Failure handling

| Failure | Intended behaviour |
|---|---|
| Malformed message | Reject with a clear error; never attempt partial execution |
| Message too large | Reject at the API boundary before reading the body fully |
| Intel provider times out or errors | Record the failure, add it to `missing_evidence`, continue |
| Intel provider returns an unexpected payload | Treat as untrusted; store raw, parse defensively, never assume shape |
| Queue backlog | Widen the budget or refuse new jobs with a clear message; never silently drop |
| Agent step budget exhausted | Stop, keep partial findings, mark the narrative as incomplete |
| LLM provider unavailable | Complete the analysis without a narrative; the score still stands on signals |

## 10. Out of scope for the first release

Named explicitly so they are not assumed:

- Sending, quarantining or deleting mail. PHISHGUARD reads and reports only.
- Mailbox or mail-server integration: input is an uploaded file.
- Visiting URLs, sandboxing attachments, or detonating payloads.
- Archive expansion and recursive attachment analysis.
- Multi-tenant identity, roles and per-team isolation.
- Automatic remediation or blocking.
- Model training or fine-tuning. The agent uses a provider model as-is.
- Production hosting, scaling or high availability.

## 11. Open questions

1. Authentication mechanism for the API and dashboard (single-user versus
   multi-user) and whether it is needed for the first release.
2. Evidence retention period, and whether raw messages should be deletable on
   request.
3. Which intel providers are in the first allow-list, and their free-tier
   quotas.
4. Which LLM provider and model, and whether local inference is required.
5. Whether scoring weights live in configuration or in code.
6. Whether the agent runs inline in the worker or in its own process, given that
   the tool surface is read-only and could be mediated by an internal interface.
   **Resolved by Revision 5.2.2:** it runs inline in the single process.

## 12. Current implementation status and deviations

This section records the implemented state without changing the historical text above.

| Area | Implemented state |
|---|---|
| Process model | One FastAPI process, one uvicorn worker. No Redis, Celery, broker, queue or background job system. A process-local `asyncio.Semaphore(4)` bounds concurrent ingestion. |
| Schema | Five tables: `email_evidence`, `parsed_emails`, `email_attachments`, `audit_events`, `analysis_results`. No per-run history tables. |
| Upload | Raw `message/rfc822` body via `request.stream()`, 10 MiB cap enforced while streaming. No multipart dependency. |
| Storage | UUID-derived paths, `O_EXCL`/`O_NOFOLLOW`, explicit `0600` files and `0700` directories, incremental SHA-256 with an independent re-read before publication, directory fsync, tombstone deletion and retained audit events. |
| Parsing | `email.policy.default`, bounded MIME traversal, strict base64 and quoted-printable validation, `body_decode_status`, attachment metadata and digests. Attached messages remain opaque; no attachment is opened, executed, decompressed, previewed or downloaded. |
| Deterministic result | Explicit signals with severities and reasons; contributions from unevaluated signals are zero; missing evidence is visible. The score, band, signals, missing evidence and engine version are persisted and authoritative. |
| Intelligence | Fixed outbound host allow-list, HTTPS, validated DNS answers, connection to a pinned address, TLS hostname verification, redirects refused, bounded responses and cached lookups. Failures appear as missing intelligence; they never alter the score. |
| AI agent | Seven fixed read-only tools, strict argument validation, step and call budgets, bounded responses. It writes only narrative columns and cannot change the deterministic result. Provider failure leaves the report valid. |
| Frontend | React/TypeScript/Vite with plain CSS, no login or token state, self-hosted OFL fonts, explicit HTTPS API URL in production, and report-only CSP. Tracked in Git; finding F-02 closed 2026-12-08. |
| API access | No application login or bearer token. A central guard validates Host against explicit loopback authorities and the configured backend port, and validates browser Origin for state-changing methods against the CORS allow-list. Requests without Origin remain supported for local non-browser clients. CORS still requires explicit origins and never uses a wildcard. |

Implementation details that remain below the architecture's level of specification:

- Risk-band cut-offs are 25 / 50 / 80 in `backend/app/services/analysis/score.py`. They are implementation details unless formally incorporated into a future architecture revision.
- `analysis_results` has an additional `email_evidence_id` index for lookup efficiency. It is an implementation detail.
- Evidence publication uses `os.link` plus unlink instead of `os.replace`. Rationale: `os.link` is atomic on one filesystem, fails when a destination already exists, and can be anchored to an `O_DIRECTORY | O_NOFOLLOW` descriptor. `os.replace` silently overwrites and cannot be descriptor-anchored. This is deliberate and security-strengthening.
- CI uses `pip-audit` on the fully pinned installed closure. `pip-audit` skips the local `phishguard-backend` distribution because it is not published on PyPI; the local application itself is not third-party audited.
- Application container images, image scanning and production hosting remain deferred. `docker-compose.yml` provides only the isolated local PostgreSQL service.

## 13. Dated architecture change record — 2026-11-27

**Decision.** Remove application-level bearer-token authentication from the
local PHISHGUARD application. Historical sections describing D-1, A4–A10 token
checks and `bootstrap_token.py` remain as records of the earlier design. They
do not describe the current implementation.

**Reason.** PHISHGUARD is now a self-hosted, locally operated, single-user
application distributed through GitHub. The intended workflow is install,
start, open the browser, upload and review. Registration, login, token entry and
an identity provider add friction without protecting a trusted loopback
deployment. The token was a shared static secret, not a user identity.

**What changed.** The API accepts local requests without an `Authorization`
header. `app/core/auth.py`, `require_bearer_token`, `AuthDep`,
`AuthenticationRequiredError`, the 401 handler, `PHISHGUARD_API_TOKEN` and the
unused session-signing `PHISHGUARD_SECRET_KEY` were removed. The frontend opens
directly in its main interface with no token input or session-clear control.

**What did not change.** Localhost binding, explicit-origin CORS with no
wildcard, security headers, report-only CSP, upload limits, MIME bounds, path
traversal protection, SSRF guard, evidence integrity, descriptor-anchored
no-overwrite publication, tombstone deletion, filesystem permissions, safe
error responses and secret redaction remain in force.

**Boundary.** Removing authentication is safe only for the intended trusted
local-use deployment. A LAN, public network or reverse-proxy deployment needs a
separate security review and appropriate access controls. Local users are
responsible for operating-system access control and host protection.

## 14. Dated architecture change record — 2026-11-27: localhost request guard

**Decision.** Add a small, central Host and browser-Origin guard to close F-01
and F-02 from the post-authentication-removal security review. This is a
local-only request-boundary control, not authentication.

**Host validation.** `backend/app/core/request_guard.py` parses the single real
Host header as an authority. Accepted authorities are `127.0.0.1:<api_port>`,
`localhost:<api_port>` and `[::1]:<api_port>`. Malformed authorities, unexpected
ports, arbitrary hostnames, attacker-controlled suffixes and duplicate Host
headers are rejected before routing. `X-Forwarded-Host` is never consulted and
cannot override the validated Host.

**Origin validation.** State-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`)
require an `Origin` that exactly matches an entry in the existing
`PHISHGUARD_CORS_ORIGINS` allow-list. `Origin: null`, malformed values,
unexpected schemes or ports and subdomains are rejected. Origin parsing rejects
any whitespace and any duplicate Origin header. A missing `Origin` identifies a
non-browser client and remains supported after Host validation.

**Ordering.** The effective outer-to-inner order is security headers, local
request guard, CORS, routing. Rejected requests still receive existing security
headers and a fixed, non-sensitive `403` body with no configuration detail.

**Preserved behavior.** No authentication, account, provider or new origin
allow-list was introduced. Loopback binding, database binding, upload limits,
MIME bounds, SSRF guard, evidence integrity, no-overwrite publication,
tombstone deletion and all other controls remain unchanged.

## 15. Dated architecture change record — 2026-12-03: Tier 1 signal coverage

**Decision.** Extend the deterministic signal set after a measured engine-quality
probe showed the v1 rules both false-positived on ordinary bulk mail and missed a
common credential-harvesting pattern.

**Measured before.** A legitimate six-link HTML newsletter with a search form
scored 30/medium (`link_host_count` + `html_form_count`). A credential harvester
whose display name claimed "Microsoft Account Team" while the From domain was
`ms-account-verify.com` scored 0/low, because the rule set never compared the
display name to the domain.

**Added signals** (weights in the single `SIGNAL_WEIGHTS` table):

```text
display_name_brand_mismatch    25   display-name brand ≠ sender domain
anchor_text_brand_mismatch     20   visible link text brand ≠ href domain
url_credential_path            15   credential word in a path on a non-brand host
url_ip_literal                 15   body link points at a bare IP address
deceptive_domain_keyword       12   sender domain built from credential wording
url_shortener                  12   link host is a known shortener
attachment_risky_extension     18   executable, macro-enabled or double extension
benign_list_unsubscribe       -15   List-Unsubscribe / List-Id present
```

**Re-weight.** `html_form_count` 20 → 5. Any `<form>` tag is the weakest and most
false-positive-prone rule in the set; modern phish links out instead of embedding
forms.

**Negative contributions.** `SIGNAL_WEIGHTS` may now hold negative values. These
are benign observations, not verdicts: they let legitimate-message markers cancel
false positives. Scoring still sums evaluated signals only and clamps to 0–100, so
a benign marker can never produce a negative score and unevaluated signals still
contribute zero. `RiskBand` thresholds are unchanged.

**Measured after.** The newsletter scores 0/low; the evasive phish scores
52/high. Both are pinned as regression tests in
`backend/tests/test_engine_quality.py`. The Milestone 2.3.5 implementation report
retains the earlier weight table as a historical record.

**Boundary.** These remain fixed, offline heuristics. No URL is fetched, no
redirect followed, no redirect chain resolved, no domain age looked up and no
external reputation consulted. `auth_results_unverifiable` stays unevaluated by
design. Tier 2 work (domain age, URL reputation, trusted auth-results ingestion)
is not part of this record.

## 16. Dated architecture change record — 2026-12-03: online evidence layer

**Decision.** Extend threat intelligence from domain/hash reputation to three
evidence-backed inputs, and let them contribute to the deterministic score. The
rules remain reproducible; what changes is that some inputs are external facts
recorded at analysis time instead of properties of the message.

**Added lookups.**

```text
OTX URL indicator      /api/v1/indicators/url/{url}/general   (existing key)
  -> urls{<percent-encoded url>: {pulse_count, validation, false_positive}}
RDAP registration      IANA bootstrap -> per-TLD registry      (no key)
  -> registrations{<registrable domain>: {registered_at, age_days, registrar}}
OTX validation[]       whitelist / popularity strings           (existing key)
```

**Added signals.**

```text
url_reputation_hit             20   a body URL appears in >=1 OTX pulse
newly_registered_domain        25   sender domain registered <=30 days ago
recently_registered_domain     12   sender domain registered 31..90 days ago
benign_domain_whitelisted     -20   provider lists the sender domain as whitelisted
```

**Ordering change.** `collect_intelligence` now runs before scoring, and
`evaluate_intelligence_signals` contributes after it. Previously intelligence ran
after `build_score_result` and could not affect the verdict. Offline signals
still evaluate first, in their own fixed order.

**A failed lookup still contributes nothing.** The signal reads a collected
entry; if the lookup failed the entry is absent, the signal does not fire, and
the failure is recorded in `intelligence.missing`. A provider outage lowers
detection breadth, never the ability to analyse.

**SSRF boundary preserved.** RDAP hosts come only from the IANA bootstrap file
(`data.iana.org`), never from message content; resolution is validated and the
connection is pinned to the validated address, exactly like OTX. Redirects are
refused. `PHISHGUARD_RDAP_ENABLED=false` keeps the deployment fully offline.
No URL from a message is ever fetched.

**Two defects fixed while wiring this.** `_lookup` consulted its cache before
checking whether a key was configured, so cached provider data survived key
removal; the key check now runs first. `_build_request` rejected an empty API key
as invalid, which made every keyless RDAP request fail.

**Cost.** Intel requests are paced at 1/second. A message with two link domains,
one URL and two RDAP lookups adds roughly 8-10 seconds to analysis, visible on
upload. Lookups are capped (5 per OTX operation, 3 RDAP registrations) and
cached for 24 hours.

**Boundary.** No redirect chain is followed, no page is fetched, no sandbox is
involved. VirusTotal/URLhaus were evaluated and rejected: another key, lower rate
limits, and overlapping coverage. Tier 3 (ML scoring) is out of scope.

### 16.1 Reason wording

Every reason code stored with an investigation has one plain-language explanation
in `app/services/analysis/reasons.py`. The report endpoint returns that wording as
`reason_label` (a scannable category) and `reason_text` (one sentence saying what
happened and whether the verdict is affected), so the web report, the PDF and
future clients read the same words. Raw codes stay in the response and in storage
for audit; the PDF prints them in their own column.

Two rules the wording follows:

* a per-indicator failure is never described as a provider outage — "The provider
  returned an error for this specific indicator" is correct where "provider
  unavailable" was not;
* missing evidence never reads as a clean result.

Signals keep a fixed English title per id in the report UI, so a user sees
"Sender domain registered in the last 30 days" rather than `newly_registered_domain`.

## 16.2 Dated change record — 2026-12-04: Tier 2 remainder and bounded DNS

**Tier 2 disposition (owner decision).** Of the three Tier 2 items, domain age
(RDAP) and URL reputation (OTX URL indicator) shipped in the online-evidence
record above. The third — trusted auth-results ingestion — stays deferred by
owner decision: PHISHGUARD has no delivery path that makes an
`Authentication-Results` header trustworthy. An analyst uploads a raw `.eml`, so
every such header in it is attacker-controlled; trusting an allow-listed
`authserv-id` name alone would still be forgeable. Lifting the deferral needs a
signed relay header (HMAC from the operator's mail server) or an IMAP ingestion
path, and that delivery decision has not been made. Until then
`auth_results_unverifiable` stays unevaluated and `auth:spf_dkim_dmarc` stays
listed as missing evidence, and no SPF/DKIM/DMARC pass-or-fail claim is ever
scored from message content.

**F-07 closed: bounded DNS.** `intel._validate_dns` called `socket.getaddrinfo`
inline, and a hung nameserver could hold the request open past every other
deadline. Resolution now runs on a two-thread pool and the caller waits at most
`PHISHGUARD_INTEL_TIMEOUT_SECONDS`; a late answer is discarded, never used, and
`provider_timeout` is recorded. The underlying call cannot be cancelled from
Python, so the stall is bounded for the request, not eliminated for the thread.
Covered by a regression test that fails on the unbounded path.


## 17. Mailbox ingestion and trusted authentication evidence

**Decision.** PHISHGUARD can pull messages directly from an operator-configured
IMAPS mailbox. This is the only way an `Authentication-Results` header can ever
influence the deterministic score.

**Why uploads can never be trusted.** The browser upload path accepts a file the
analyst chooses. Every header in that file was written by whoever produced it, so
`Authentication-Results: ...; dmarc=pass` is a claim, not a result. The upload
path therefore keeps emitting `auth_results_unverifiable` with `evaluated=False`
and weight 0, and the report keeps saying "Authentication could not be checked".

**What mail the feature reads.** `app/services/mailbox/client.py` opens
`IMAP4_SSL` with `ssl.create_default_context()` (certificate and hostname
verification, no override), selects the configured folder read-only, searches by
UID above the stored cursor, checks `RFC822.SIZE` before downloading, and fetches
with `BODY.PEEK[]` so reading never sets `\Seen`. Port 143 is refused by the
settings validator; there is no STARTTLS downgrade path.
`PHISHGUARD_MAILBOX_AUTH_MODE=oauth2` sends an XOAUTH2 SASL payload built from an
operator-supplied access token. PHISHGUARD does not obtain or refresh tokens, and
a normal Gmail password does not authenticate.

**How far it has read.** `mailbox_cursor` stores one row per folder: the server's
`UIDVALIDITY` and the last UID handled successfully. A UIDVALIDITY change means
every previous UID is meaningless, so the cursor resets to 0 and the folder is
re-scanned; that is safe because a message whose SHA-256 digest is already stored
is skipped, never duplicated.

**Cursor safety.** The cursor advances per message *after* ingestion succeeds. A
transient failure (connection, fetch, storage, database) stops the cycle with the
cursor untouched, so the same UID is retried next interval. A permanent failure
(oversized message, payload rejection) is written to `audit_events` as
`mailbox_message_skipped` and only then passed over, so no message disappears
silently.

**Trust evaluation (`app/services/mailbox/trusted.py`).** A result is verified
only when **all** of these hold:

```text
1. the evidence row's source is 'mailbox', not 'upload';
2. the message was read through the authenticated IMAPS session;
3. only the topmost Authentication-Results header is considered;
4. its authserv-id exactly matches a configured value
   (case-insensitive, one optional trailing dot, no wildcard or suffix match);
5. the authserv-id belongs to a provider listed in
   VALIDATED_TRUST_BOUNDARY_PROVIDERS - currently mx.google.com only;
6. the header parses, and at least one of SPF, DKIM, DMARC has an unambiguous
   RFC 8601 result.
```

**Position is necessary, not sufficient.** Header order plus a matching
authserv-id only proves anything while the provider actually protects that
boundary: it must prepend its own result and not let a sender-supplied header
survive above it. That property is invisible in the message. It is therefore
asserted per provider in code, and adding a provider is a security decision that
needs evidence, not a configuration change. A configured but unvalidated
authserv-id keeps its evidence unverified (`auth_provider_unvalidated`).

**Conservative result handling.** Only an explicit `fail` is scored. `softfail`,
`neutral`, `none`, `temperror` and `permerror` are not failures; an absent method
is not a failure; contradictory results for one method (a DKIM pass and a DKIM
fail together) drop that method instead of charging it; an unrecognised result
token makes the whole header unusable. A lower-priority header is never used as a
fallback when the topmost one is rejected.

**Scoring.** Verified results replace `auth_results_unverifiable`:

```text
dmarc_fail             +25   high
spf_fail                +5   medium
dkim_fail               +5   medium
auth_results_verified    0   marker only, evaluated
------------------------------------------
combined ceiling        30   (25+5+5 would be 35)
```

A passing result is neutral, never a bonus: the only signal it produces is the
zero-weight marker, so a report can say "authentication was checked" without
pretending a pass proves legitimacy. The ceiling exists because SPF, DKIM and
DMARC failures are correlated observations of one delivery, not three independent
findings.

**Forwarded mail.** A trusted pass describes the delivery *into the configured
mailbox*. A forwarding hop can add its own results, so a pass is evidence about
the last hop, not proof that the original sender is legitimate. Failures stay
meaningful; passes stay neutral.

**Cost and failure mode.** Polling is one cycle at a time, bounded per cycle by
`PHISHGUARD_MAILBOX_MAX_PER_POLL`. A failed connection logs and retries next
interval and never crashes the application. Ingestion is the same
`ingest_message` sequence as an upload, so evidence storage, parsing, analysis,
PDF export and deletion behave identically for both sources.

**API and UI.** `GET /api/v1/emails` returns a paginated, metadata-only list
(id, subject, sender, recipients, received time, source, status, score, band and
authentication status). The web UI adds a "Stored investigations" panel that
lazily requests that list when expanded and loads the selected report. The
application is single-user and local: there is no per-tenant filter, and the
local request guard is the access control.

## 18. Dated change record — 2026-12-09: collection separated from detection

**Decision.** Polling a mailbox no longer investigates every message on arrival.
It stores and parses; scoring, threat-intel lookup and the AI narrative run only
when the operator asks for them, via a new endpoint.

**Why.** The poller ran `run_investigation()` on every message that arrived. An
unattended mailbox therefore paid one OTX/RDAP round-trip set (seconds, paced)
and one LLM narrative call per newsletter, receipt and notification, for messages
nobody would ever review. Detection is a decision the operator should make about
a specific message; collecting it silently is not the same act.

**What changed.**

```text
ingest_message(..., investigate: bool = True)   new keyword, default keeps uploads unchanged
MailboxPoller                                   passes investigate=False
POST /api/v1/emails/{id}/analyze  -> 202         runs the investigation, or returns the existing result
GET  /api/v1/emails?source=upload|mailbox        source filter so the two panels cannot cross-show
GET  /api/v1/emails  _auth_status               reads parsed headers, not the analysis row
```

An upload still investigates immediately: submitting the file *is* the
operator's request. Only the mailbox path defers it.

**Repeatability.** The analyze endpoint returns an existing result unchanged
rather than scoring again. Re-running would repeat the external intelligence and
narrative calls (measured at 71s on a re-run) and overwrite a stored narrative
with an identical one. A second call on an already-analysed message returns in
about 0.03s.

**Authentication status moved off the analysis row.** `_auth_status` previously
read `analysis_result.auth_status`. With detection deferred, a freshly collected
mailbox message has no analysis row, so every un-investigated message would have
claimed "unverified" even when the receiving provider wrote a valid verdict.
`_auth_status` now calls `evaluate_trusted_auth` on the parsed headers. The
verified/unverified meaning is unchanged: verified still requires source
`mailbox` plus a validated provider (§17); everything else stays unverified so
the UI never implies a check it did not perform.

**Boundary.** This changes *when* the score exists, not *what* it means. The
deterministic engine, its weights and the trust boundary in §17 are untouched.
Scores appear only after investigation; an un-investigated row renders "Not
investigated", never a fabricated number.

**Side effect.** Mailbox rows ingested before this change keep the scores the old
pipeline gave them. Clearing `analysis_results` to force a consistent state would
be destructive and was not done.

**Tests.** Integration tests pin: a collected message has `score: null` *and*
`auth_status: "verified"`; the report endpoint returns 409 before investigation;
analyze produces exactly one result and is idempotent.

## 19. Dated change record — 2026-12-09: report caveats derived from signals

**Decision.** The authentication caveat and the domain-age caveat in the web
report and the PDF now derive from the report's own signals instead of being
static text.

**Why.** The metadata note always warned that SPF/DKIM/DMARC "outcomes are not
evaluated by this application", even on a verified Gmail delivery whose signal
row said `auth_results_verified` or `dmarc_fail`. The PDF had the same defect and
printed "Authentication outcome: Not verified" directly beneath a signal that
said `DMARC=fail`. A report that contradicts itself is worse than one that is
silent: it teaches the reader to distrust every note.

**What changed.** Both renderers check the analysis signals for an evaluated
member of `auth_results_verified | dmarc_fail | spf_fail | dkim_fail`. When any is
present the caveat is omitted and the PDF prints "Verified against the receiving
server's record"; otherwise the caveat is shown and the PDF prints "Not checked".
The web and PDF wording now match, because they read the same signal set.

**Also fixed: a stale capability claim.** The Sender card and the PDF said "No
WHOIS, DNS, domain-age or geolocation check is implemented." Domain age IS
implemented: RDAP registration age drives `newly_registered_domain` (25) and
`recently_registered_domain` (12) since §16. Both notes now read "Domain
registration age is checked through RDAP. WHOIS registrant details, DNS records
and geolocation are not."

**Boundary.** This is presentation only. No signal, weight or score changes. The
reports now claim exactly what the signals support and nothing more.

## 20. Dated change record — 2026-12-10: signal categories

**Decision.** Each signal carries a human-facing category derived from its id
via one lookup table, and the Detection Findings card can filter on it.

**Why.** The card could not group findings, and the analyst could not tell an
authentication problem from a link problem without reading every reason string.
The footer note had to say category and timestamp were not returned, which was
itself a data gap rather than a property to preserve.

**What changed.**

```text
app/services/analysis/signals.py  SIGNAL_CATEGORY (28 ids, one place to review)
Signal.category                   computed property, SIGNAL_CATEGORY.get(id, "other")
Signal.as_dict()                  adds "category"
SignalSchema.category             str | None = None, no migration
```

Category is a function of the id, not a constructor argument: the id already
uniquely identifies the rule, and a second argument that must stay in sync with
it across 28 construction sites is a future bug. An unfiled id falls back to
`other` instead of raising; an invariant test fails in review when a new
`SIGNAL_WEIGHTS` id has no category filed.

**No migration.** Signals live in JSONB and the schema has no
`extra="forbid"`, so a stored row with the five original keys deserializes to
`category: null`; the endpoint returns 200 and the UI shows those rows under
"All". Rows re-acquire categories the next time the message is analysed.

**Per-signal timestamps are deliberately rejected.** All signals are computed
in one evaluation pass, so 28 timestamps would be copies of one instant, and
storing them would make the JSONB differ on every re-run of identical input,
breaking the documented reproducibility of the score. The footer note now says
all findings were recorded at the analysis time shown above; if a rule ever
gains its own evaluation time, that is a schema change with its own spec.

**Frontend.** `Signal` gains `category?: string | null`. The card renders one
chip per category present (max 8, `other` last) plus "All"; "All" is the
default, so the default view is unchanged. The finding id line shows
`<id> · <category>`.

**Boundary.** Presentation and schema additive only: no weight, score, verdict
or trust-boundary change.

## 21. Dated change record — 2026-12-14: URL reputation keyed and shown

**Context.** §16 says URL reputation shipped. Two defects made it useless in the
report, and the previous handoff recorded the wrong cause ("URLs never checked").

**What was actually wrong.**

1. `collect_intelligence` stored URL results under the percent-encoded indicator
   (`https%3A%2F%2F…`), because `_normalize_url` exists to build a request path.
   The frontend cannot rebuild that encoding, so a stored result could never be
   matched to the link it described.
2. The URL table read only `intelligence.domains[host]`. A URL-level pulse hit
   was fetched, stored and scored (`url_reputation_hit`, 20) and still never
   displayed.
3. "No matching record" ran into the explanation on one line, so a missing
   result read like a finding.

**What changed.**

```text
app/services/analysis/intel.py   result.urls keyed by the plain URL, fragment
                                 stripped; encoded form kept only for the
                                 request path (unquote imported)
app/services/analysis/signals.py unchanged — url_reputation_signal already read
                                 the bucket and already fired
frontend ReportSections.tsx      URL table checks intelligence.urls[url] first,
                                 then falls back to intelligence.domains[host]
                                 two-line empty state (title + detail)
frontend ReportSections.tsx      Threat Intelligence gains a URL indicators
                                 table; a 0 or null value carries its own
                                 caveat line instead of reading as a measurement
global.css                       .intel-empty becomes a flex column with
                                 .intel-empty-title and .intel-empty-detail
```

**Why key by the plain URL.** The bucket is data, and the consumer is a browser
that holds the link text. Encoding is a property of one provider's URL path, so
it belongs in the request, not in the stored key. The fragment is stripped
because it is never sent to a server and would split one link into two keys.

**Boundary.** Unchanged and non-negotiable: no URL is fetched, resolved or
visited. Only the link text goes to `otx.alienvault.com` as an indicator.
`test_collect_intelligence_never_fetches_email_urls` still pins that every
connection goes to the OTX host or the RDAP bootstrap host, and every request
path starts with `/api/v1/indicators/` or is `/rdap/dns.json`. Redirect chains,
page content and live behaviour stay unknown by design — a product boundary,
not a backlog item.

**Tests.** `backend/tests/test_intel.py`: results are keyed by the plain URL; URL
lookups are bounded per message. `ReportSections.test.tsx`: a URL-level hit is
shown next to its link, and the no-record state is asserted as two lines.

## 22. Dated change record — 2026-12-14: sender DNS checks

**Gap.** The Sender card said WHOIS registrant details, DNS records and
geolocation are not checked. Domain age was already covered by RDAP (§16), so DNS
was the one remaining true claim. This record closes the DNS part and keeps WHOIS
and geolocation out deliberately.

**What is checked.** Two read-only questions about the domain in the From
address, and nothing else:

```text
mail exchanger   DNS MX                  -> dns{<sender domain>: {exists, mail_exchangers}}
reverse record   PTR of the primary MX   -> the same entry, reverse_names
```

**Why DNS-over-HTTPS and not dnspython.** `socket.getaddrinfo` only asks for
address records, so the standard library cannot ask the MX question at all. The
options were a new dependency (dnspython), a hand-written DNS packet parser, or
the resolver's JSON interface. The JSON interface wins: no new dependency
(rule 7), no second socket or packet parser to review, and it reuses the pinned,
capped, redirect-refusing client that already carries OTX and RDAP. The cost is
one fixed host, `cloudflare-dns.com`; `PHISHGUARD_DNS_CHECKS_ENABLED=false`
removes it, and the sender domain is the only value sent to it.

**Rejected.** WHOIS needs a parser dependency and its servers rate-limit hard.
Geolocation needs a data file or another API. Neither changes a verdict today, so
both wait for a consumer.

**No score change, on purpose.** No signal reads the new bucket yet. A send-only
domain legitimately publishes no MX (marketing senders use an ESP subdomain), so a
weight needs its own false-positive review with the owner. The entry is evidence
the analyst reads in the Sender card, exactly like the domain reputation row.

**Gaps stay gaps.** `mail_exchangers` and `reverse_names` are `null` when the
answer was not determined and `[]` when the resolver answered with no record. The
card prints "Not determined" for the first and "No ... record — not a verdict" for
the second. NXDOMAIN is an answer (`exists: false`), because "this domain does not
exist" is a fact about the claim, not a failed lookup. Any other resolver failure
is recorded in `intelligence.missing` with `dns_query_failed`.

**Limit stated in the report.** The real sending host is unknown: `Received`
headers are sender-controlled claims. The reverse lookup therefore asks about the
primary mail host, and the card labels the row that way. A PTR record proves the
address has a name, nothing more.

**Tests.** `backend/tests/test_intel.py`: MX plus reverse name, no-MX skip,
NXDOMAIN, no-PTR, resolver failure recorded as missing, the disabled flag, and the
guard test now pins the resolver host and the only DNS path ever asked.
`ReportSections.test.tsx`: a gap and a "no record" answer read differently.

## 23. Dated change record — 2026-12-14: WHOIS data and mail host location

**Decision.** Close the last two names on the Sender card's "not checked" list,
but not by opening a port-43 WHOIS client. Registration data is read through
RDAP, the registry's own HTTPS service and the official WHOIS replacement, and
one keyless HTTPS geolocation lookup describes the primary mail host.

**What was already there.** §16 shipped RDAP for registration age only:
`{registered_at, age_days, registrar}`. The rest of the WHOIS record was in the
same response and was thrown away.

**What is read now.**

```text
RDAP domain object   registrant (fn/org), expiration date, status[],
                     nameservers[].ldhName  -> registrations{<domain>}
GEOLOCATION          country, city, ASN, network of the primary mail host
                     -> geo{<sender domain>}
DNS                  primary_address of the mail host -> dns{<sender domain>}
```

**Rejected: port-43 WHOIS.** It is plaintext TCP with no TLS and no pinned,
certificate-verified connection, so any hop can rewrite the registrant. Section 5
of SECURITY.md makes HTTPS plus pinning the price of an outbound request, and a
registrant name is exactly the field an attacker would want to forge. It would
also need a per-registry text parser. RDAP returns the same registry data over
HTTPS from a host the IANA bootstrap names, as structured JSON.

**Rejected: a geolocation database.** MaxMind needs an account, a licence key and
a data file that must be refreshed: a dependency, a download and a staleness
problem for one display row. A keyless HTTPS lookup costs one request and no
state. The provider is fixed (`openipdata.org`) and the only value sent is the
mail host address that DNS already returned.

**What is stored, and what is not.** Country, city and network only. Latitude,
longitude and postal code are dropped: they describe a shared server, not a
person, and storing them invites a claim the data cannot support. `registrant` is
usually absent because gTLDs redact it; the card says "Not published by the
registry", which is a fact about the registry, not a failed lookup.

**Boundary.** Still read-only, still no URL fetched, still one connection per
hostname from a fixed list. Three switches now trim the surface independently:
`PHISHGUARD_RDAP_ENABLED`, `PHISHGUARD_DNS_CHECKS_ENABLED`,
`PHISHGUARD_GEO_ENABLED`. Geolocation needs the DNS result, so it does nothing
when DNS checks are off.

**No score change.** Nothing reads `geo` and no weight changed. A mail host in a
hosting range is weak evidence about a message, and a country is weaker still.

**Tests.** `test_intel.py`: RDAP registrant, expiry, status and nameservers; geo
parse; private-address refusal without a request; a reply about another address
discarded; geo recorded in the collection; a failed geo lookup recorded as
missing. `ReportSections.test.tsx`: the registrable-domain key is found from a
subdomain sender, and a redacted registrant reads as redaction.

## 24. Dated change record — 2026-12-15: the product scope is local-only

**Decision.** PHISHGUARD is a local, single-user tool. The supported deployment
is one operator on one machine: uvicorn on `127.0.0.1`, the built frontend on the
same host, and PostgreSQL as a local service. Hosting is not planned.

**Why this needs a record.** Several sections read as if a hosted production
system were the target. §8 says the production topology is deliberately
undecided, §10 lists production hosting as out of scope "for the first release",
and DEVELOPMENT §12 is titled "Production configuration and deployment
readiness". A reader could conclude that hosting is the next milestone. It is
not: the owner's decision is that the local model is the product, not a first
step toward a hosted one.

**How to read the older sections now.** Read "production" in §8, §10 and
DEVELOPMENT §12 as "a build or a local run", not as a hosting plan. The local
stack is the delivered topology, and the container step in the roadmap means the
local PostgreSQL service, not an application image.

**What does not change.** The controls that keep a local install safe stay
exactly as they are, and none of them is a hosting feature:

- the loopback Host and Origin guard (§14), which stops DNS-rebinding and
  cross-origin state changes against a local API with no login;
- HTTPS plus certificate pinning on every outbound request (SECURITY §5), which
  protects the operator's machine from a hostile network;
- the frontend build requiring a validated HTTPS `VITE_API_BASE_URL`, which is a
  build constraint, not a deployment plan;
- no login, no tenant model, no bearer token (SECURITY §1).

**Consequences.** No application container image is shipped;
`docker-compose.yml` provides only the local PostgreSQL service. No TLS
termination, HSTS, reverse proxy or multi-user support is planned. A hosted
deployment would be a new decision: it would need authentication, per-user
isolation, TLS at the edge, and a review of every control above.

**Tests.** None: documentation only.

## 25. Dated change record — 2026-12-15: human analyst verdict

**Gap.** The report said honestly "This is automated analysis, not a human
analyst conclusion", and stopped there. That left no place to record the one
question an analyst actually answers: is this phishing? Without that, a
reviewed message and an unreviewed one looked the same.

**Decision.** Add one human field, `analyst_verdict`, with three values:
`malicious`, `safe`, `needs_review`. It is set by a person through
`PUT /api/v1/emails/{id}/verdict`, stored on `email_evidence`, and shown as
"Analyst verdict" beside the automated risk score in the web report, in the
PDF (first page and section 9), and in the report API response. `null` clears
it. An unknown value is refused with 422; a deleted or unknown evidence id is
404.

**Why on `email_evidence`, not `analysis_results`.** A re-analysis replaces the
analysis row. A human decision must survive that and belongs to the evidence
itself. The report endpoint and the PDF snapshot read the column; nothing in
`analysis/` reads it.

**Never an input to the score.** The deterministic engine still hashes and
scores the same bytes the same way. `analysis_results` is not touched by the
verdict endpoint, and the agent narrative does not receive the verdict, so
neither the score nor the AI text can change through human input.
`test_setting_a_verdict_leaves_the_deterministic_result_unchanged` pins score,
band, signals, intelligence and engine version before and after set, change and
clear.

**Audit.** Each set or clear writes one `analyst_verdict_set` event in
`audit_events`, linked to the evidence row, with `detail = {"verdict": value}`
and `actor = "operator"`. Message content is never copied into the trail.

**Wording.** With no verdict the old note stays: automated analysis, not a
human conclusion. With a verdict, the web report and PDF say the score and
findings are automated while the verdict is a recorded human decision that does
not change the score. "Not set" is its own state and never reads as "safe".

**Migration.** `0004_analyst_verdict` adds the two nullable columns and two
check constraints (allowed values; verdict and timestamp set together).

**Boundary kept.** Gap 8 (AI narrative) is unchanged: the narrative stays
fenced behind `narrative_status` and still cannot move the score.

**Tests.** `backend/tests/integration/test_analyst_verdict.py` (score unchanged,
audit events, refused value, unknown id), `test_report_export.py` (snapshot
fields, PDF label and note), `test_models.py` (columns, constraints),
`ReportSections.test.tsx` (label and note), `FullReportPage.test.tsx` (control,
PUT call, clear, error).
