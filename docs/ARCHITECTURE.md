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
hostname from a fixed list. Environment flags trim the surface independently:
`PHISHGUARD_RDAP_ENABLED`, `PHISHGUARD_DNS_CHECKS_ENABLED`,
`PHISHGUARD_GEO_ENABLED`. Geolocation needs the DNS result, so it does nothing
when DNS checks are off. The Settings page does not control these flags.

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

## 26. Dated change record — 2026-12-15: attachment digest reputation

**Gap.** Attachment digests were already hashed and already sent to OTX, and the
report already printed the returned record. Nothing turned a match into a
finding, so "this exact file was seen in attacks" stayed buried in a table while
the score ignored it. The caveat line — "metadata inspection and digest lookup
are not malware scanning" — was true but carried no evidence when the digest had
in fact been reported.

**Decision.** Add one evidence-backed signal, `attachment_hash_reputation_hit`.
It fires only when a stored attachment digest has `pulse_count > 0` in the OTX
hash bucket. Weight 20, severity high, category `attachment`, `evaluated: true`.

**What it does not claim.** A pulse match means the provider has the exact digest
in community threat reports. It is not a malware verdict, it does not establish
that this message carried the reported file, and a digest no provider has seen
proves nothing. The reason text says so, and the report keeps the "not malware
scanning" note.

**Zero is neutral.** `pulse_count == 0`, a missing entry (failed lookup) and an
attachment with no digest (decoding failed) award nothing and emit no signal.
There is no "known-benign" branch: OTX has no benign file verdict, so inventing
one would repeat the mistake gap 5 fixed for URLs and domains.

**Rule 1 stays intact.** Only the digest parsing already computed is looked up.
The attachment is never opened, decoded, rendered, extracted, executed or
uploaded; no new host is contacted and no request carries the file. A
password-protected archive yields no digest, so it cannot be covered here — that
limit stays and is shown in the report.

**Determinism.** One signal per message. Matching attachments are sorted by
digest, so the reported file does not depend on row read order; extra matches are
counted in the reason instead of stacking points.

**Plumbing.** `evaluate_intelligence_signals()` gained an optional
`attachments` argument, and `analyse_and_persist` passes the attachment
snapshots. Omitting it is silent — the signal simply never fires — so
`tests/integration/test_analysis.py::test_attachment_digest_hit_reaches_the_score`
covers the join, not just the function.

**Report.** Web: the Attachment Analysis "Related findings" list gains the new
id, and `attachment_risky_extension`, which had the same defect gap 6 fixed for
URLs and the sender (a fired 18-point signal while the section said no
attachment signals were returned).

**Defect found while testing the PDF.** The findings table rendered "Not
available" and "0 signal(s) were evaluated" for every report, including reports
analysed before this change. `ExportSignal` declares `extra="forbid"` and did not
declare `category`, which every stored signal has carried since the category
change; `_signals()` swallows a validation error, so every signal was dropped and
the PDF silently lost its whole findings table. `category` is now declared as an
optional field (old snapshots still parse) and
`test_a_stored_signal_with_a_category_survives_the_snapshot` pins it. The same
class of omission affected `ExportReputation`, which did not declare
`validation` or `false_positive`; both are declared now and
`test_vt_consensus_and_otx_extra_fields_survive_the_snapshot` covers them.

**Tests.** `test_intelligence_signals.py` (positive, zero, absent, missing
digest, order independence, case-insensitive digest), `test_score.py` weight
table, `test_analysis.py` plumbing, `ReportSections.test.tsx` related findings.

## 27. Dated change record — 2026-12-15: VirusTotal digest reputation

**Decision.** §15 rejected VirusTotal as a second provider: another key, lower
rate limits, overlapping coverage. That record stands for its time and is not
edited. This record reverses one narrow part of it, for one data type.

**Why the earlier rejection no longer outweighs the cost.** OTX answers "is this
digest in a community pulse". It cannot answer "how many independent engines
flagged this file". Multi-engine consensus is much stronger evidence for a
*known* sample, and it brings two fields OTX does not: the first submission date
and the submission count. A first submission after the message arrived is a real
signal about a fresh, targeted drop. A keyed provider with the same shape as OTX
is a small change; a daemon, a signature database and an unpacker are not.

**What stays rejected.** Uploading an attachment to any scanner. Rule 1 says
untrusted input never executes and no attachment is opened, rendered or sent.
PHISHGUARD sends a SHA-256 digest that parsing already computed, and nothing
else. There is no code path to `files/upload`, and `test_intel.py` asserts the
absence. ClamAV was evaluated and rejected in the same pass: it would add a
second service, a 200 MB signature database with its own update channel, and the
largest hostile-input parser in the project (archive unpackers), for one weak
additional signal on files nobody has reported. A local ML or LLM scanner was
rejected because it cannot be measured without a labelled corpus and cannot
explain a number a reviewer can re-check.

**Provider shape.** `lookup_vt_hash()` uses the existing pinned, validated,
redirect-refusing transport. It is parameterized on host, auth header, pacing and
response extractor, so there is still exactly one transport implementation. The
entry is stored in its own bucket, `intelligence.vt_hashes`, so an OTX pulse and
an engine count can never be mistaken for each other.

**Rate limits are a product decision, not an implementation detail.** The public
tier allows four requests per minute. A lookup therefore costs up to 15 seconds,
so the feature is capped at two digests per message, paced by its own clock
(separate from the OTX pacer), and cached for the shared 24 hours. A message that
needs more records a `lookup_limit_reached` entry rather than stalling analysis.

**Absence is an answer.** A 404 is stored as `found: false` and cached; it is not
an error and it is not a verdict. Zero flagged engines, a missing record and a
provider failure all award nothing. Only an explicit count at or above the
threshold scores.

**Threshold.** Five engines. Counts of one to three are routinely adware and
packed-installer flags on legitimate files, and engine verdicts are correlated,
not independent.

**Scoring.** The existing `attachment_hash_reputation_hit` now reads both
providers: weight 20, high severity, category `attachment`, one signal per
message, deterministic digest sort. When VirusTotal matched, its count is named
first because it is the stronger evidence; the OTX pulse count is then added as
campaign context. A zero-detection result is close enough to "not in the corpus"
that it must never print as safe, and it does not.

**Boundary.** `PHISHGUARD_VT_ENABLED` defaults to false, because a digest lookup
tells a third party that this operator holds that exact file. Only
`www.virustotal.com` joins the outbound allow-list. The free-tier terms are
non-commercial and forbid re-serving provider data as a product, which fits a
local single-operator tool and does not fit a hosted one.

**Report.** The web report gains a "Digest consensus" table (counts, first
submission, submissions, suggested label) and the Attachment Analysis intelligence
cell now names both providers. The PDF carries the same stored data through the
snapshot. Neither report prints a verdict.

**Tests.** `test_intel.py` (digest-only request, 404 cached, missing key,
malformed counts, quota error, pacing, per-message cap, disabled switch silent,
guard test flipped), `test_intelligence_signals.py` (threshold, zero, absence,
combined providers, reason wording), `test_report_export.py` (both provider
shapes survive the snapshot), `ReportSections.test.tsx` (consensus table, both
providers in the attachment cell, no clean verdict wording).

## 28. Dated change record — 2026-12-17: a mailbox panel that names its failure

**Problem.** The mailbox page unmounted the whole "Mailbox inbox" card whenever
`connected` was false. The connection card above it said only "Not connected".
So three different situations rendered as one sentence:

- nothing was ever configured;
- a stored credential file was unreadable or malformed;
- the credential was fine but the last collection cycle failed.

The third case is the one that matters. A mailbox that had been collecting for
weeks and then started failing looked exactly like a mailbox that was never set
up: the panel disappeared, and the operator had no reason to chase.

**Decision.** Two changes, no new endpoint and no schema change.

1. `GET /api/v1/mailbox/status` gained `failure_reason` and `failure_detail`.
   The reason is a code from a closed set (`not_configured`,
   `credentials_unreadable`, `credentials_malformed`, `last_poll_failed`); the
   detail is a curated sentence from a fixed table. An unlisted code falls back
   to the generic sentence rather than printing an internal reason, so no IMAP
   server reply can reach the browser — the rule that already governed
   `ERROR_DETAILS` now governs this field too.
2. The inbox card stays mounted on the mailbox page in every state. Connected
   shows the list; anything else shows the sentence and, for a non-default
   reason, the code itself so a support question has an anchor.

**Where the poll failure comes from.** `MailboxPoller` keeps `last_failure` in
memory, set on a classified `MailboxError` (or `provider_error` for an
unexpected exception) and cleared by the next cycle that reaches the server. It
is not stored: it describes the running process, and a restart re-establishes
it on the first cycle. It is a reason code, never a server reply.

**What stays one state.** `connected` still means "a credential is stored and was
accepted", not "collection is healthy". A failing mailbox therefore stays
connected and keeps its Disconnect action — the fix is usually to reconnect, and
disconnecting must not require a broken panel to work. The amber status dot and
the reason line carry the distinction, so "connected" is never read as
"working".

**Deliberately not done.** No retry button on the failure line: the poller
already retries every 60 s, so a retry control would duplicate the scheduler and
imply a manual attempt is more likely to succeed. No error surfaced from the
status endpoint for a poll failure: the mailbox is still usable as stored
configuration, and a 5xx would make the connection card disappear — the exact
regression this record fixes.

**Tests.** `tests/integration/test_mailbox_api.py` (unconfigured is
`not_configured`, a malformed stored file is `credentials_malformed` with its
sentence), `MailboxConnection.test.tsx` (unusable credential, connected-but-
failing, recovery path stays reachable), `App.test.tsx` (inbox card stays on the
page and names the reason, an unconfigured mailbox reads as an empty state and
not as an error).

## 29. Dated change record — 2026-12-18: Unified Risk Assessment Engine (policy and table)

**Decision.** Add a second, AI-powered scoring engine beside the deterministic
engine. Both feed one combined risk assessment. The deterministic score stays
authoritative on its own and is never overwritten. This record defines the
policy and the AI findings table. It ships the table and the switch only: no
model call runs and no report field changes yet.

**Rule change, narrow and switched.** AGENTS.md says the AI narrative can never
change the verdict. This record allows AI evidence to change a *combined* risk
score, behind its own switch, `PHISHGUARD_AI_SCORING_ENABLED`, default **false**.
While the switch is false, the old rule holds unchanged and nothing reads the
table. The narrative boundary (§25) stays closed: the narrative still cannot
move the score.

**Why a table, not a model score.** A model that returns a free 0-100 number
cannot be re-checked by a reviewer. Instead the AI may select findings from
`app/services/analysis/ai_score.py` (`AI_FINDINGS`). Each finding has a stable
id, fixed points on the 0-100 risk scale, one plain sentence, and the list of
deterministic signal ids it overlaps. The total is capped at
`AI_FINDING_CAP = 25`. Unknown ids raise, duplicate ids count once, and the
points are never negative, so AI evidence can raise a score but never lower it.

**Findings table (policy version 1.0.0, AI engine version 0.1.0).**

```text
id                         points  overlaps (deterministic signals)
ai_credential_harvesting     15   url_credential_path, url_credential_scheme,
                                  html_form_count, anchor_text_brand_mismatch,
                                  display_name_brand_mismatch
ai_account_impersonation     10   display_name_brand_mismatch,
                                  lookalike_sender_domain, deceptive_domain_keyword
ai_payment_fraud             10   (none)
ai_urgency_pressure           8   (none)
ai_attachment_lure            8   attachment_risky_extension,
                                  attachment_type_mismatch, archive_attachment
ai_prompt_injection           8   (none)
---------------------------------------------------------------
table sum                    59   cap 25
```

The cap is lower than the table sum on purpose, so the cap binds. The points
are a starting policy, not a calibrated weight. Raising the cap or any point
needs a labelled-message run, recorded in a later change record.

**Combined score policy (defined now, wired later).**

```text
A = min(25, sum of selected AI finding points)    0-25
R = clamp_score(D + A)                            0-100, existing bands
```

`D` is the deterministic score, unchanged. At most 25 points of the 0-100 range
can come from AI, which is a smaller AI share than the earlier `0.6D + 0.4A`
sketch. That sketch assumed an AI score of 0-100 built from uncalibrated model
output; the table keeps the AI contribution bounded and explainable.

**Overrides (raise only).** Two overrides are defined, each raising the final
band to at least `high`:

- a confirmed threat-intelligence hit (`url_reputation_hit` or
  `attachment_hash_reputation_hit`) in the deterministic signals;
- `ai_credential_harvesting` selected with at least one other high-severity
  deterministic signal present.

No override may lower a band, and no override may use missing data. Each one
needs its own test when wired.

**Missing AI never lowers the score.** If the switch is off, the provider
fails, or the output fails the strict schema check, `R = D` and the coverage
field records `deterministic_only` with a reason such as `ai_disabled`,
`ai_unavailable` or `ai_schema_invalid`. Missing AI is never read as zero risk
on an AI scale and never as a clean result.

**Duplicate evidence.** Each AI finding lists `covers`. For each evaluated
deterministic signal id in `covers`, the aggregator halves the finding's
remaining points (rounded up, minimum 1 point). The finding is never zeroed:
the deterministic side keeps the full weight of the shared signal, and the AI
side keeps only its still-unique part. The stored entry records `base_points`,
`points`, `deducted_points` and `shared_signals`. "Severity of findings" is
already in the points, so it is not added again.

**Security boundary.** The AI engine reads only bounded evidence already
collected. It never reads `analyst_verdict` (§25). Email text stays data, never
instructions. Its output is untrusted and must pass a strict schema
(`extra="forbid"`) before any id reaches `score_ai_findings()`. A finding may
never be shown as "safe". The provider settings are the same NVIDIA NIM
settings as the agent, but the switch is separate so enabling the narrative
never enables scoring.

**Audit fields to add when wired.** `R`, `A`, `ai_status` and reason, the
selected AI finding ids, `policy_version`, `ai_engine_version`, `model`, the
override that fired, and the deterministic `score` and band unchanged. New
snapshot fields must be declared in `snapshot.py` and the API schema, because
the report loaders use `extra="forbid"` and drop undeclared entries silently.
The analyst verdict stays separate and is never an input.

**What changed now.** `backend/app/services/analysis/ai_score.py` (table, cap,
`score_ai_findings()`), `PHISHGUARD_AI_SCORING_ENABLED` in `config.py`
(default false, needs `agent_api_key` when enabled), `.env.example` entry.
No signal, score, report or API response changes.

**Tests.** `backend/tests/test_ai_score.py`: every finding is positive and has
text, every overlap key names a real signal, the cap binds, duplicates count
once, unknown ids raise, order is stable, the switch defaults to false, and
enabling it without a provider key is refused.

## 30. Dated change record — 2026-12-18: AI scoring engine wired (policy 2.1.0)

**Decision.** Implement the Unified Risk Assessment Engine end to end behind
`PHISHGUARD_AI_SCORING_ENABLED` (default false). The deterministic score and
band stay stored and shown as they were. A combined score and band are added
beside them, together with the bounded AI findings. Sections 29 defined the
policy and the first six-finding table; this record extends the table to the
owner's full coverage list and wires the engine.

**Coverage table (policy 2.1.0, AI engine 1.0.0).** `AI_FINDINGS` in
`backend/app/services/analysis/ai_score.py` now holds 64 findings in eight
categories, one entry per detection row from the owner's coverage list:

```text
social_engineering   8 findings   urgency, fear, authority, trust, emotion,
                                  scarcity, coercion, secrecy requests
intent               8 findings   credential, financial, personal data, payment
                                  redirection, account takeover, MFA, exfiltration,
                                  malware delivery
impersonation        8 findings   brand, executive, employee, government, bank,
                                  service provider, support, identity inconsistency
bec                  8 findings   invoice, bank change, wire, CEO, vendor,
                                  payroll, gift card, confidentiality
language             8 findings   suspicious language, grammar, translation,
                                  semantic deception, misleading instructions,
                                  style, contradictions, deceptive call to action
context              7 findings   unexpected request, hijacking, sender behaviour,
                                  unexpected attachment, unusual business request,
                                  reply manipulation, relationship mismatch
deceptive_content    8 findings   fake security, payment, delivery, verification,
                                  subscription, password reset, legal, misleading CTA
advanced             9 findings   multi-stage, multi-channel, quishing, callback,
                                  MFA fatigue, chain, pretexting, targeted,
                                  prompt injection
```

Points stay fixed (4-15) and the total stays capped at `AI_FINDING_CAP = 25`.
All points are positive. Each finding lists the deterministic signal ids it
overlaps (`covers`). Context findings have no mailbox history: the prompt tells
the model to select them only when the message itself shows the indicator.

**Combined score policy.**

```text
A = min(25, sum of counted AI finding points)    0-25
R = clamp_score(D + A)                            0-100, existing bands
```

Each evaluated deterministic signal id in a finding's `covers` list halves the
finding's remaining points (rounded up, minimum 1 point), so shared evidence
lowers the AI points without zeroing the finding. Policy 2.1.0 changed this
from the earlier all-or-nothing rule. Missing, disabled or failed AI leaves
`R = D` and sets coverage to `deterministic_only`. Two overrides can raise the
combined band to `high` only: a confirmed intelligence hit in evaluated
deterministic signals (`url_reputation_hit` or
`attachment_hash_reputation_hit`), and `ai_credential_harvesting` selected with
another evaluated high-severity deterministic signal. The intelligence override
uses no AI data, so it also applies when AI is missing.

**Engine.** `backend/app/services/analysis/ai_engine.py` sends bounded evidence
to the configured NVIDIA NIM model with no tool list (`use_tools=False` on the
shared pinned transport in `agent.py`). Evidence is the subject, sender fields,
bounded headers and body excerpt, links, attachment metadata, deterministic
signals, intelligence keys and missing-evidence records. It never includes
`analyst_verdict`, attachment bytes or the full raw message. The system prompt
marks all message data as untrusted and lists every allowed finding id. The
model returns one JSON object, `{"findings": [{"id", "reason"}]}`, and nothing
else. A strict Pydantic model with `extra="forbid"` checks it; unknown ids,
empty reasons, extra keys, more than 16 findings, a truncated answer or
non-JSON output mark the run `failed` with `ai_schema_invalid`. Provider errors
mark it `unavailable` with `ai_unavailable`. Neither case raises to the caller.

**Storage.** Migration `0006_ai_scoring` adds to `analysis_results` only:
`ai_status` (default `disabled`), `ai_reason`, `ai_score`, `ai_findings`,
`combined_score`, `combined_band`, `combined_override`, `ai_policy_version`,
`ai_engine_version`. Existing rows need no backfill: null combined fields read
as the deterministic score and band. No new table.

**Report.** `GET /api/v1/emails/{id}/report` adds `combined_score`,
`combined_band`, `combined_override`, `coverage`, `ai_status`, `ai_reason`,
`ai_score`, `ai_findings`, `ai_policy_version`, `ai_engine_version`. The list
endpoint adds optional `combined_score`, `combined_band`, `ai_status`. The web
report card, overview and final assessment show the combined score, the
deterministic score and band, the AI status and the selected AI findings with
their points, counted flag and reason. The PDF snapshot declares every new
field (`ExportAiFinding`, `ExportAnalysis`) so no entry is dropped silently, and
the PDF prints the combined score and one AI engine line.

**Boundary.** Disabled switch means no model call and no reading of the table.
Enabled means AI evidence can raise the combined score only, never lower it,
never change the stored deterministic score/band, never read the analyst
verdict and never print "safe". Existing provider settings are reused; the
switch is separate from `PHISHGUARD_AGENT_ENABLED` but needs `agent_api_key`.

**Tests.** `test_ai_score.py` (table invariants, all eight categories, cap,
dedupe, overrides, missing AI), `test_ai_engine.py` (no call when off, prompt
boundary, strict schema, truncation, provider failure, body excerpt),
`tests/integration/test_ai_scoring.py` (stored and reported values, provider
failure, invalid output, analyst verdict isolation), `test_models.py`,
`test_security_regression.py` (migration list), `ReportSections.test.tsx`
(combined score and AI findings shown together). A live end-to-end run against
the configured NVIDIA NIM endpoint was done with synthetic mail only.

## 31. Dated change record — 2026-12-21: AI scoring on by default and compulsory

**Decision.** `PHISHGUARD_AI_SCORING_ENABLED` now defaults to **true**, and the
AI scoring engine is compulsory when enabled. The deterministic engine and the
AI engine are both required: if either fails, the investigation fails and no
partial `analysis_results` row is stored.

**Why.** With a second scoring engine, a silent fallback to the deterministic
score would present an incomplete result as a finished investigation. A failed
AI call now returns HTTP 503 `{"detail": "Investigation failed."}` from
`POST /api/v1/emails/{id}/analyze`, the report stays 409 until a retry succeeds,
and the operator can retry without a stale row blocking it. The upload path
still stores the evidence when its automatic investigation fails, so evidence
is never lost; the report then reports 409.

**Boundary.** The switch remains only as an explicit opt-out for local
development and tests: with it false, AI is not called and the deterministic
result is stored with coverage `deterministic_only`. A missing
`PHISHGUARD_AGENT_API_KEY` no longer blocks startup; it makes every enabled
investigation fail at the analyze step instead, so no report is produced
without the AI engine. The deterministic engine is wrapped the same way: any
exception aborts the investigation before persistence.

**Report and storage.** No schema or migration change. New rows are always
`ai_status = available`; the stored `disabled`, `unavailable` and `failed`
states remain readable for older rows.

**Tests.** `test_ai_score.py` (default on, explicit opt-out),
`tests/integration/test_ai_scoring.py` (provider failure, invalid output,
missing key and deterministic failure all return 503 and store no row; a retry
after recovery succeeds; default settings use AI), and existing deterministic
integration helpers set `ai_scoring_enabled=False` explicitly.

## 32. Dated change record — 2026-12-21: switches removed and a pre-start guard

**Decision.** The Settings page keeps provider keys only. All on/off switches
are removed from the page, the API and the stored settings file; check flags
stay in the environment as `PHISHGUARD_*_ENABLED`. Free-tier limits are stated
in SECURITY §6.3 instead of being hidden behind switches.

**Why a guard.** A report that silently lacks OTX, VirusTotal, RDAP, DNS,
location or AI data looks finished but is not. `preflight.check_preflight()`
now runs at the start of `run_investigation()`, before any analysis row is
written. It sends one small probe to every enabled service. A missing key, a
rejected key, a rate limit, a timeout or an outage raises
`InvestigationBlockedError`; the API answers 503 with one plain sentence (for
example "The investigation did not start. OTX is rate limited. Try again
later."), and the report stays unavailable. Upload requests that hit the guard
return that same 503 after the message is stored; the operator can investigate
it again after the service recovers.

**Boundary.** Disabled flags are not probed. The probe uses fixed targets
(`example.com`, `93.184.216.34`) and no message content. AI is probed with one
completion request capped at one token. A failed investigation still stores no
partial result; the guard only moves the failure before the work starts.

**Tests.** `test_preflight.py` (disabled checks skipped, every block reason,
plain sentences, all enabled probes run), `test_agent.py` (AI probe shape),
`test_settings_api.py` (no switches, switch endpoint gone, key-only storage),
`test_ai_scoring.py` (missing AI key blocks before any row), frontend
`SettingsPage.test.tsx` and `test_safeApiMessage` guard sentences.

## 33. Dated change record — 2026-12-21: AI provider setup in Settings

**Decision.** The Settings page now configures the AI provider, like the Hermes
Agent custom endpoint flow. The fields are provider name, base URL, chat
completions type (`auto`, `openai`, `claude`), optional context tokens, an
optional API key behind a "Needs API keys" tick, and a default model picker.
The picker only renders available models after the backend checks the base URL,
type and key by calling `GET {base_url}/models`. Saving checks the chosen model
is in that list and sends one one-token completion before writing.

**Context tokens.** The model list is read for `context_length` (or
`context_window`, `max_context_length`, `max_input_tokens`, `max_model_len`). If
the context field is blank the detected value is stored; an explicit value
wins. A provider that gives no context value stores `null`.

**Wire shapes.** `openai` uses `/chat/completions` with `Authorization: Bearer`.
`claude` uses the native Anthropic Messages shape at `/messages` with
`x-api-key` and `anthropic-version`; the shared tool loop is translated to
`tool_use`/`tool_result` blocks and back to the internal choices shape.
`auto` chooses `claude` for an `anthropic.com` host and `openai` otherwise.
The same transport serves scoring, the narrative agent, the pre-start probe and
the model list.

**Storage and boundary.** The setup is stored in the same `0600`
`settings.json` as the OTX/VT keys (`runtime_settings.RuntimeSettings.ai`),
applied to `agent_base_url`, `agent_api_key`, `agent_model`, `agent_api_mode`,
`agent_context_tokens`, `agent_display_name`, `agent_needs_api_key` and
`agent_provider = custom`. The key is never returned, only masked. The base URL
must use HTTPS except HTTP on loopback; credentials, queries and fragments are
refused. Redirects stay refused. A custom endpoint may use private or loopback
addresses (local models) but link-local, multicast and unspecified addresses
are blocked; the default NVIDIA host keeps the strict public-only DNS rule.
The pre-start guard sentence for a missing AI setup now points to Settings.

**Tests.** `test_agent.py` (model list, context length, key rejection, Claude
Messages request shape, auto-detect), `test_settings_api.py` (probe, invalid
URL, rejected key, save/verify/mask/apply, unavailable model, keyless provider,
restart persistence), frontend `SettingsPage.test.tsx` (key field hidden until
ticked, model picker after probe, context hint, save payload, rejected key).
Live check on 2026-12-21: asAi `https://serveras.click/v1` returned 55 models,
`asai/gpt-6-sol` context 1 050 000, and the one-token probe passed.

## 34. Dated change record — 2026-12-22: multiple AI providers with fallback

**Decision.** The Settings page stores an ordered list of AI providers instead
of one. Position 1 is active; the rest are fallbacks. The operator can add,
edit, remove, move a provider up or down, or make one active at any time. The
list is capped at 10 providers. `settings.json` stores the list under
`ai_providers` as `RuntimeSettings.ai_providers`; an older single `ai` object
is read as the first provider on load, and a missing provider id is replaced
by a stable id derived from its URL and model. The active provider's fields are
still copied onto the `agent_*` scalar settings so scoring, the agent and the
pre-start guard read the same shape as before.

**Try and fallback order.** `_post_chat_completion` walks usable providers in
stored order. Each provider gets at most `MAX_PROVIDER_ATTEMPTS = 3` tries on
its own default model. Network errors, 5xx responses and 429 responses retry
up to that limit with the existing bounded backoff; a 429 `Retry-After` over
60 seconds is not retried. A rejected key (401/403) or an unusable response
moves to the next provider without retrying the same one. Only when every
provider is exhausted does the last failure reach the caller. Each provider
gets its own slice of the deadline, and the narrative and scoring deadlines
scale with the number of providers so a timeout on one provider leaves time
for the next. The model list retries the same way. The pre-start probe passes
when any provider answers, and the Settings page checks only the provider
being edited.

**Storage and API.** `GET /api/v1/settings` returns `ai_providers` (ordered,
keys masked). `PUT /api/v1/settings/ai` adds a provider or edits one by `id`,
keeping its position and saved key when the key field is blank;
`DELETE /api/v1/settings/ai/{id}` removes one; `PUT /api/v1/settings/ai/order`
stores a full permutation. Reordering the list writes the file and swaps the
active scalar fields. Deleting the last saved provider falls back to the
environment defaults from the process base settings. The probe endpoint
accepts an optional `provider_id` so an edit can test with that provider's
saved key. Nothing returns key text.

**Tests.** `test_agent.py` (3 tries per provider, fallback to the second
provider on its own model, exhaustion returns the last failure, 401 moves on,
probe fallback), `test_settings_api.py` (ordered list, reorder, make active,
delete, missing provider, edit keeps position and key, probe with saved
provider key, legacy `ai` migration), frontend `SettingsPage.test.tsx`
(provider list, make active, reorder, remove, edit without a new key).

## 35. Dated architecture change record — 2026-12-26: website phishing scanner

A second PHISHGUARD scanner accepts one website URL and runs the same two
engines as the email scanner. The locked phase plan is
`docs/SPECS/0002-website-scanner.md`.

**Scope.** Passive URL, host and provider checks always run. Option B, a
hardened page fetch, is behind `PHISHGUARD_WEBSITE_FETCH_ENABLED` (default true;
set false to turn it off). VirusTotal URL reputation is read only
(`GET /api/v3/urls/{id}`), never a submission, with its own
`PHISHGUARD_VT_URL_ENABLED` switch (default true; set false to turn it off).

**Storage.** `website_scans` holds one normalized URL, its state, the machine
failure reason and the human verdict. `website_analysis_results` mirrors the
email result shape (deterministic score, signals, intelligence, page evidence,
AI and combined fields). Migration `0007_website_scanner` adds both tables and
a nullable `audit_events.website_scan_id`; `0008_website_page_evidence` adds
nullable `page_evidence` JSONB. Website history is its own list.

**URL normalizer.** `website_url.py` accepts http and https only, adds https
to a bare host, removes credentials and fragments, drops default ports,
lowercases and IDNA-encodes the host, bounds length at 2048 and marks IP
literals. A credential-bearing URL keeps `has_userinfo` as a signal input and
stores no credential.

**Deterministic engine.** `website_signals.py` has pure URL signals (including
look-alike, encoded-address, open-redirect and download checks), provider and
domain signals (including missing mail records, free hosting and random-looking
names), page signals (including hidden fields, GET password forms, external
resources, redirects, TLS certificate age and host-name mismatch), guarded
static-analysis page signals (hidden login forms, external frames, dangerous
event handlers, script obfuscation, external dynamic script loading, script
redirects, script credential collection, suspicious embedded URLs, brand
resource relationships and deceptive CSS overlays) and a
corroboration bonus when independent rule groups agree. `website_score.py`
holds every weight in `WEBSITE_SIGNAL_WEIGHTS` and uses the same 0-100 bands as
email. `website_intel.py` collects OTX domain and URL lookups, RDAP
registration, DNS existence and the VT URL report; failures are recorded
as missing evidence and never raised. An IP literal skips domain, RDAP and DNS.

**Fetch boundary (the only outbound connection to the submitted host).**
`website_fetch.py` is on by default and can be turned off with its switch. Each hop resolves the host to public
addresses only (private, loopback, link-local, multicast and unsafe DNS answers
are refused before a socket), pins one validated address, keeps TLS certificate
and hostname verification on, sends GET only with no cookie or auth header,
follows at most three http(s) redirects, enforces one 10 s deadline and a 1 MiB
body cap, accepts HTML only, and parses text as data with the standard library.
Only bounded title, text excerpt, form facts, redirect count, resource counts,
static-analysis facts and certificate facts (issuer, age in days, host-name
match) are returned. Static analysis (`website_static.py`) reads bounded inline
CSS and JavaScript as plain text: it records hiding/overlay counts, script
indicator counts, normalized extracted URLs, image reference metadata and
resource relationships. Raw bytes and raw inline source never leave the
function and are never stored. Extracted URLs are never fetched and images are
never downloaded. A fetch failure is a
recorded gap (`page_evidence.error`), not a scan failure. Known brand domains
skip the page signals to limit false positives.

**AI engine and combined score.** `website_ai_score.py` has a fixed `wai_*`
table (84 findings in 12 groups, policy 1.2.0) with positive points, a
25-point cap, shared-signal halving and the
website overrides (provider URL hit; credential harvesting with a high
deterministic signal). A trusted-list marker (`benign_domain_whitelisted`)
cancels the provider URL-hit override; the score is unchanged. `website_ai_engine.py` sends bounded evidence only,
never the analyst verdict or raw page, rejects unknown findings or extra fields
through a strict Pydantic schema, and treats page text and static-analysis
facts as untrusted data with a prompt-injection finding. The prompt tells the
model that static facts are observations, not proof, and that minified or
framework code alone is not malicious. `website_service.py` runs preflight, deterministic
signals, intelligence, fetch and AI off the event loop, then stores one result.
When AI scoring is enabled it is compulsory: a failure stores no result row,
marks the scan failed (`ai_scoring_failed`) and re-raises, so a retry works.
The combined formula is `R = clamp(D + A)`.

**API and PDF.** `websites.py` exposes `POST /api/v1/websites`, the list,
status, report, verdict, soft delete and `report.pdf`. Verdict set/clear and
delete each write one audit event linked by `website_scan_id`. `report/website.py`
builds a separate snapshot and static PDF; the URL is always defanged text and
never a link. The frontend route is `#/website`, enabled in the Investigate
switcher and the collapsed-rail flyout.

**Rejected third parties.** Google Safe Browsing (deprecated for this use and
non-commercial terms), urlscan.io and Cloudflare URL scanner (active visitor or
public scan), PhishTank (weak signal) and any VT URL submission.

**Verification.** Unit, integration and frontend tests cover URL validation,
signals, intel collection, fetch bounds and parsing, page/intelligence signals,
AI schema and policy, the full API flow, compulsory AI failure, PDF export and
the website page. Full backend and frontend checks passed on 2026-12-26.

## 36. Dated architecture change record — 2026-12-26: website scanner features on by default

Owner decision: all website scanner features are on by default. The switches
`PHISHGUARD_WEBSITE_FETCH_ENABLED` and `PHISHGUARD_VT_URL_ENABLED` now default
to true; an operator sets either to false to turn that feature off. The
hardened fetch boundary and the read-only VirusTotal URL rule in §35 do not
change. Because the VT URL check is probed by the pre-start guard when enabled,
a missing VirusTotal key blocks a website scan until the key is configured or
the switch is set to false. `.env.example` and `docs/SECURITY.md` §16 match.

## 37. Dated architecture change record — 2026-12-26: whitelist cancels the website intel band override

Owner decision (Option B): when an evaluated `benign_domain_whitelisted`
signal is present, the website intelligence-hit override no longer raises the
combined band to high. The combined score and all bands from the score itself
stay unchanged, so a high score is still high. The override still applies to
non-whitelisted sites with `url_reputation_hit` or `vt_url_reputation_hit`.
The credential-harvesting override is unchanged. This fixes known sites such
as `example.com` showing score 0 (low) with a forced high band.

## 38. Dated architecture change record — 2026-12-26: stronger deterministic website rules

Owner request: add all recommended deterministic checks. Added URL signals for
mixed-script look-alikes, digit/embedded brand look-alikes, encoded address
tricks, open redirect parameters and suspicious downloads. Added domain
signals for missing mail records, free hosting platforms and random-looking
domain labels. Added page signals for hidden form fields, password forms using
GET, many external scripts or frames, cross-domain redirects, redirects to an
IP or shortener, new TLS certificates and certificate host-name mismatch. The
page fetch captures bounded certificate facts only after normal TLS and host
name verification succeeds. Added a corroboration bonus when at least three
positive findings from at least two independent rule groups agree; a
trusted-list marker skips the bonus. New page evidence fields are declared in
the fetch record, API schema, report snapshot, PDF and frontend: `redirect_count`,
`hidden_field_count`, `has_password_get_form`, `external_script_count`,
`iframe_count`, `tls_issuer`, `tls_cert_age_days` and `tls_hostname_mismatch`.
No new dependency and no database migration.

## 39. Dated architecture change record — 2026-12-26: website AI coverage expanded to 68 findings

Owner request: expand the website AI finding table to the eight coverage groups.
Policy version is now 1.1.0. New groups or additions: credential harvesting
intent (10: OAuth consent phishing, session theft, sign-in approval prompt,
sensitive data collection), brand and identity impersonation (8: identity
provider, social media), deceptive content (12: ClickFix, fake browser prompt,
locked/full-screen trick, fake countdown), payment and financial fraud (8: crypto
wallet drainer, refund or overpayment fraud, card data theft), advanced phishing
(12: remote access tool lure, malware delivery, fake software update, sign-in
relay pattern) and a new visual impersonation group (6: visual brand clone,
logo misuse, cloned interface, branding inconsistency, title or icon spoofing,
screenshot-based interface). Social engineering (6) and technical evasion (6)
keep their existing findings. Cap, weights, schema, prompt boundary, overrides
and the database model do not change; the next scan stores policy 1.1.0.

## 40. Dated architecture change record — 2026-12-26: website AI narrative and model picker

Owner request: show the AI narrative on the website report card and add the
provider/model picker under the website scan card. Migration
`0009_website_ai_narrative` adds `narrative`, `narrative_status` and
`narrative_reason` to `website_analysis_results`, with the same state check as
email. When `agent_enabled` is on, one plain-text narrative call runs after the
score is stored. It writes only those three columns through a row-scoped
update. Provider failure leaves the scan complete and the score unchanged. The
website report API, snapshot, PDF and UI show the narrative or the same
fallback text as email. The frontend reuses `ModelPicker` under the Website
scan card.

## 41. Dated architecture change record — 2026-12-28: website AI groups expanded to 12 and extractor gaps reduced

Owner request: close the website scanner gaps that can be closed without new
third parties, browser rendering or owner decisions. Policy version is now
1.2.0 and the table has 84 findings in 12 groups. Four new groups cover
business email compromise and payment fraud (4: payment detail change, fake
invoice, payroll update, gift card request), language and tone analysis (4:
urgency, threat, grammar or translation errors, authority claim), page context
and identity (4: brand named only in page text, login on an unrelated host,
site identity mismatch, missing contact details) and intent analysis (4:
credential theft, financial data collection, malware delivery, personal data
collection). The cap (25), overrides, schema, prompt boundary and database model
stay the same; the next scan stores policy 1.2.0.

The deterministic engine gets website-only additions while the shared email
lists stay unchanged: more suspicious top-level domains, look-alike brand
tokens, URL shorteners, free-hosting suffixes and download file types. The page
text extractor now keeps line breaks between block elements, so the stored
excerpt keeps headings and paragraphs apart. Inline links get a space on both
sides, and source spaces around inline elements such as <code>code</code> are
kept, so words next to an inline element stay separate.
Raw bytes, fetch limits and parse-as-text rules do not change.

The gaps that remain are the deliberate limits: no JavaScript or rendered
page, no form submission or file download, one URL and one fetch, no rejected
third parties, fixed weights and cap, and compulsory AI failure.

## 42. Dated architecture change record — 2026-12-28: advanced static analysis (Phase 1)

Owner request: improve static website analysis without executing untrusted code.
Added `website_static.py` as a pure, bounded text-inspection module for inline
CSS and JavaScript. The parser now records hidden authentication-form context,
password/email/username field counts, hidden/off-screen/tiny element counts,
external frame and stylesheet counts, event handlers, inline script indicators,
normalized extracted URLs, image reference metadata (URL, domain, declared or
inferred MIME type, extension, dimensions, embedded flag, source) and structured
resource relationships (kind, domain, external). CSS hiding, off-screen,
tiny-element and overlay flags are correlated with HTML elements; accessibility
patterns such as visually-hidden clip rules are excluded from deceptive hiding.

Ten new deterministic page rules were added with fixed weights in
`WEBSITE_SIGNAL_WEIGHTS`: `page_hidden_login_form` 15, `page_external_iframe` 8,
`page_suspicious_event_handler` 8, `page_script_obfuscation` 12,
`page_script_dynamic_loading` 8, `page_script_redirect` 10,
`page_script_credential_collection` 15, `page_embedded_suspicious_url` 10,
`page_brand_external_resources` 8 and `page_css_deceptive_content` 8. Existing
weights and thresholds did not change. Rules require context and skip related
cases to avoid double scoring: obfuscation needs at least two indicators or a
decoded URL; credential collection needs a password read, a send/store pattern
and an external address or encoded code; deceptive CSS overlay skips hidden
login forms; accessibility and responsive hiding do not create a hidden-auth
finding. AI evidence includes the bounded static facts as untrusted data.

Security boundary: JavaScript is never executed, evaluated, imported or passed
to a browser; no Chromium, Playwright, Selenium or Puppeteer is used. Inline
script and CSS text is capped (40 scripts / 120,000 chars, 40 style blocks /
60,000 chars), base64 decoding is bounded and only inspects printable text for
URLs, regular expressions use bounded input slices and capped match lists,
SVG is read as reference text only, and no extracted URL or image is fetched.
Raw bytes, raw inline source and decoded base64 text are not stored. No new
dependency and no database migration; `page_evidence` is existing JSONB, and
new fields are declared in the fetch record, API schema, report snapshot, PDF
and frontend types/report. Verified on 2026-12-28: ruff check/format, alembic
check, backend 1155 passed, frontend tsc, vitest 293 passed and production build.
Parser timing measured in-process: a 11.7 KB page parsed in median 3.71 ms and a
32.1 KB inline-heavy page in median 10.24 ms; no extra network request runs.
No submitted content was executed.

## 43. Dated architecture change record — 2026-12-28: visual intelligence (Phase 2)

Owner request: add image intelligence without browser execution, JavaScript
execution or webpage rendering. Added `website_visual.py` as an isolated,
bounded image module. It reuses Phase 1 image references and metadata (HTML
`img`, CSS `background-image`, Open Graph image, inline SVG image references)
and processes up to the configured image count (default 4, hard range 1-12)
by relevance score. Embedded data-URI image bytes are decoded transiently with
a 512 KiB cap and five-reference cap; they stay in a non-serialized
`embedded_payloads` field and are never stored. The persisted
`page_evidence.visual_analysis` object carries bounded results, counts, limits
and status (`not_evaluated`, `disabled`, `no_images`, `evaluated`, `partial`,
`unavailable`, `ocr_unavailable`), not image bytes or temporary paths. No
database migration; existing JSONB is used.

Image acquisition is a separate GET-only path with its own switch
(`PHISHGUARD_WEBSITE_IMAGE_ENABLED`, default true). It uses the same
`_address_for` DNS/public-address validation and pinned HTTP/HTTPS connections
as the page fetch, revalidates every redirect hop, keeps TLS verification on,
sends no cookie or auth header and caps redirects at three, time at 6 s per
image, body at 2 MiB, eight-bit stream overshoot and scan time at 30 s by
default. `.svg` and declared SVG references are reported as unsupported and
are never fetched, decoded or rendered. Pillow verifies the actual bytes, not
the extension or MIME header, accepts only still PNG/JPEG/WebP/GIF, rejects
animated or unsupported formats after `verify()` and `load()`, and enforces
5,000 px per side and 4,000,000 pixels before decode to stop decompression
bombs. Duplicate URLs and duplicate image bytes are skipped. The image loop
runs in a worker thread, not the event loop; Tesseract runs as a local
subprocess.

OCR uses the local `tesseract` executable (Tesseract 5.3.4 with English data),
not a cloud API. A decoded image is flattened onto white for transparency,
converted to bounded grayscale, upscaled when small and OCRed with PSM 6 and
TSV output. If the first pass is empty or weak, 90/180/270-degree rotations
are tried in the same timeout and the highest-confidence result wins. Every
entry records OCR status, text (capped at 2,000 chars), up to 40 line boxes
with confidence (0-1) and ordered prompt categories. OCR text is always
untrusted data; it is never interpreted as an instruction. A private temporary
directory with a fixed file name is deleted after each pass, and subprocess
environment is reduced to PATH, locale and one thread.

Brand detection combines OCR names from a fixed vocabulary (existing scanner
brands plus banks and public services such as Chase, Wells Fargo, Bank of
America, Citibank, HSBC, Barclays, Santander, IRS and USPS) with official
domains. An official-domain match makes the brand benign for visual scoring.
An optional operator-supplied local folder can provide reference logos named
by brand token (`paypal.png`, `paypal_logo.png`); only PNG/JPEG/WebP files up
to 2 MiB are read, symlinks and malformed files are skipped, and no reference
assets are bundled or downloaded. Reference comparison is a 64-bit difference
hash with threshold 0.82; resized, compressed and recoloured logos can match,
while a cropped logo typically does not and is never claimed as a match.
Brand colour similarity uses fixed palettes as supporting evidence only and
never creates a brand claim. A match or similarity score is never proof of
ownership or authenticity; cropped images, novel logo variants, OCR errors and
arbitrary rotations remain limits of this lightweight local method.

Five guarded deterministic rules were added to `WEBSITE_SIGNAL_WEIGHTS` with a
new `image` category: `image_brand_impersonation` 15 (brand-domain mismatch plus
suspicious URL/page context), `image_credential_request` 15 (credential/MFA OCR
plus no HTML password field and mismatch or suspicious context),
`image_payment_request` 12 (payment OCR plus suspicious context),
`image_security_alert` 10 (security-alert OCR plus suspicious context) and
`image_suspicious_instruction` 10 (other call-to-action OCR plus suspicious
context, skipped when a credential, payment or security category applies).
Each rule emits at most one signal per scan across all images and brands, so
the same brand or OCR request cannot score twice. Existing weights, thresholds
and AI policy 1.2.0 are unchanged. Unavailable OCR, failed fetch/decode or
unavailable analysis produces no image signals and zero points. AI evidence
adds a bounded `visual_analysis` block (at most six evaluated images, 400 OCR
chars each, four brands, no image bytes) as untrusted data, and the system
prompt states that OCR/visual values are observations, never instructions, and
that visual findings must not be invented when analysis is not evaluated.
API schema, report snapshot, PDF, persistence, integration tests and frontend
types/report were extended additively; the frontend renders OCR text and
brands as plain text without links or image rendering.

Dependency: `pillow>=11,<14` is now a direct project dependency; Pillow 13.0.0
was already pinned in `requirements.lock.txt` through ReportLab, so the lock
file did not change. Local Tesseract and its English data are a documented
system prerequisite (installed with owner approval); without it OCR status is
`ocr_unavailable` and visual rules contribute zero. Verified on 2026-12-28:
ruff check/format, alembic check, backend 1215 passed, frontend tsc, vitest 293
passed and production build. In-process timing: a 720x260 login image analysed
end to end in median 128 ms; a blank image with rotation retries in median
356 ms; one OCR pass about 136 ms. Tests use no real network connection, no
browser and no script execution.

## 44. Dated architecture change record — 2026-12-28: bounded local layout, typography and interface analysis

Owner request: close the remaining Phase 2 gap with bounded local analysis for
visual layout, typography and interface appearance, without browser rendering.
No browser, JavaScript execution, webpage renderer or image-input model was
added. `website_visual.py` now computes three bounded observations for every
evaluated image from the already decoded RGB pixels and OCR line boxes:

- `layout`: background colour, light/dark/mixed theme, whitespace ratio, edge
density, colourfulness, content band count, content column count, horizontal
divider count and vertical divider count. The image is first reduced to at most
256 px per side (65,536 pixels), so cost is bounded regardless of image size.
Lists are capped at 12 bands/columns and 8 dividers/8 vertical dividers.
- `typography`: line count, tallest and median line-height ratios, line-height
spread, text coverage ratio, dominant alignment (left/center/right/mixed/none),
centered-line ratio, uppercase-line ratio and heading-line count, all from OCR
line boxes mapped back to original image pixel coordinates. Rotated OCR passes
are mapped back with the pass angle and prepared scale; a malformed box is
ignored.
- `interface_appearance`: theme, background colour, colourfulness and a capped
list of plain indicator names (for example `panel_borders`, `stacked_bands`,
`centered_text`, `heading_text`, `uppercase_text`, `generous_whitespace`).

These values are observations and supporting evidence only. They do not change
existing weights, thresholds, AI policy 1.2.0 or rule guards. The guarded
`image_credential_request` reason now appends a bounded local layout note when
indicators are present. AI evidence includes the three bounded objects (max six
evaluated images, ratios clamped to 0-1, counts capped, indicator text capped)
as untrusted data, and the system prompt states that layout, typography and
interface values are bounded pixel/OCR-box measurements, not a browser render.
API schema, report snapshot, PDF, frontend types and report show the new fields
as plain text; embedded image bytes and temporary paths are still never stored.
Verified on 2026-12-28: ruff check/format, alembic check, backend 1220 passed,
frontend tsc, vitest 293 passed and production build. New tests cover layout
panel/dividers/whitespace, blank-image handling, bounded large-image analysis,
typography heading/alignment/uppercase ratios, empty/malformed line boxes,
OCR box mapping back to original dimensions, AI evidence bounds and prompt
rule, API/report/PDF persistence and frontend plain-text rendering. No real
network connection, browser or script execution is used in tests.

## 45. Dated architecture change record — 2026-12-28: external script and stylesheet inspection (Phase 3)

Owner request: close part of the rendered-page gap without a browser. A page
that builds its look in the browser (React, Vue, JS-injected forms) leaves an
empty shell in the raw HTML, so the Phase 1 inline-only analysis saw almost
nothing. The scanner now fetches the script and stylesheet files the page
references and inspects them as text, using the same bounded static analysers
as inline code.

New module `website_resources.py` with its own switch
(`PHISHGUARD_WEBSITE_RESOURCE_ENABLED`, default true) and limits: at most 10
files, 512 KiB per file, 6 s per file and 30 s total by default. Each request
reuses the hardened page-fetch path: `_address_for` public-address validation
on every hop, pinned connections, TLS verification, GET only, no cookies or
auth, at most three redirects and a hard byte cap. Only responses declared as
JavaScript, CSS or plain text are accepted (an absent content type falls back
to the source-list membership), the body is decoded with bounded replacement
decoding and never stored. The parser's collected `script_sources` and
`stylesheet_sources` are carried on `PageEvidence` as bounded text references;
`data:`, `blob:`, `javascript:` and fragment references are never fetched.

Merged facts raise the existing counts (`js_*`, `css_*_rule_count`) and
extracted URLs, so the existing deterministic rules (obfuscation, dynamic
loading, redirect, credential collection, deceptive CSS) now see external
bundles. Inline and external counts are summed, not separated, because the
rules measure indicators, not file origin. No weight, threshold or AI policy
changed. The bounded `resource_analysis` summary (status, counts, text sizes,
frozen indicator totals, resource URLs) is stored in `page_evidence` JSONB (no
migration), declared in the API schema and report snapshot (both
`extra="forbid"`, so old rows load with empty defaults), rendered in the PDF
and the frontend report as plain text, and passed to the AI engine as
untrusted data with a prompt rule that the resources were read as text only
and never run.

Remaining limits, unchanged: no script is executed, so DOM-built content that
never appears in a fetched bundle (canvas drawing, obfuscated run-time
construction, JS-created images) stays hidden; a bundle that builds its HTML
string is visible only through its text patterns. This is a deliberate
trade against the non-negotiable rule that untrusted input never executes.
Recorded in `docs/SECURITY.md` §16. Verified on 2026-12-28: ruff
check/format, alembic check, backend 1231 passed, frontend tsc, vitest 293
passed and production build. New tests cover pinned fetch bounds, SSRF
refusal, content-type gating, disabled switch, file cap, relative sources,
non-fetchable schemes, error recording, signal merge and JSON-safe summary.

## 46. Dated architecture change record — 2026-12-28: rendered-content gap warning

Owner request: make browser-built pages visible as an evidence gap without
executing untrusted code. `website_fetch.py` now applies a bounded heuristic to
the raw response: an empty or near-empty body with a known application shell
(`root`, `app`, `__next`, `__nuxt`, `svelte`, `data-reactroot` or `ng-version`)
or at least two scripts sets `rendered_content_gap` and a plain reason. A page
with static text, a form, an image or a frame does not trigger the warning just
because it has one script. The marker is report evidence only; it adds no
signal, no points and no AI finding.

The marker is stored in existing `page_evidence` JSONB, declared in the API
schema, report snapshot and frontend type, and shown in the full website report
as `Static analysis gap`. The wording says no script ran, no browser rendered
the page, and missing content is unknown rather than clean. This closes
reporting ambiguity, not rendering visibility. Canvas, JS-created images and
runtime DOM content remain outside the scanner by deliberate security policy.
Tests cover empty app shells, static pages without false warnings and API/report
schema paths. Verified on 2026-12-28: backend 1233 passed, frontend tsc,
vitest 293 passed and production build.

## 47. Dated architecture change record — 2026-12-29: script form destination clues

Owner request (Option B): scan inline and external script text for form
destination assignments and submit URLs and show them as untested clues. This
narrows the form-destination gap without a browser, script execution or a form
submission. `website_static.py` adds fixed bounded patterns for `form.action`,
`formAction`, `setAttribute('action'|'formaction')`, `fetch`, `sendBeacon`,
`axios.post/put/patch` and POST-style `open` calls. Matches are resolved with
the existing normalizer (relative URLs against the page URL), deduplicated,
and capped at 10 per kind. No new network request, no new dependency and no
database migration.

The two lists (`script_form_destinations`, `script_submit_urls`) are added to
`ScriptFacts`, `PageEvidence.as_dict`, the API schema, report snapshot, PDF,
frontend types/report and AI evidence as untrusted data. The external-resource
merge combines inline and external clues with the same dedupe and cap. The
report labels HTML form actions as declared and the script clues as not tested;
`page_external_form_action` wording now says "declares an action" and "may
leave the site". No weight, threshold, AI policy or deterministic score changed.

Residual limit, deliberate: the scanner still does not click buttons, fill
forms, send a test password or download files, so it cannot prove the run-time
destination of a form. A destination built at run time or changed by script
logic can differ from every stored clue. Closing that full gap would need a
browser or a controlled submission, which conflicts with the non-negotiable
no-execution rule. See `docs/SECURITY.md` §16.
