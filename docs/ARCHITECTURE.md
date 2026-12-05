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
| Frontend | React/TypeScript/Vite with plain CSS, no login or token state, self-hosted OFL fonts, explicit HTTPS API URL in production, and report-only CSP. Not yet delivered through Git (finding F-02). |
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

