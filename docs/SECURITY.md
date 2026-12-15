# PHISHGUARD Security Model

> **Status: implemented and verified through Milestone 2.3.9, with the caveats
> below.** Application code exists. This document remains the review bar: a
> change that breaks a control does not ship without an explicit decision.
> Authoritative design: `PHISHGUARD-Milestone-2.3-Architecture-Design-Revision-5.2.2.md`.
> This file's original Redis/worker-era wording is historical where it conflicts
> with Revision 5.2.2 §3.3: the deployed model is one process and one worker.
> **Scope: local-only.** The supported deployment is one operator on one
> machine: the API binds to `127.0.0.1`, the browser runs on the same host and
> PostgreSQL is a local service. Hosting is not planned. TLS termination, HSTS
> and a reverse proxy are therefore not gaps to close here; a hosted deployment
> would own them and would need its own review. Application container images and
> image scanning are deferred for the same reason.

## Contents

1. [Threat model](#1-threat-model)
2. [Untrusted input rules](#2-untrusted-input-rules)
3. [No-execution policy](#3-no-execution-policy)
4. [No-auto-visit policy](#4-no-auto-visit-policy)
5. [Outbound request guard (SSRF)](#5-outbound-request-guard-ssrf)
6. [Secret management](#6-secret-management)
7. [Logging and error handling](#7-logging-and-error-handling)
8. [AI agent security](#8-ai-agent-security)
9. [Attachment handling](#9-attachment-handling)
10. [Data protection and retention](#10-data-protection-and-retention)
11. [CI/CD and supply chain](#11-cicd-and-supply-chain)
12. [Container hardening](#12-container-hardening)
13. [Threat intelligence handling](#13-threat-intelligence-handling)
14. [Vulnerability reporting](#14-vulnerability-reporting)
15. [Non-goals](#15-non-goals)

---

## 1. Threat model

**Assets.**

- The raw phishing messages and attachments uploaded by analysts. These are
  evidence and may contain personal data.
- Provider API credentials.
- The integrity of scores and reports: a wrong "clean" verdict is a security
  outcome, not just a bug.
- The audit trail.
- The host and network the platform runs on.

**Adversaries and inputs considered hostile.**

| Adversary | Capability assumed |
|---|---|
| The phishing author | Full control of the message: headers, bodies, links, attachment names and bytes, and any text designed to look like instructions to an LLM |
| A malicious or compromised intel provider | Arbitrary response bodies, including oversized, malformed or instruction-bearing content |
| A local operator or process with host access | Can upload crafted messages and read local evidence; operating-system access control is the boundary |
| An opportunist on the network | Can reach any endpoint the platform exposes |

**Application authentication boundary.** PHISHGUARD is a locally operated,
single-user application. It has no login, registration, identity provider or
application bearer token. The backend binds to `127.0.0.1` by default. Removing
application authentication is safe only for this trusted local deployment. A
LAN, public network or reverse-proxy deployment is outside the default security
model and needs a separate review with appropriate access controls. Local users
are responsible for operating-system access control and host protection.
Hosting is not planned: the local model is the product, not a first step toward
a hosted one.

**Local request guard.** The API does not rely on CORS response headers for
request rejection. A central guard validates the real `Host` header against the
configured backend port and explicit loopback authorities: `127.0.0.1`,
`localhost` and `[::1]`. Forwarded-host headers are ignored. For state-changing
methods (`POST`, `PUT`, `PATCH`, `DELETE`), a browser `Origin` is accepted only
when it exactly matches an explicit PHISHGUARD frontend origin from
`PHISHGUARD_CORS_ORIGINS`. `Origin: null`, malformed origins, unexpected schemes
or ports, and subdomains are rejected with a fixed 403 body. Origin parsing
rejects any whitespace (leading, trailing or embedded) and any duplicate Origin
header. Requests without an `Origin` remain supported for local non-browser
clients after Host validation.
This blocks ordinary cross-origin state changes and DNS-rebinding requests
without introducing authentication.

**Abuse of the platform itself.** PHISHGUARD parses hostile input and makes
outbound requests. Those are the two properties an attacker will try to turn
into remote code execution or server-side request forgery.

## 2. Untrusted input rules

- Every request body, query parameter and uploaded file is validated against an
  explicit schema before use. Validation is allow-list based.
- Uploads are capped in size before the body is read fully, using
  `PHISHGUARD_MAX_UPLOAD_BYTES`.
- Declared content type and filename are treated as hints only. They never
  decide how a file is handled.
- Decoded text is never rendered as HTML in the dashboard. Body content is shown
  as text, escaped by the rendering layer.
- Nothing derived from input is used to build a file path, a shell command, a
  template, or a database query string.
- Errors returned to a caller describe what was rejected, never internal paths,
  stack traces or library versions.

## 3. No-execution policy

Attachments and message parts are data. They are never:

- opened, rendered, previewed or handed to an application that understands them;
- executed, or passed to an interpreter, macro engine, or sandbox run;
- decompressed recursively (archives are described, not expanded, in the first
  release).

What is permitted: reading bytes to compute a hash and to identify a type by
magic bytes, within a size cap.

Any future detonation feature is a separate design with its own isolation model,
and is out of scope for the first release.

## 4. No-auto-visit policy

PHISHGUARD does not fetch URLs found in a message. Analysis uses the URL text
and provider reputation only.

Rationale: fetching an attacker-controlled URL confirms that the message was
opened, can leak the analyst's network position, and turns every email into a
request the platform must defend against. Reputation data answers the analyst's
question without that exposure.

If a "visit safely" capability is ever added, it must run in an isolated,
network-restricted environment with its own review, not inside the worker.

## 5. Outbound request guard (SSRF)

All outbound requests from the platform go through one shared guard. Nothing
calls an HTTP client directly.

Guard requirements:

1. **Allow-list by hostname.** Only pre-declared provider hostnames are
   permitted. A URL from a message can never become a destination.
2. **Scheme restriction.** HTTPS only.
3. **Resolution check.** Resolve the hostname first, and refuse private,
   loopback, link-local, multicast, reserved and cloud metadata ranges, for both
   IPv4 and IPv6.
4. **Rebinding resistance.** Connect to the checked address rather than
   re-resolving, so a name cannot change between the check and the connection.
5. **Redirect policy.** Redirects are disabled; a redirect to a new host is
   treated as a refusal, not followed.
6. **Resource limits.** Per-request timeout
   (`PHISHGUARD_INTEL_TIMEOUT_SECONDS`) and a maximum response size
   (`PHISHGUARD_INTEL_MAX_RESPONSE_BYTES`), enforced while streaming rather than
   after buffering.
7. **No credential forwarding.** Provider keys are attached only to that
   provider's own requests.
8. **One place to review.** The guard is a small, well-tested module with tests
   for each refusal case above.

The complete host list today is `otx.alienvault.com` (OTX indicators),
`data.iana.org` (RDAP bootstrap), the registry hosts that bootstrap file lists
(RDAP registration and its WHOIS-equivalent fields), `cloudflare-dns.com` (the
sender MX question only, in `intel.lookup_dns`) and `openipdata.org` (country and
network of the primary mail host). The DNS resolver receives one domain: the one
the From address claims. The location service receives one address: the mail
host's, which DNS already returned and which was validated against the
private/reserved ranges. No message content, recipient or client address is sent.
`PHISHGUARD_RDAP_ENABLED=false`, `PHISHGUARD_DNS_CHECKS_ENABLED=false` and
`PHISHGUARD_GEO_ENABLED=false` remove the last three without touching the OTX
key. A reverse (PTR) lookup runs through the system resolver on that same
validated address.

## 6. Secret management

- No credential, token or key is committed to the repository. `.env` is ignored;
  `.env.example` contains placeholders only and no value that could ever work.
- CI deliberately uses synthetic, non-production literals and forbids workflow
  references to repository secrets. GitHub encrypted secrets are not required by
  the current workflow; a deployment workflow, if added later, must scope them
  and keep them out of fork pull-request runs.
- Application secrets arrive through the environment. Configuration objects
  load them once and never print them.
- A redaction filter sits in front of the logging pipeline and masks known
  credential patterns, including provider keys and authorization headers.
- No application-level secret comparison exists after the 2026-11-27 local-use
  change; provider keys are attached only to their own provider requests.
- Rotation: every credential must be replaceable by changing one environment
  value and restarting a service. Anything that would require a code change to
  rotate is a defect.
- Local evidence and credentials are separate concerns: evidence lives under
  ignored paths, credentials live in the environment.

Known limitation, stated plainly: an environment variable is not sealed storage.
Anyone who can read the container's environment or the process memory can read
the secret. The mitigation is least-privilege keys with tight quotas, so a leaked
key is a bounded problem.

### 6.1 Mailbox credentials

Mailbox ingestion adds two more credentials: an IMAP password (or app password)
and, in `oauth2` mode, an access token. Both are `SecretStr`, are refused if they
still equal a template placeholder, are rejected if they contain a line break,
and are never returned by the API, written to an audit detail or included in an
exception message. `client.py` deliberately swallows IMAP server reply text on a
failed login, because providers echo the credential back in it.

Revocation is a provider action, not a code change: delete the app password, or
revoke the OAuth grant, then set `PHISHGUARD_MAILBOX_ENABLED=false` and restart.
No token refresh is implemented, so an expired OAuth token simply stops polling
with `authentication_failed` until a new one is supplied.

## 7. Logging and error handling

Log **identifiers and outcomes**, not evidence.

| Log freely | Never log |
|---|---|
| Message and run identifiers | Raw message bodies |
| Module names, timings, counts of findings | Attachment contents |
| Provider name, target host, status, latency | Provider API keys |
| Error classes and short messages | Full request headers containing credentials |

Rules:

- Structured logging with stable field names, so a scan is possible later.
- A redaction filter processes every record before it is emitted.
- Callers receive a generic error and a correlation identifier. Full detail
  stays server-side.
- Unhandled exceptions are caught at the API boundary, recorded, and turned into
  a safe response; the process must not leak a traceback to a client.
- Failed intel lookups are recorded as findings in `missing_evidence`, not only
  as log noise, so the report reflects that evidence is incomplete.

## 8. AI agent security

The agent is treated as a potentially manipulable component with no trust.

- **Fixed, read-only tools.** The seven tools in authoritative architecture
  §12.3 (`get_headers`, `get_signals`, `get_links`, `get_attachments`,
  `lookup_domain`, `lookup_hash`, `record_finding`) are the complete allow-list.
  Dispatch is deny-by-default: no shell, filesystem write, arbitrary URL fetch
  or database write. The reputation lookup tools read cached results only.
- **Budget.** A hard step limit per investigation prevents runaway loops and
  unbounded spend.
- **Prompt injection assumed.** Message text, headers and provider payloads are
  inserted as clearly delimited data. Instructions inside that data are
  reported as findings and never executed. Since the tool surface cannot reach
  the network or the filesystem, a successful injection still cannot cause an
  effect outside the investigation.
- **No authority over the verdict.** The agent cannot change the score. It
  explains and expands, and a human decides.
- **The human verdict stays separate.** The analyst verdict (`malicious`,
  `safe`, `needs_review`) is stored on `email_evidence`, never read by the
  deterministic engine and never passed to the agent. Setting or clearing it
  does not change `analysis_results`, and each change writes one
  `analyst_verdict_set` audit event with the new value only.
- **Narrow write path.** The agent writes only `narrative`, `narrative_status`
  and `narrative_reason` through one row-scoped SQL update. Persistent per-step
  audit storage is a later milestone.
- **Output handling.** Agent narrative is rendered as plain text, never as HTML
  or Markdown with executable content.

## 9. Attachment handling

- Filename is stored as a string and displayed escaped. It is never used to
  build a path on disk.
- Detected type comes from magic bytes with a size cap, not from the extension.
- Content is hashed (SHA-256) and the hash is used for reputation lookups.
- Stored bytes are held in an ignored evidence path or the database, never in a
  web-served directory.
- Any download endpoint that serves raw attachment bytes is treated as a
  high-risk surface: it must set `Content-Disposition: attachment`, a
  restrictive `Content-Type`, `X-Content-Type-Options: nosniff`, and never
  render inline.

## 10. Data protection and retention

Original `.eml` bytes and their metadata live in **two separate stores**:

- **Original evidence:** raw RFC 822 bytes are streamed to a local filesystem
  directory (`PHISHGUARD_EVIDENCE_ROOT`) outside the project tree and outside
  any served directory. Paths are derived from a generated UUID, never from a
  client filename. Directories are `0700` and files are `0600`. A SHA-256 is
  computed incrementally while streaming and independently re-read before the
  file is published. Only the evidence store writes, reads, verifies and
  deletes these files.
- **Database evidence:** five tables only. `email_evidence` holds the opaque
  storage id, digest, size and lifecycle state; `parsed_emails` and
  `email_attachments` hold derived metadata; `audit_events` is the retained
  security trail; `analysis_results` holds one current deterministic result
  plus the supplementary AI narrative. Raw bodies and attachment bytes are
  never stored in PostgreSQL or exposed by an endpoint.

**The filesystem and the database are not one atomic transaction.** Ingestion
publishes the file first, then commits the evidence row; parse results are
committed in a second transaction. A definite TX-1 failure or an uncertain
commit outcome **retains** the published file. Orphan files are reported by
`check_evidence.py` and are never auto-deleted. An integrity mismatch records
`integrity_failure`, marks the row `parse_failed` and never silently replaces
the bytes. Recovery reconciles the database against the filesystem.

**Deletion is explicit and tombstone-first.** `DELETE /api/v1/emails/{id}`
locks the evidence row, removes parsed rows and the analysis result inside a
transaction, sets `status='deleted'`, clears the original filename and content
type, and inserts a retained `deleted` audit event with the counts actually
removed. Only **after that transaction commits** is the filesystem file
unlinked. Database deletion alone does not remove filesystem evidence; the
unlink is driven by a row already marked deleted. If the unlink fails, the
response reports `pending_cleanup=true` and the startup cleanup retries it.

**No automatic expiry.** Revision 5.2.2 decision D-3 forbids timers, cron,
age-based cleanup and a retention column. Evidence remains until explicitly
deleted; a retention period is an owner decision (OD-1) and no period is
claimed here. Raw messages may contain personal data, so the delete endpoint
and the retained audit trail are the operational controls. Database access is
least privilege: one application user with only the rights it needs, no
superuser and no public network exposure.

## 11. CI/CD and supply chain

- Workflow default permission is `contents: read`. Any job needing more declares
  it explicitly.
- No workflow uses `pull_request_target`, and no repository secret is made
  available to pull-request runs.
- Third-party actions are pinned to full commit SHAs, with the human-readable
  version in a comment. A hygiene check in CI enforces the pin.
- Secret scanning runs on every push and pull request.
- Dependency auditing is active where manifests exist. Backend CI runs
  `pip-audit` on the exact installed closure; `npm audit` runs in the frontend
  CI job.
  `pip-audit` skips the local `phishguard-backend` distribution because it is
  not published on PyPI; the third-party closure only is audited.
- Container scanning is not implemented. No application Dockerfile exists;
  `docker-compose.yml` provides only the local PostgreSQL service. Container
  hardening and scanning are deferred under Revision 5.2.2 §16.9.
- Dependabot is enabled for GitHub Actions, pip, npm and the committed Docker
  Compose manifest. The npm entry covers the tracked `frontend/package.json`.

## 12. Container hardening

Applies once Dockerfiles exist. Recorded here so the images are built correctly
the first time.

- Run as a non-root user with a stable, high user id.
- Pin base images by digest, not by floating tag.
- Multi-stage builds; the runtime image carries no build tools or package
  managers.
- Read-only root filesystem where the application allows it, with explicit
  writable mounts for evidence.
- No `--privileged`, no host network, no Docker socket mount.
- Resource limits on CPU and memory, so a pathological message cannot starve the
  host.
- No secrets baked into images or layers; secrets arrive at runtime.

## 13. Threat intelligence handling

- Provider responses are untrusted input, parsed defensively with size limits.
- A response is stored raw alongside the parsed view, so a later disagreement
  can be investigated.
- A provider cannot cause the platform to make a further request. Responses are
  never treated as instructions or as new destinations.
- Provider reputation is evidence, not proof. A single positive never decides a
  verdict on its own; the scoring model shows the contribution.
- Caching is keyed by target and provider, with a TTL, to respect free-tier
  quotas and to keep reports reproducible.

### 13.1 Authentication results from a mailbox

An `Authentication-Results` header is only evidence when PHISHGUARD pulled the
message itself from the configured IMAPS mailbox. An uploaded `.eml` is
attacker-supplied, so its header is never read for scoring and the report says
"Authentication could not be checked".

Even for mailbox mail the trust is narrow and stated, not assumed:

- only the **topmost** header is read; a lower one is never a fallback;
- its authserv-id must exactly match a configured value - no wildcards, no
  suffix match;
- the provider must also be listed in code as one that protects this boundary
  (`VALIDATED_TRUST_BOUNDARY_PROVIDERS`, currently `mx.google.com` only);
- header position alone proves nothing, because a sender-supplied header could
  in principle sit above the real one if the provider did not strip it;
- contradictory or unrecognised results are dropped, never guessed at;
- a **pass** is neutral and scores nothing. Only explicit `fail` results score,
  capped at 30 combined because the three are correlated.

Forwarded mail can carry the forwarder's results: a pass describes the last hop
into your mailbox, not the original sender. Nothing about IMAP TLS proves the
authenticity of an individual header, so an unvalidated provider stays
unverified by design rather than by configuration error.

## 14. Vulnerability reporting

A private reporting channel is **not yet established**. Until one exists, do not
open a public issue containing an exploitable finding. This section will be
replaced with a concrete channel before the first release.

## 15. Non-goals

PHISHGUARD does not:

- send, quarantine, delete or modify mail;
- take remediation action on any system;
- guarantee correct verdicts. It presents evidence and an explained score for a
  human decision;
- provide a hardened multi-tenant service in the first release.
