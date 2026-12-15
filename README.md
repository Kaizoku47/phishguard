# PHISHGUARD

An autonomous phishing investigation platform. PHISHGUARD takes a suspicious
email, analyses it in an isolated and non-executing pipeline, enriches it with
threat intelligence, produces an explainable risk score, and gives an analyst a
reviewable report backed by an auditable decision trail.

> **Scope: local-only.** PHISHGUARD runs on one operator's machine. The API binds
> to `127.0.0.1`, the browser runs on the same host, and PostgreSQL is a local
> service. There is no login and no tenant model, because this use needs
> neither. The code can be hosted, but hosting is not planned and not supported.
> Where this file mentions production, it means a build constraint, not a
> deployment plan.

> **Status: Milestone 2.3.9 remediation.** Backend through the supplementary AI
> agent and the React/TypeScript frontend are implemented in the working tree.
> The authoritative architecture is
> `PHISHGUARD-Milestone-2.3-Architecture-Design-Revision-5.2.2.md`; it takes
> precedence over all older design documents and status notes. AI investigation
> uses NVIDIA NIM with Nemotron 3 Ultra and is disabled until
> `PHISHGUARD_AGENT_ENABLED=true` with a valid key. Use synthetic evidence only
> when testing the agent.

---

## Problem statement

Phishing remains one of the most common ways an attacker gains an initial
foothold. Investigation is slow because it is manual and scattered: an analyst
opens a message in a mail client, inspects headers by hand, copies URLs into
several browser tabs, uploads attachments to a sandbox, and writes findings into
a ticket.

That workflow has three problems.

1. **It does not scale.** Each message costs minutes of skilled attention.
2. **It is inconsistent.** Verdicts depend on the analyst's experience and on
   which tools happened to be consulted.
3. **It is hard to audit.** When a verdict is challenged, the evidence behind it
   is usually a screenshot, not a structured record.

Opening a phishing message is itself a risk. Analysts need an environment where
the message is data to be examined, never code that can run.

## Objectives

- Parse an uploaded email without executing any part of it.
- Extract and correlate the signals that matter: authentication results, routing
  headers, URLs, attachment metadata and lookalike domains.
- Enrich those signals with external threat intelligence through a strictly
  bounded set of outbound requests.
- Produce a risk score that explains itself, where every contributing signal
  carries a weight and a human-readable reason.
- Give an AI agent a narrow, read-only tool surface for investigation, with
  every step recorded so a reviewer can reconstruct the reasoning.
- Keep the whole pipeline reproducible, testable and safe to run on hostile
  input.
- Ship the result as a public reference implementation with real CI gates.

## Planned features

| Feature | Intent |
|---|---|
| Email ingestion | Accept an uploaded message, validate size and structure, store the raw bytes unmodified. |
| Authentication analysis | Surface SPF, DKIM and DMARC results that the receiving infrastructure recorded. |
| Header forensics | Compare `From`, `Return-Path`, `Reply-To` and `Received` chains to expose forged senders. |
| URL extraction and inspection | Extract every link, identify the registered domain, and detect lookalikes without visiting the target. |
| Attachment analysis | Record filename, declared and detected type, size and cryptographic hashes. Never open or execute. |
| Threat intelligence enrichment | Query allow-listed providers with caching, timeouts and response-size limits. |
| Explainable risk scoring | Weighted signals with per-signal reasons, so a verdict can be argued with. |
| AI investigation agent | Plan and summarise within a fixed, read-only tool set and a hard step budget. |
| Analyst dashboard | Upload a message, watch progress, read the score breakdown, and inspect the agent's decision trail. |
| Audit trail | Append-only record of every analysis action, tool call and intelligence lookup. |

## Technology stack

| Layer | Implemented choice |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic v2 |
| ORM and migrations | SQLAlchemy 2.0 (async), Alembic |
| Database | PostgreSQL 16 with JSONB for parsed headers and intelligence |
| Queue and cache | None. One process, one worker, an in-process concurrency semaphore and a bounded in-process lookup cache, per Revision 5.2.2 §3.3 |
| Email parsing | Python standard library `email` package with strict body-decoding validation |
| Frontend | React 19, TypeScript, Vite, plain CSS, Lucide SVG icons; fonts self-hosted |
| Testing | pytest (unit and integration), Vitest, React Testing Library |
| Packaging | Source archives; Docker Compose provides only the local PostgreSQL service. Application container images are deferred |
| CI/CD | GitHub Actions: hygiene, backend lint/tests/migrations/pip-audit, secret scan, Dependabot config, and a frontend job that runs the tests, type check, build and `npm audit` |
| AI agent | NVIDIA NIM client behind seven fixed read-only tools; deterministic result remains authoritative |

## High-level architecture

```
                        +---------------------------+
   analyst uploads      |      React frontend       |
   a suspicious  -----> |  upload, report, review   |
   message              +-------------+-------------+
                                      | HTTPS / JSON
                                      v
                        +---------------------------+
                        |       FastAPI API         |  validation
                        +-------------+-------------+
                                      |
                    +-----------------+-----------------+
                    |  ONE Python process, ONE worker   |
                    |  (no Redis, queue or broker)      |
                    +-------------+---------------------+
                                  |
              +-------------------+--------------------+
              |                                        |
              v                                        v
+-------------------------------+      +-------------------------------+
| In-process services           |      | PostgreSQL (five tables)      |
| parser | evidence store |     |      | evidence metadata, parsed     |
| scoring | intel | AI agent    |      | data, audit, analysis result  |
+-------------------------------+      +-------------------------------+
              |                                        ^
              +-------------------+--------------------+
                                  |
                                  v
              +-------------------------------+
              | Local evidence filesystem     |
              | raw .eml, UUID paths, 0600     |
              | incremental + verified SHA256 |
              +-------------------------------+
```

The upload path never executes anything. Attachments are hashed and described,
never opened. URLs are analysed from their text and from provider reputation,
never fetched by PHISHGUARD. Everything leaving the platform goes through the
same guarded outbound boundary.

Detailed design lives in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security principles

These are design constraints, not aspirations. A change that breaks one is a
change that does not ship.

1. **Everything from outside is hostile.** Emails, URLs, attachments, headers and
   intelligence responses are untrusted input.
2. **Nothing executes.** No attachment is opened, rendered or run.
3. **Nothing is auto-visited.** PHISHGUARD does not fetch suspicious URLs.
4. **Outbound is allow-listed.** Intelligence calls go only to approved endpoints
   through an SSRF guard that rejects private ranges and redirects inward.
5. **Credentials never reach source or logs.** Secrets come from the environment
   and pass through a redaction filter before logging.
6. **The agent is caged.** A fixed, read-only tool set, a step budget, and an
   append-only audit trail. Email content is data, never instruction.
7. **Least privilege everywhere.** Read-only default CI tokens, non-root
   containers, and a database user with only the rights it needs.
8. **Fail closed.** Ambiguity about a boundary is resolved by refusing the
   operation.

Full detail lives in [docs/SECURITY.md](docs/SECURITY.md).

## Development status

Implementation reaches Milestone 2.3.9. Authoritative design: Revision 5.2.2,
plus the dated 2026-11-27 local-use authentication change record.

PHISHGUARD is a locally operated, single-user application. No registration,
login, account management, bearer-token entry or external identity provider is
required. The backend binds to `127.0.0.1` by default. Network-exposed
deployments are outside the default security model and need a separate review.

| Area | Current state |
|---|---|
| Backend | FastAPI app factory with raw `.eml` upload, streaming evidence storage, strict MIME parsing, deterministic scoring, fixed-host threat intelligence, optional NVIDIA NIM narrative, and report/deletion/integrity endpoints; no application authentication |
| Database | Five tables (`email_evidence`, `parsed_emails`, `email_attachments`, `audit_events`, `analysis_results`) with Alembic migrations and tombstone deletion |
| Frontend | React/TypeScript/Vite dashboard in `frontend/` with no login screen, self-hosted fonts, and a validated HTTPS API URL for a production build |
| Tests | 823 backend tests including integration tests; 210 frontend tests; Ruff, TypeScript, production build, `alembic check` and dependency audits |
| CI | Hygiene, backend lockfile install, lint, format, unit and integration tests, migration checks, `pip-audit`, secret scan, Dependabot validation, and a frontend job |
| Containers | `docker-compose.yml` provides only the isolated PostgreSQL 16 service. Application images and image scanning are deferred (Revision 5.2.2 §16.9) |

**Authoritative result boundary.** Deterministic score, band, signals, missing
evidence and engine version are authoritative. The AI narrative is supplementary
and cannot change them. Sender-supplied SPF/DKIM/DMARC headers are stored as
evidence and never interpreted as verified authentication outcomes.

`PHASE2-ARCHITECTURE.md` is a historical planning snapshot and is not a source of
current requirements. Hosting is not planned; see Scope above.

## Local use

1. Install Python 3.12+, Node.js 20+ and the isolated PostgreSQL service.
2. Configure `backend/.env` from `.env.example`. No application token is needed.
3. Start the backend with `--host 127.0.0.1 --port 8000`.
4. Start the frontend with `npm ci && npm run dev` from `frontend/`.
5. Open the frontend, upload a synthetic `.eml`, then open the report from
   Report history.

The API accepts only explicit loopback Host authorities on the configured port
and validates browser `Origin` on state-changing requests against the explicit
CORS allow-list. Local non-browser tools that omit `Origin` still work. Local
users are responsible for operating-system access control and for protecting
the machine that runs PHISHGUARD. Do not expose the backend to a LAN, public
network or reverse proxy without a separate security review.

## Roadmap

Implementation order, each step intended as one reviewable change with CI green
before the next begins.

1. Backend skeleton: FastAPI application, configuration, structured logging,
   health endpoint.
2. Database layer: SQLAlchemy models and the initial Alembic migration.
3. Safe email ingestion: header, body, link and attachment-metadata extraction
   with no execution.
4. Static analysis modules: authentication results, header forensics, URL
   inspection, attachment hashing.
5. Threat intelligence adapters behind the SSRF guard, with caching.
6. Explainable risk scoring with per-signal reasons.
7. AI investigation agent: constrained tools, step budget, audit trail.
8. Frontend: upload flow, progress, report and score breakdown.
9. Docker and Compose for the full local stack.
10. Full CI/CD: backend and frontend tests, linting, type checking, dependency
    auditing and container scanning.
11. Documentation, runbook and contribution guide.

## Local development prerequisites

Nothing has been installed by this milestone. The intended toolchain is:

- Python 3.12 or newer, with a virtual environment
- Node.js 20 or newer
- Docker Engine with the Docker Compose v2 plugin (`docker compose`, not the
  retired `docker-compose` v1 script)
- PostgreSQL 16 (or the containerised service once Compose exists)
- Git 2.40 or newer

Setup, conventions and the third-party licence position are described in
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Contributing

No contribution process is defined yet. Until one exists, treat the security
principles as the review bar and open an issue before starting significant work.

## License

This project is licensed under the **MIT License**. The full text is in
[LICENSE](LICENSE).

The copyright holder in `LICENSE` is currently a placeholder
(`[COPYRIGHT HOLDER]`). It must be replaced with the owner's chosen copyright
identity before the first commit is published.

Two related notes:

- Planned runtime and tooling dependencies have not been selected or vendored
  yet, so no third-party license obligations attach to application code.
- The `.opencode/skills/` directory contains third-party skill bundles with
  mixed or absent license declarations. It is deliberately excluded from version
  control. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the per-skill
  position.

## Acknowledgements

Development uses the Everything Claude Code (ECC) framework for skills, agents
and workflow automation, running under OpenCode. ECC is a development-time tool:
it is not a runtime dependency of PHISHGUARD and no ECC code is vendored into
this repository.
