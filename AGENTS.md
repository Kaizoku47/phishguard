# AGENTS.md — PHISHGUARD

Read this first. It is the handoff brief for any coding agent working in this
repository. It describes what the project is, how it is built and tested, which
rules are non-negotiable, and what is finished versus still open.

## What this project is

PHISHGUARD analyses suspicious email without executing it. It preserves the raw
message as evidence, parses it safely, scores it with a **deterministic** engine,
and explains the result in plain language. An optional AI narrative is
supplementary and can never change the verdict.

PHISHGUARD is a **local, single-user tool**. It runs on the operator's machine,
the API binds to `127.0.0.1`, and there is no login or tenant model. Hosting is
not planned: the code is deployable, but a hosted deployment is a separate
decision with its own security review. Do not add hosting features (TLS
termination, reverse-proxy support, accounts, multi-tenancy) unless the owner
asks for them.

Two ways a message gets in:

1. **Upload** — a browser uploads one raw `.eml` file.
2. **Mailbox** — PHISHGUARD polls an operator's mailbox over IMAPS.

Both end in the same report.

## Non-negotiable rules

These are product and security decisions, not style preferences. Breaking one is
a defect even if the tests pass.

1. **Untrusted input never executes.** No URL is ever fetched, no redirect
   followed, no attachment opened, rendered or executed. The parser reads bytes
   as data only.
2. **An uploaded `Authentication-Results` header is never trusted.** Only a
   message PHISHGUARD pulled itself from the configured mailbox may carry
   verified SPF/DKIM/DMARC evidence, and only when the topmost header's
   `authserv-id` exactly matches a configured value *and* that provider is listed
   in `VALIDATED_TRUST_BOUNDARY_PROVIDERS` (`backend/app/services/mailbox/trusted.py`).
   Never add a provider to that set without a real-mailbox run and a written
   justification.
3. **A passing authentication result is neutral.** Only an explicit `fail` scores,
   capped at 30 combined.
4. **No certificate bypass.** `IMAP4_SSL` with `ssl.create_default_context()`
   only. There is no `CERT_NONE`, no `check_hostname=False`, no STARTTLS
   downgrade, and port 143 is refused at startup.
5. **No secret in any log, API response, audit detail or exception message.**
   Credentials are `SecretStr`. IMAP server reply text is deliberately swallowed
   on a failed login because providers echo the credential back.
6. **The local-only security model is deliberate.** The application has no login,
   no bearer token, and no tenant model. It binds to `127.0.0.1` and relies on a
   loopback/Host/`Sec-Fetch-Site` guard. Do not add authentication without an
   explicit instruction from the owner.
7. **No new dependency for something the standard library already does.** The
   project has a small pinned dependency set and a hash-checking CI.
8. **Tests are part of the change.** A behaviour change without a test is
   incomplete. Keep the existing guard tests passing rather than editing them
   away — they exist to force a deliberate review.

## Layout

```
backend/                    Django-free FastAPI service, Python 3.12
  app/api/v1/               routers: emails, analysis, report_export, mailbox
  app/core/                 config (Settings), logging/redaction, request_guard
  app/models/               SQLAlchemy models: evidence, parsed, attachments,
                            audit, analysis, mailbox_cursor
  app/services/
    email/                  MIME parser (bounded, no execution)
    evidence/               content-addressed evidence store
    ingestion.py            the authoritative ingest pipeline both modes use
    analysis/               signals, score, intel (OTX+RDAP+DNS), agent (NVIDIA NIM),
                            reasons (plain-language), service (persist)
    report/                 PDF export from a validated snapshot
    mailbox/                client (IMAPS), poller, trusted (auth evaluation),
                            credentials (0600 file), settings_bridge
  alembic/versions/         0001 baseline, 0002 ingestion, 0003 mailbox,
                            0004 analyst_verdict
  tests/                    unit + integration (real test PostgreSQL)

frontend/                   Vite + React 19 + TypeScript, no router dependency
  src/App.tsx               shell, sidebar, both pages
  src/api/                  typed client + response types
  src/components/report/    report UI, landing page, mailbox panel
  src/hooks/useRoute.ts     hash router (#/upload, #/mailbox, #/)
  src/utils/route.ts        route parsing

docs/                       ARCHITECTURE, DATABASE, DEVELOPMENT, SECURITY,
                            MAILBOX-CHECKLIST, ROADMAP (pointer)
roadmap.md                  authoritative task list with status + evidence
graphify-out/               local knowledge graph (gitignored)
```

## Running it

```bash
# database (docker), then:
cd backend && .venv/bin/alembic upgrade head
cd backend && .venv/bin/uvicorn --factory app.main:create_app --host 127.0.0.1 --port 8000
cd frontend && npm run dev            # http://localhost:5173
```

Configuration is `backend/.env` (copy `.env.example`). Mailbox settings are
documented in `docs/DEVELOPMENT.md` §8b.

## How to verify a change

Run all of it before claiming work is done:

```bash
cd backend
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/alembic check                     # schema drift
.venv/bin/python -m pytest tests/ -q        # ~800 tests, ~4 min

cd ../frontend
npx tsc --noEmit -p tsconfig.json
npx vitest run
VITE_API_BASE_URL=https://phishguard.example.invalid npm run build
```

Current baseline: backend **832 passed**, frontend **221 passed**.

Node **20.19+ is required** (Vite 7, Vitest 5). A system Node 18 fails `vitest`,
`npm run build` and `test_ci_frontend_guard.py` with a `crypto.hash` error or
"Node 20+ required" — check `node -v` before blaming a code change.

Integration tests need the test database (`phishguard_test` on 127.0.0.1:5434)
and run migrations against it. They refuse to touch anything else.

## Where the truth lives

- **Architecture and dated change records:** `docs/ARCHITECTURE.md`. Every
  significant decision has a numbered section explaining *why*, including the
  alternatives rejected. Add a new dated record when you change a security
  boundary; do not silently edit an old one.
- **Work status:** `roadmap.md`. Each row carries the evidence used to call it
  complete. Move a row to COMPLETE only with evidence that a reviewer could
  re-run.
- **Security posture:** `docs/SECURITY.md`. If your change touches a trust
  boundary, it needs a line there.
- **Manual provider validation:** `docs/MAILBOX-CHECKLIST.md` — the procedure and
  the list of providers actually validated (Gmail only, 2026-12-07).
- **Analyst verdict boundary:** `docs/ARCHITECTURE.md` §25 and `docs/SECURITY.md`
  §8. The verdict is a human record, not a score input.

## State of the work

Done and verified: upload pipeline, parsing, deterministic scoring with plain
language reasons, PDF export, threat intel (OTX URL/domain/hash, RDAP age and
WHOIS-style registration fields, sender MX, reverse DNS and mail host location,
all evidence only), optional AI narrative, local request guard, mailbox ingestion
with trusted auth evaluation, mailbox connect UI, landing page, two-page UI with
per-page headers.

Report clarity and analyst input (2026-12-15):

- Gap 5: a reputation record with zero pulses shows "No community data", not a
  measured zero. One helper, `intelState()`, is used in all four report places.
- Gap 6: finding labels split into not checked, checked — neutral, checked — cap
  reached, checked — benign and counted. The web report and PDF use the same
  rule. No stored data or score changed.
- Gap 7: a human analyst verdict (`malicious`, `safe`, `needs_review`) lives on
  `email_evidence` with migration `0004`. `PUT /api/v1/emails/{id}/verdict` sets
  or clears it and writes one `analyst_verdict_set` audit event. The report and
  PDF show it beside the automated score. The scoring engine and the agent never
  read it. Proved in the local app end to end (API, PDF, browser, audit).
- Gap 8: the AI narrative boundary stays closed. `store_narrative()` writes only
  the narrative columns and the agent runs after the score is committed. No code
  change was needed. Recorded in `docs/ARCHITECTURE.md` §25.

These changes are in stacked PRs #42 (docs scope), #43 (gap 5), #44 (gap 6) and
#45 (gap 7). Retarget each PR to `main` when its base merges.

Proven on real mail: Gmail end to end — external delivery ingested, Gmail's own
header trusted, forged `dmarc=fail` and forged `dmarc=pass` headers both stripped
by Gmail and correctly ignored by PHISHGUARD.

Open:
- other IMAP providers are unvalidated by design (each needs its own run)
- no E2E browser suite
- `LICENSE` still holds a placeholder
- no vulnerability-reporting channel
- mypy/Bandit not in CI
- deferred findings F-04, F-08, F-11, F-16 in `roadmap.md`

## Conventions

- Commit messages: `type(scope): imperative summary`, body explains *why*, and
  state what was verified. Types in use: feat, fix, docs, test, build, refactor,
  style.
- Branches: `feat/…`, `fix/…`, `docs/…`. `main` is protected — everything lands
  through a PR with green CI.
- Never commit `backend/.env`, evidence files, or `graphify-out/`.
- Docstrings explain reasoning and boundaries, not the obvious. Prefer a comment
  that names the failure mode being prevented.

## Things that will bite you

- Starting the app loads the operator's stored mailbox credential unless
  `environment=test` and no explicit credential path is set. Test runs must never
  reach a real mailbox.
- A first mailbox connection starts at the newest message; backfill is opt-in via
  `PHISHGUARD_MAILBOX_IMPORT_HISTORY`.
- The ingest cursor advances per message after success. Never move it past a
  transient failure.
- `alembic check` will fail if you change a model without generating a revision.
- The frontend asserts the report contains no `<a>` links; making nav anchors
  will break tests by design.
- The analyst verdict sits on `email_evidence`, not on `analysis_results`, so
  re-analysis cannot erase it. No scoring code or agent tool may read it.
