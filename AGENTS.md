# AGENTS.md — PHISHGUARD

Read this first. It is the handoff brief for any coding agent working in this
repository. It describes what the project is, how it is built and tested, which
rules are non-negotiable, and what is finished versus still open.

## What this project is

PHISHGUARD analyses suspicious email without executing it. It preserves the raw
message as evidence, parses it safely, scores it with a **deterministic** engine,
and explains the result in plain language. An optional AI narrative is
supplementary and can never change the score. A separate AI scoring engine
(`PHISHGUARD_AI_SCORING_ENABLED`, default **on**) adds bounded points (cap 25)
to a **combined** score; it never changes the stored deterministic score. Both
engines are compulsory when enabled: if either one fails, the investigation
fails and no partial result is stored.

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

1. **Untrusted input never executes.** No attachment is opened, rendered or
   executed. Email links are never fetched. The website scanner's page
   fetch (`PHISHGUARD_WEBSITE_FETCH_ENABLED`, default true; set false to turn
   it off) and its guarded image fetch (`PHISHGUARD_WEBSITE_IMAGE_ENABLED`,
   default true; set false to stop image downloads and OCR) are the only
   outbound connections to a submitted host or referenced image and must keep
   the hardened rules: public addresses only on every hop, pinned address, TLS
   verification, no cookies or auth, GET only, at most three redirects, bounded
   deadline and body, HTML parsed as text only, raw bytes never stored, no
   browser and no script execution. All parsers read bytes as data only.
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
  app/api/v1/               routers: emails, analysis, report_export, mailbox,
                            settings, websites
  app/core/                 config (Settings), logging/redaction, request_guard
  app/models/               SQLAlchemy models: evidence, parsed, attachments,
                            audit, analysis, mailbox_cursor, website_scan,
                            website_analysis_result
  app/services/
    email/                  MIME parser (bounded, no execution)
    evidence/               content-addressed evidence store
    ingestion.py            the authoritative ingest pipeline both modes use
    analysis/               signals, score, intel (OTX+RDAP+DNS), agent (OpenAI or
                            Claude transport), ai_score (finding table), ai_engine
                            (AI scoring), preflight (pre-start guard), reasons
                            (plain-language), service (persist), website_* (URL,
                            signals, intel, hardened fetch, AI, service)
    ai_endpoint.py          provider base URL rules and auto mode detection
    runtime_settings.py     Settings page keys and ordered AI providers in 0600 JSON
    report/                 PDF export from a validated snapshot
    mailbox/                client (IMAPS), poller, trusted (auth evaluation),
                            credentials (0600 file), settings_bridge
  alembic/versions/         0001 baseline, 0002 ingestion, 0003 mailbox,
                            0004 analyst_verdict, 0005 mailbox_folder,
                            0006 ai_scoring, 0007 website_scanner,
                            0008 website_page_evidence
  tests/                    unit + integration (real test PostgreSQL)

frontend/                   Vite + React 19 + TypeScript, no router dependency
  src/App.tsx               shell, sidebar, four routes
  src/api/                  typed client + response types
  src/components/report/    report UI, landing page, mailbox panel, website
                            scanner page and report
  src/components/settings/  settings page and AI provider form
  src/hooks/useRoute.ts     hash router (#/upload, #/mailbox, #/settings, #/)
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
documented in `docs/DEVELOPMENT.md` §8b. On/off check flags stay in `.env`
(`PHISHGUARD_*_ENABLED`); provider keys and the AI provider setup are saved
from the Settings page (`#/settings`) into the operator's `0600`
`$XDG_CONFIG_HOME/phishguard/settings.json`, outside the repository. Never
write that file from a test.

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

Current baseline: backend **1220 passed**, frontend **293 passed**.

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
- **Digest reputation boundary:** `docs/ARCHITECTURE.md` §26 (gap 4) and §27
  (VirusTotal), plus `docs/SECURITY.md` §5. Only a SHA-256 digest may leave the
  machine. An attachment is never opened, uploaded or executed, and no provider
  answer may be rendered as "safe" — the human verdict is the only such record.
- **AI scoring and pre-start guard:** `docs/ARCHITECTURE.md` §29 to §32 and
  `docs/SECURITY.md` §6.3 and §8.1. AI scoring is on by default, capped at 25
  points on a combined score, and compulsory when enabled. The guard probes
  every enabled service before an investigation starts.
- **AI provider setup and fallback:** `docs/ARCHITECTURE.md` §33 and §34 and
  `docs/SECURITY.md` §6.2. Same `0600` settings file, masked key, HTTPS base URL
  (HTTP only on loopback), one-token probe before save. Ordered list of up to
  10 providers; position 1 is active; each provider gets at most 3 tries on
  its own model before the next one is tried.

## State of the work

Done and verified: upload pipeline, parsing, deterministic scoring with plain
language reasons, PDF export, threat intel (OTX URL/domain/hash, RDAP age and
WHOIS-style registration fields, sender MX, reverse DNS and mail host location,
all evidence only), optional AI narrative, local request guard, mailbox ingestion
with trusted auth evaluation, mailbox connect UI, landing page, upload/mailbox/
settings UI with per-page headers.

Attachment digest reputation (gap 4) and VirusTotal hash-only lookups are
implemented and live-tested but **not committed** — see "Attachment evidence"
below and `feat/attachment-hash-signal`.

Mailbox failure reporting (2026-12-17, uncommitted): the mailbox inbox card now
stays on the page when collection is not working and names the cause
(`failure_reason` + `failure_detail` on the status endpoint). It no longer
renders "never configured", "credential unusable" and "last poll failed" as the
same sentence. Recorded in `docs/ARCHITECTURE.md` §28.

AI scoring engine (2026-12-18 to 2026-12-21, uncommitted):

- Unified Risk Assessment Engine, §29 and §30. The deterministic score stays
  stored and shown. A second engine (`ai_engine.py`) asks the model to select
  findings from a fixed 64-finding table (`ai_score.py`, policy 2.1.0, cap 25)
  and adds them to a **combined** score. The model gets bounded evidence only:
  never `analyst_verdict`, attachment bytes or the full raw message. Output
  must pass a strict schema. Migration `0006_ai_scoring` adds the combined
  columns to `analysis_results`; the report, list API and PDF show them.
- AI scoring is on by default and compulsory (§31): if AI or the deterministic
  engine fails, the analyze call answers 503 "Investigation failed.", no
  analysis row is stored, and the report stays 409 until a retry succeeds.
- Switches are removed from the Settings page, the API and the stored settings
  file (§32). Only `PHISHGUARD_*_ENABLED` in the environment turns a check off.
  A universal pre-start guard (`preflight.py`) probes every enabled service
  before any row is written and blocks the investigation with one plain
  sentence naming the service when a check fails. Free-tier limits are stated
  in `docs/SECURITY.md` §6.3.

AI provider setup in Settings (2026-12-21, uncommitted):

- The Settings page configures the AI provider (§33): provider name, base URL,
  chat completions type (`auto`, `openai`, `claude`), context tokens (taken from
  the provider model list when blank), optional API key behind a "Needs API
  keys" tick, and default model picker. `/models` and a one-token completion
  run before save. Stored in the same `0600` settings file as the OTX/VT keys
  and applied to the `agent_*` settings. `claude` mode uses the Anthropic
  Messages shape at `/messages`.
- Live check: asAi `https://serveras.click/v1` (OpenAI shape, 55 models),
  `asai/gpt-6-sol` with context 1 050 000. The live config is saved in the
  operator's settings file; the key is masked in API responses.
- Multiple providers and fallback (2026-12-22, uncommitted, §34): the Settings
  page keeps an ordered list of up to 10 providers. The add and edit form opens
  in a modal dialog. The operator can add, edit, remove, move up/down, or make
  one active at any time. Position 1 is active. The model field checks the
  provider and loads the model list when clicked; an edit dialog with complete
  connection details checks on open.
  Each call tries providers in order; each provider gets at most 3 tries on its
  own default model, then the next provider is tried. The last failure is
  returned only when every provider is exhausted. Stored under `ai_providers`
  in the same `0600` settings file; an older single `ai` entry loads as one
  provider.

Website phishing scanner (2026-12-26, uncommitted):

- A second scanner for one website URL, planned in
  `docs/SPECS/0002-website-scanner.md`. Models `website_scans` and
  `website_analysis_results`, migrations `0007_website_scanner` and
  `0008_website_page_evidence`. `website_url.py` normalizes http(s) URLs and
  removes credentials/fragments. Deterministic signals, provider evidence
  (OTX domain/URL, RDAP, DNS, read-only VirusTotal URL report under its own
  `PHISHGUARD_VT_URL_ENABLED` switch) and a hardened page fetch
  (`PHISHGUARD_WEBSITE_FETCH_ENABLED`). Both website switches default to true;
  set them to false to turn the feature off. The AI
  engine uses a fixed `wai_*` table (84 findings in 12 groups, policy 1.2.0),
  cap 25, strict schema and is compulsory
  when enabled; combined score is `R = clamp(D + A)` with intel and
  credential-harvesting overrides to high only. A trusted-list marker
  (`benign_domain_whitelisted`) cancels the intel override. Routes: `#/website`, API
  `/api/v1/websites` (create, list, status, report, verdict, delete, PDF).
  The analyst verdict sits on the scan row and neither engine reads it. URLs
  are shown defanged as plain text, never links. The deterministic engine also
  checks mixed-script/brand look-alikes, encoded URLs, open redirects, risky
  downloads, missing mail records, free hosting, random-looking domain labels,
  hidden form fields, GET password forms, external scripts/frames, redirects,
  TLS certificate age/host-name mismatch and a cross-group corroboration bonus.
  Advanced static analysis (2026-12-28): `website_static.py` reads inline CSS and
  JavaScript as text only. Page evidence now includes hidden auth-form flags,
  hidden/off-screen/tiny element counts, password/email/username field counts,
  external iframe/CSS counts, script encoding/eval/dynamic-load/redirect/cookie
  indicators, extracted URLs, image reference metadata and resource-domain
  relationships. Ten guarded page rules score hidden login forms, external
  frames, high-risk event handlers, script obfuscation, external dynamic script
  loading, script redirects, script credential collection, suspicious embedded
  URLs, brand-external resource relationships and deceptive CSS overlays. No
  new dependency, no database migration, no browser, no script execution, no
  fetched extracted URL and no image download. Recorded in
  `docs/ARCHITECTURE.md` §35, §37, §38, §41, §42 and `docs/SECURITY.md` §16.
  Visual intelligence (2026-12-28): `website_visual.py` adds guarded image GETs
  for relevant Phase 1 image references, Pillow byte/format/pixel validation,
  local Tesseract OCR with boxes and confidence, fixed brand vocabulary plus
  optional local reference-logo perceptual hashing, and supporting colour
  comparison. Five guarded image rules add fixed weights (brand impersonation
  15, credential request 15, payment request 12, security alert 10, suspicious
  instruction 10) under the new `image` category; existing weights, thresholds
  and AI policy 1.2.0 are unchanged. Evidence is additive in existing
  `page_evidence.visual_analysis` JSONB (no migration), exposed in the API,
  report snapshot, PDF and frontend report as plain text without links or image
  rendering. AI gets bounded OCR/brand text as untrusted data, never image
  bytes. Pillow is a direct dependency (already in the lock); local Tesseract
  is a system prerequisite. No browser, JavaScript execution or page rendering
  was introduced. Recorded in `docs/ARCHITECTURE.md` §43 and
  `docs/SECURITY.md` §16.
  Script form destination clues (2026-12-29): `website_static.py` extracts
  bounded `script_form_destinations` and `script_submit_urls` from inline and
  external script text (form action assignments, `fetch`, `sendBeacon`,
  `axios`, POST-style `open`), capped at 10 each and never requested. They are
  shown as untested clues in the report, PDF and AI evidence; HTML form actions
  are labelled as declared. The scanner still does not click, fill or submit a
  form, so the run-time destination is not proven. Recorded in
  `docs/ARCHITECTURE.md` §47 and `docs/SECURITY.md` §16.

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

Attachment evidence (2026-12-16, uncommitted on `feat/attachment-hash-signal`):

- Gap 4: `attachment_hash_reputation_hit` — weight 20, high, category
  `attachment`, `evaluated: true`. Fires only on a stored digest with
  `pulse_count > 0`. Zero pulses, an absent entry and a missing digest award
  nothing and emit no signal. There is no "known-benign" branch: OTX has no
  benign file verdict, so inventing one would repeat the gap 5 mistake.
  One signal per message, matches sorted by digest so the reported file does
  not depend on read order. `evaluate_intelligence_signals()` takes an optional
  `attachments` argument and `analyse_and_persist` passes the snapshots —
  omitting it is silent, so `tests/integration/test_analysis.py` covers the join.
- VirusTotal as a second **digest-only** provider. `PHISHGUARD_VT_ENABLED`
  (default false), `PHISHGUARD_VT_API_KEY`, `PHISHGUARD_VT_MIN_INTERVAL_SECONDS`
  (default 15, the public tier is 4/min). Only the SHA-256 that parsing already
  computed leaves the machine; there is no code path to `files/upload` and the
  guard test pins it. Capped at 2 digests per message, own pacer clock, shared
  24 h cache. A 404 is stored as `found: false` — an answer, never a clean
  verdict. Engine consensus ≥ 5 fires the same signal, named before the OTX
  pulse count because it is the stronger evidence. New bucket
  `intelligence.vt_hashes`, so engine counts are never confused with pulses.
- Two silent evidence drops found and fixed while testing the PDF:
  `ExportSignal` did not declare `category` and `ExportReputation` did not
  declare `validation`/`false_positive`. Both models use `extra="forbid"` and
  `_signals()`/`_reputations()` swallow the validation error, so **every PDF**
  printed "0 signal(s) were evaluated" and "Not available" — old reports
  included. The report tables lost their whole content without an error.
- Live E2E with a real VT key: EICAR digest `275a021b…fd0f` → 65 of 67 engines,
  first submitted 2006-05-22, 1 181 572 submissions, label `virus.eicar/test`,
  signal +20. Negative control (unique digest) → VT 404 → `found: false`, no
  signal. Dedup (2 identical parts → 1 lookup), cap (3 unique → 2 looked up,
  third `lookup_limit_reached`) and cache (re-analyze 16 ms) all proved live.
  Wire capture: one `GET /api/v3/files/<digest>`, body 0 bytes, key in a header.
- Docs: `ARCHITECTURE.md` §26 (gap 4) and §27 (VirusTotal, which reverses
  §15's rejection of VT for digests only), `SECURITY.md` §5 allow-list line.

These changes are in stacked PRs #42 (docs scope), #43 (gap 5), #44 (gap 6) and
#45 (gap 7). Retarget each PR to `main` when its base merges. The gap 4 and
VirusTotal work sits on `feat/attachment-hash-signal`, stacked on
`docs/update-handover` (`8a7b461`); it is **not committed yet** and needs a
reviewer. The AI scoring and Settings work (2026-12-18 to 2026-12-21) is also
on `feat/attachment-hash-signal` and **not committed yet**.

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
- A first mailbox connection backfills the whole folder by default; set
  `PHISHGUARD_MAILBOX_IMPORT_HISTORY=false` to start at the newest message
  instead.
- The ingest cursor advances per message after success. Never move it past a
  transient failure.
- `alembic check` will fail if you change a model without generating a revision.
- The frontend asserts the report contains no `<a>` links; making nav anchors
  will break tests by design.
- The analyst verdict sits on `email_evidence`, not on `analysis_results`, so
  re-analysis cannot erase it. No scoring code or agent tool may read it.
- The report snapshot models use `extra="forbid"` and the loader helpers
  (`_signals()`, `_reputations()`, `_vt_hashes()`) swallow a validation error.
  An undeclared field therefore drops a whole entry **silently**. When a
  provider or signal gains a field, declare it in `snapshot.py` and in the API
  schema, and cover it with a test that reads the field back.
- VirusTotal lookups are paced at 15 s each and capped at 2 digests per
  message, so an upload with attachments takes ~30 s longer than before. That
  is the quota, not a hang. The cache makes a re-analysis fast; a first
  analysis of a message with attachments is not.
- `PHISHGUARD_VT_ENABLED` defaults to false. Turning it on sends a digest of
  each attachment to a third party, which reveals that this operator holds
  that exact file. It is a separate switch from the OTX key on purpose.
- `connected` on the mailbox status means "a credential is stored", not
  "collection works". A failing poll leaves it true and sets `failure_reason`.
  Do not gate the inbox card on `connected` — that is the bug §28 fixed.
- AI scoring is on by default and compulsory. A missing AI key or a failed AI
  call aborts the investigation (503, no row). Tests must opt out explicitly
  with `ai_scoring_enabled=False` when they test only the deterministic path.
- The pre-start guard runs before any analysis row is written. Disabled flags
  (`PHISHGUARD_*_ENABLED=false`) are not probed. A probe failure stops the
  investigation and keeps the report unavailable; it never stores a partial
  result.
- Provider keys and the saved AI provider list override the environment.
  Position 1 of the list is active and its fields are copied to the `agent_*`
  scalars. Deleting the last saved provider returns to the environment base
  settings, not the previously saved provider. The probe endpoint uses
  `api_key: null` for the saved key (the provider named by `provider_id` when
  given) and `""` for a keyless provider. Keep that distinction.
- The 3-try limit is per provider, not per request. Do not add retries inside
  `_send_provider_request`; retries and fallback live in
  `_request_with_attempts` and `_post_chat_completion`. A 401/403 or an
  unusable response moves to the next provider at once.
- The AI provider base URL must use HTTPS, except HTTP on loopback for local
  models. Credentials, queries, fragments and `..` are refused. A custom
  endpoint may use private addresses, but link-local, multicast and unspecified
  addresses are blocked. The default NVIDIA host keeps the public-only DNS rule.
- The AI transport code shares one path for scoring, narrative, probe and model
  list. If you change one wire shape (OpenAI or Claude), check both modes and
  the model list.
