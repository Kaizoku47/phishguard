# 0002 — Website phishing scanner: locked phase plan

Owner-approved plan (2026-12-24). This file locks the scope and order of work.
Each phase ends with tests and ruff. Do not merge phases without owner review.

## Decisions

- Two engines: deterministic and AI scoring. Both are compulsory when
  `PHISHGUARD_AI_SCORING_ENABLED` is on, same as the email scanner.
- Option A (passive URL, domain and provider checks) and Option B (hardened
  page fetch) are both in scope. The fetcher is behind
  `PHISHGUARD_WEBSITE_FETCH_ENABLED`, default true (set false to turn it off;
owner update 2026-12-26).
- Human labels are the same two as email: Phishing and Safe. The verdict sits
  on the scan row and neither engine reads it.
- PDF export uses the same report rule as email.
- Website scan history is its own list, separate from email history.
- Third-party URL reputation: VirusTotal URL report, read only
  (`GET /api/v3/urls/{id}`). Never submit a URL in this phase. Separate switch
  `PHISHGUARD_VT_URL_ENABLED`, default true (set false to turn it off;
owner update 2026-12-26).
- No new dependency. Standard library only.
- A URL is shown as plain defanged text, never a clickable link.
- Owner update (2026-12-26): deterministic engine strengthened with additional
  URL, domain, page, redirect, TLS and corroboration signals. See
  `docs/ARCHITECTURE.md` §38.

## Locked phases

### Phase 1 — Storage and URL core (COMPLETE)

- Models `WebsiteScan` and `WebsiteAnalysisResult`; nullable
  `audit_events.website_scan_id`.
- Migration `0007_website_scanner`.
- `website_url.py`: http/https only, normalized host, no credentials, no
  fragment, default port removed.
- `website_signals.py`: 12 pure URL signals.
- `website_score.py`: fixed weight table and score on the 0–100 bands.
- Tests: URL validation, pure signals, scoring, model constraints, migration.

### Phase 2 — Intelligence and deterministic pipeline (COMPLETE)

- OTX domain and URL lookup, RDAP registration, DNS existence, VirusTotal URL
  report (read only).
- `website_intel.py`: one collector, records missing evidence, never raises.
- Intelligence signals: URL reputation, VirusTotal URL engines, new/recent
  domain registration, NXDOMAIN, provider whitelist marker.
- Preflight probes the VirusTotal key when the URL switch is on.
- No connection to the target URL in this phase.

### Phase 3 — Hardened page fetch and page signals (COMPLETE)

- Migration `0008_website_page_evidence`: nullable `page_evidence` JSONB.
- `website_fetch.py` behind `PHISHGUARD_WEBSITE_FETCH_ENABLED`:
  - GET only, http/https only, public address only (every hop validated and
    pinned), TLS certificate verification, no cookies or auth, no JavaScript,
    at most 3 redirects, 10 s deadline, 1 MiB body cap.
  - HTML only. Only bounded title, text excerpt and form facts are kept; the
    raw page is never stored. Phase 8 extends the bounded facts with static
    analysis; raw inline source and decoded text are still never stored.
- Page signals: login form, external form action, meta refresh, brand claim
  mismatch.
- A fetch failure is a recorded gap, never an investigation failure.

### Phase 4 — AI engine and combined score (COMPLETE)

- `website_ai_score.py`: fixed website findings table (`wai_*`, 84 findings
  in 12 groups, policy 1.2.0), cap 25, shared-signal halving, no free-form score.
- `website_ai_engine.py`: strict JSON schema (`extra="forbid"`), bounded
  evidence only, no analyst verdict, prompt-injection rule.
- Combined risk: `R = clamp(D + A)`, intel hit override (cancelled by a
  trusted-list marker, owner update 2026-12-26), credential-harvesting
  override. Missing/failed AI leaves `R = D` only when the switch is off; when
  enabled, a failure fails the scan and stores no result row.
- `website_service.py`: preflight, deterministic, intel, fetch, AI, persist,
  supplementary narrative when `agent_enabled` is on (migration
  `0009_website_ai_narrative`). Narrative failure never changes the score or
  scan status.

### Phase 5 — API and PDF export (COMPLETE)

- `POST /api/v1/websites`, list, status, report, verdict, delete.
- Website report snapshot and PDF endpoint.
- One audit event for verdict set/clear and one for delete.
- Integration tests for the full flow and compulsory AI failure.

### Phase 6 — Frontend (COMPLETE)

- Enable the Website tab in the Investigate switcher and rail flyout.
- New route `website` (`#/website`), URL form, scan progress, report card,
  history list with label chip and filter, full report page, PDF button.
- Update nav and route tests.
- AI provider and model picker under the website scan card, same behaviour as
  the email pages. AI narrative shown on the website report card and in the
  full report.

### Phase 7 — Docs, full checks and live run (COMPLETE)

- Dated architecture record, `SECURITY.md` line for the fetch boundary,
  `AGENTS.md`, `roadmap.md`, `.env.example`.
- Full backend and frontend checks.
- One live scan with the fetcher enabled; confirm the result in the browser.

### Phase 8 — Advanced static analysis (COMPLETE, 2026-12-28)

- `website_static.py`: bounded text-only extraction and inspection of HTML
  attributes, inline CSS and inline JavaScript. No execution, no browser, no
  extracted URL fetch and no image download.
- Page evidence adds hidden auth-form context, field counts, hidden/off-screen/
  tiny element counts, external frame/stylesheets, event handlers, script
  indicators, extracted URLs, image reference metadata and resource
  relationships. New fields are in the fetch record, API schema, report
  snapshot, PDF and frontend report.
- Ten guarded deterministic page rules with fixed weights; existing weights and
  thresholds are unchanged. AI evidence includes the bounded static facts as
  untrusted data.
- Tests cover HTML/CSS/JavaScript cases, URL and image extraction, false
  positives (OAuth links, analytics, framework and minified code, responsive and
  accessibility CSS), SSRF, oversized/gzip responses, malformed content and
  prompt injection in HTML and script comments.
- No new dependency and no database migration. Recorded in
  `docs/ARCHITECTURE.md` §42 and `docs/SECURITY.md` §16.

### Phase 9 — Visual intelligence (COMPLETE, 2026-12-28)
- `website_visual.py`: controlled image GETs for relevant Phase 1 image
  references (img, CSS background, Open Graph, embedded data URIs and SVG image
  references), Pillow format/pixel/bomb checks, perceptual hashing, brand colour
  support, optional local reference logos and local Tesseract OCR with
  confidence and bounding boxes, plus bounded local layout, typography and
  interface appearance observations from decoded pixels and OCR line boxes.
  No browser, no JavaScript execution and no webpage rendering.
- Persisted `page_evidence.visual_analysis` inside existing JSONB (no migration);
  declared in API schema, report snapshot, PDF and frontend report. Embedded
  image payloads are transient and never stored.
- Five guarded deterministic image rules with fixed weights and a new `image`
  category; existing weights, thresholds and AI policy are unchanged.
  Unavailable OCR/image analysis contributes zero points and is distinct from
  clean; each rule emits at most one signal per scan to avoid double scoring.
- AI evidence and system prompt treat OCR and visual data as untrusted; no image
  bytes are sent to the AI, and visual findings must name supporting evidence.
- Tests cover OCR (login, password, MFA, payment, low resolution, rotation,
  transparent images), brand/reference similarity (legitimate, fake, resized,
  compressed, recoloured, cropped, unrelated), image-based phishing rules,
  security (malformed, oversized, decompression bomb, wrong MIME, SVG, SSRF,
  redirect SSRF, DNS/public-address revalidation, redirect limit, size caps, no
  cookies/auth), false positives (third-party logos, multiple logos, marketing,
  product and normal screenshots, official payment domains), AI prompt
  injection, local layout/typography/interface analysis and bounds, OCR box
  mapping, AI evidence bounds, API/report/PDF schema and service integration.
- New direct dependency: Pillow 13.0.0 (already pinned in the lock through
  ReportLab). Local Tesseract is a documented system prerequisite. Recorded in
  `docs/ARCHITECTURE.md` §43 and `docs/SECURITY.md` §16.

### Phase 10 — External script and stylesheet inspection (COMPLETE, 2026-12-28)

- `website_resources.py`: bounded GETs of the script and stylesheet files a
  fetched page references, under `PHISHGUARD_WEBSITE_RESOURCE_ENABLED`
  (default true). Same hardened path as the page fetch: public addresses on
  every hop, pinned address, TLS verification, GET only, no cookies or auth,
  at most three redirects, 512 KiB per file, 10 files, 6 s per file and 30 s
  total. Bodies are accepted only when declared JavaScript, CSS or plain text,
  read as text only and never executed or stored.
- Merged indicator counts feed the existing deterministic rules; no weight,
  threshold or AI policy changed. Bounded `resource_analysis` summary stored
  in `page_evidence` JSONB (no migration), declared in the API schema and
  report snapshot, shown in PDF and frontend report, passed to the AI engine
  as untrusted data.
- No browser, no JavaScript execution and no webpage rendering. Canvas
  drawing, JS-created images and run-time DOM construction remain hidden by
  design. Recorded in `docs/ARCHITECTURE.md` §45 and `docs/SECURITY.md` §16.
- Tests cover pinned fetch bounds, SSRF refusal, content-type gating,
  disabled switch, file cap, relative sources, non-fetchable schemes, error
  recording, signal merge and JSON-safe summary.

### Phase 11 — Script form destination clues (COMPLETE, 2026-12-29)

- `website_static.py`: bounded text-only extraction of script form destination
  assignments and submit URLs from inline and external script text (capped at
  10 per kind, relative URLs resolved against the page URL). No execution, no
  request and no form submission.
- New page evidence fields `script_form_destinations` and `script_submit_urls`
  in the fetch record, API schema, report snapshot, PDF, frontend report and
  AI evidence (untrusted data). Report wording labels them as not tested.
- The run-time form destination remains unproven by design. See
  `docs/ARCHITECTURE.md` §47 and `docs/SECURITY.md` §16.

## Baseline

- Backend 965 passed, frontend 287 passed at plan lock (before Phase 1).
- After Phase 2 gap closure: backend **1220 passed**, frontend **293 passed**
  (2026-12-28).
- After Phase 3: backend **1231 passed**, frontend **293 passed** (2026-12-28).
