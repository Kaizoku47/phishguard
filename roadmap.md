# PHISHGUARD Master Project Roadmap

This is the authoritative completion roadmap for the existing PHISHGUARD codebase. It describes how to finish and release the current project. It is not a proposal for indefinite expansion.

**Canonical location:** `roadmap.md` at the repository root. `docs/ROADMAP.md` is a compatibility pointer only. Update this file, not the pointer, when roadmap status changes.

Authoritative design: `PHISHGUARD-Milestone-2.3-Architecture-Design-Revision-5.2.2.md`, including the owner-approved F-10 amendment. Older documents, including `PHASE2-ARCHITECTURE.md`, are historical records and do not override that architecture.

---

## A. Project overview

### Purpose

PHISHGUARD analyses suspicious email messages without executing them. It preserves the original message as evidence, extracts metadata safely, evaluates deterministic phishing signals, optionally enriches findings through allow-listed threat-intelligence providers, and presents an explainable report to an analyst.

### Problem solved

Manual phishing triage is slow, inconsistent and hard to audit. Analysts open untrusted messages, inspect headers by hand, visit suspicious links and write findings without a structured evidence trail. PHISHGUARD replaces that with a bounded, non-executing pipeline and a reviewable report.

### Intended users

- **Sole developer / maintainer** — builds, verifies and delivers the application.
- **Analyst / reviewer** — uploads a raw `.eml`, reviews score, signals and evidence, and checks findings.
- **Owner** — accepts findings, authorizes Git delivery and later deployment.
- **Public reader** — uses the repository as a reference implementation once released.

PHISHGUARD is single-user and single-tenant. It has no user accounts, roles or multi-tenant authorization. As of the owner-approved 2026-11-27 change, it also has no application login, registration, bearer token or external identity provider. The backend binds to `127.0.0.1` by default; network-exposed deployment is outside the default security model.

### Core capabilities

- Raw `message/rfc822` upload through the API and frontend.
- Streaming evidence storage with incremental SHA-256 and independent verification.
- Strict MIME parsing with bounded depth, part, header and decoded-body limits.
- Sender-controlled authentication headers preserved as evidence, never treated as verified SPF, DKIM or DMARC results.
- Link extraction as text only; extracted URLs are never fetched by the application.
- Attachment metadata, detected type, size and digest only; attachments are never opened, rendered, executed or downloaded.
- Deterministic signals, weighted score, risk band, missing evidence and engine version.
- Optional, allow-listed threat-intelligence lookups with SSRF controls.
- Optional NVIDIA NIM AI narrative with fixed read-only tools; narrative cannot change deterministic results.
- Local report, status, metadata, attachment, integrity and delete endpoints with no application login or bearer token.
- React/TypeScript frontend that opens directly in its main interface with no token entry or session-clear control.
- Security headers, split development/production CSP, self-hosted fonts and no browser persistence.

### Expected final deliverable

A released, reproducible source repository in which:

1. The frontend is tracked in Git and CI validates it.
2. All release-blocking findings are closed or formally accepted.
3. Automated backend and frontend checks pass on the delivered checkout.
4. Manual end-to-end acceptance is recorded.
5. Installation, configuration and operation documentation reproduce a working local application.
6. A reliable demonstration and release notes exist.
7. Final acceptance and tag criteria are approved by the owner.

Production deployment is a separate owner-authorized activity and is not part of this roadmap's completion.

---

## B. Project completion status

### Status vocabulary

- **COMPLETE** — implementation exists and required verification has passed.
- **IMPLEMENTED** — implementation exists, but acceptance verification is incomplete.
- **IN PROGRESS** — partially implemented or prepared, not finished.
- **NOT STARTED** — no implementation found.
- **BLOCKED** — external dependency or owner decision prevents progress.
- **NEEDS REVIEW** — evidence exists but is insufficient for final acceptance.

### Completed and verified

Evidence comes from source inspection, automated commands executed while preparing this roadmap, and review-package evidence from earlier passes. The source of each claim is named in the table or in the command list below.

| Area | Status | Evidence basis |
|---|---|---|
| Backend application factory, lifespan, config, error mapping | COMPLETE | Source inspected; full backend suite passed |
| Five-table database schema and Alembic chain | COMPLETE | Models/migrations inspected; `alembic check` passed |
| Evidence store and ingestion lifecycle | COMPLETE | `store.py` and `ingestion.py` inspected; tests passed |
| Email parser and forensic limits | COMPLETE | Parser and fixtures inspected; tests passed |
| Deterministic scoring | COMPLETE | Signals/score inspected; tests passed |
| Threat-intelligence guard and adapters | COMPLETE | `intel.py` inspected; tests passed; F-06 fixed |
| AI agent tool boundary and narrative persistence | COMPLETE | `agent.py` and service inspected; tests passed |
| API endpoints A1–A10 | COMPLETE | Route decorators and handlers inspected; tests passed |
| Frontend application implementation | COMPLETE | Source inspected; 101 tests passed; build and TypeScript check passed |
| HTTP headers, CSP split, self-hosted fonts | COMPLETE | Source inspected; prior runtime evidence in review packages |
| Source archive builder and packaging tests | COMPLETE | Builder inspected in repo; 4 packaging tests passed in earlier correction package |
| CI frontend guard tests | COMPLETE | 5 guard tests passed in earlier correction package; four guard states verified |
| Backend lockfile CI and Dependabot configuration | COMPLETE | Workflow/config inspected; prior validation evidence |
| F-10 architecture amendment | COMPLETE | Architecture §7.3, §9.1, §9.6, §20.3 amended and owner-approved |
| Documentation reconciliation | COMPLETE | README, backend README and `docs/*` inspected; stale banners corrected |
| Application authentication removal (2026-11-27) | COMPLETE | Auth module, dependency, handler, token config, bootstrap script and auth-only tests removed; backend 622 passed, frontend 98 passed; Ruff/format, tsc, build, alembic check and audits executed here |
| Local Host and Origin request guard (F-01/F-02) | COMPLETE | Central guard parses the real Host header, ignores forwarded-host headers and validates browser Origin for state-changing methods; backend 649 passed, frontend 98 passed; focused guest tests and Ruff/format/alembic executed here |

Earlier automated commands executed for this roadmap (preserved as history):

```text
cd backend && .venv/bin/python -m pytest -q --no-header
  634 passed, 1 warning in 48.38s

cd backend && .venv/bin/python -m pytest -m integration -q --no-header
  207 passed, 427 deselected, 1 warning in 35.10s

cd backend && .venv/bin/ruff check . --no-cache
  All checks passed!

cd backend && .venv/bin/ruff format --check .
  84 files already formatted

cd backend && PHISHGUARD_ENVIRONMENT=test .venv/bin/alembic check
  No new upgrade operations detected.

cd frontend && npm test
  7 files, 101 tests passed

cd frontend && npx tsc --noEmit -p tsconfig.json
  exit 0

cd frontend && VITE_API_BASE_URL=https://phishguard.example.invalid npm run build
  exit 0

cd frontend && npm audit --audit-level=moderate
  found 0 vulnerabilities
```

Those results described the earlier working tree and are preserved as history. They do not establish Git delivery, remote CI success or production readiness.

Automated commands executed for the 2026-11-27 authentication-removal change:

```text
cd backend && .venv/bin/python -m pytest -q --no-header
  622 passed, 1 warning in 49.50s

cd backend && .venv/bin/python -m pytest -q --no-header -m 'not integration'
  415 passed, 207 deselected, 1 warning in 6.75s

cd backend && .venv/bin/ruff check . --no-cache
  All checks passed!

cd backend && .venv/bin/ruff format --check .
  81 files already formatted

cd backend && PHISHGUARD_ENVIRONMENT=test .venv/bin/alembic check
  No new upgrade operations detected.

cd backend && .venv/bin/python -m pip freeze --all --exclude-editable > /tmp/opencode/phishguard-requirements.txt \
  && .venv/bin/pip-audit --requirement /tmp/opencode/phishguard-requirements.txt --no-deps --strict --progress-spinner off
  No known vulnerabilities found

cd frontend && npm test
  7 files, 98 tests passed

cd frontend && npx tsc --noEmit -p tsconfig.json
  No errors found

cd frontend && VITE_API_BASE_URL=https://phishguard.example.invalid npm run build
  built in 2.29s

cd frontend && npm audit --audit-level=moderate
  found 0 vulnerabilities

cd backend && PHISHGUARD_ENVIRONMENT=test .venv/bin/python -c \
  'from app.core.config import get_settings; print(get_settings().api_host)'
  127.0.0.1
```

Local binding source check: `backend/app/__main__.py` runs
`uvicorn.run(app, host="127.0.0.1", port=8000)`. No `0.0.0.0` startup
instruction was found. Those results describe the authentication-removal tree.

Automated commands executed for the 2026-11-27 F-01/F-02 remediation:

```text
cd backend && .venv/bin/python -m pytest -q --no-header tests/test_local_request_guard.py
  27 passed, 1 warning in 0.38s

cd backend && .venv/bin/python -m pytest -q --no-header
  649 passed, 1 warning in 49.39s

cd backend && .venv/bin/ruff check . --no-cache
  All checks passed!

cd backend && .venv/bin/ruff format --check .
  83 files already formatted

cd backend && PHISHGUARD_ENVIRONMENT=test .venv/bin/alembic check
  No new upgrade operations detected.

cd frontend && npm test
  7 files, 98 tests passed

cd frontend && npx tsc --noEmit -p tsconfig.json
  No errors found

cd frontend && VITE_API_BASE_URL=https://phishguard.example.invalid npm run build
  built in 2.04s
```

Middleware order verified by application introspection: security headers, local
request guard, CORS, routing. These results confirm automated checks on this
working tree. They do not establish Git delivery, remote CI success, manual
browser acceptance or production readiness.

Automated commands executed for the 2026-11-27 F-02 Origin-parser hardening:

```text
cd backend && .venv/bin/python -m pytest -q --no-header tests/test_local_request_guard.py
  48 passed, 1 warning in 0.56s

cd backend && .venv/bin/python -m pytest -q --no-header
  670 passed, 1 warning in 64.04s

cd backend && .venv/bin/ruff check . --no-cache
  All checks passed!

cd backend && .venv/bin/ruff format --check .
  83 files already formatted

cd frontend && npm test
  7 files, 98 tests passed
```

No Host validation, middleware ordering, CORS or authentication change. No
manual browser acceptance is claimed.

### Implemented but not sufficiently verified

| Area | Status | Reason |
|---|---|---|
| Frontend CI job | COMPLETE | Frontend is tracked in Git and the `frontend` job runs on every push; run 47769571840 on `main` (2026-12-07) is green with 11 successful steps: checkout, delivery/toolchain guard, npm ci, unit tests, TypeScript check, production build, dependency audit and the acceptance summary |
| Clean-checkout installation reproducibility | NEEDS REVIEW | Source export was tested in earlier correction passes; the frontend is now Git-delivered and CI-validated, so the remaining work is a local fresh-clone walkthrough |
| Manual end-to-end browser acceptance on final checkout | NEEDS REVIEW | Browser checks were performed in earlier passes, but not on a final Git-delivered, authentication-free checkout |

### Incomplete work

| Area | Status | Detail |
|---|---|---|
| F-02 frontend Git delivery | COMPLETE | Closed 2026-12-08: `git ls-files frontend` returns 66 tracked files with no `node_modules`, `dist`, `.env`, cache or `tsbuildinfo` entry; delivered through merged PRs #17, #26 and #27 |
| F-03 frontend CI activation | COMPLETE | Closed 2026-12-08: `frontend` CI job green on `main`, run 47769571840 (2026-12-07), 11/11 steps including install, unit tests, tsc, build and dependency audit |
| F-04 CORS DELETE | DEFERRED | No current cross-origin DELETE requirement |
| F-07 bounded intel DNS | COMPLETE | Closed 2026-12-04: resolution runs on a bounded pool and the caller waits at most `PHISHGUARD_INTEL_TIMEOUT_SECONDS`; late answers are discarded. Architecture §16.2; regression test fails on the unbounded path |
| F-08 `original_filename` | DEFERRED | No trusted source from raw `.eml`; current null behavior preserved |
| F-11 deployed headers / HSTS | DEFERRED | Requires real HTTPS termination layer |
| F-16 container images / image scanning | DEFERRED | Architecture §16.9 defers application containers |
| Vulnerability reporting channel | NOT STARTED | `docs/SECURITY.md` §14 states no private channel exists |
| Contribution process | NOT STARTED | README states no process is defined |
| License identity | NOT STARTED | `LICENSE` contains `[COPYRIGHT HOLDER]` placeholder |
| Automated browser/E2E suite | NOT STARTED | No Playwright suite exists |
| Frontend lint script | NOT STARTED | No lint script in `frontend/package.json` |
| mypy / Bandit checks | NOT STARTED | Tools not installed; no result claimed |
| Production deployment | NOT STARTED | No domain, TLS, secrets, database provisioning or storage |

### Blocked work

Blocked items require an owner decision or action. Do not work around them with fake files, skipped CI steps or Git staging.

1. Production deployment — supply real hostnames, TLS termination, secrets, PostgreSQL and persistent evidence storage.

### Unknown or unverified work

- Any live threat-intelligence or NVIDIA NIM provider call. Tests use mocks and
  fixtures. (Exception: OTX and VirusTotal were called live on 2026-12-16 while
  validating the digest-reputation work — see `docs/ARCHITECTURE.md` §26–27.
  Every other provider path is still mock-only.)
- Non-latin font rendering; only latin OFL subsets are self-hosted.
- Production CSP violation profile; CSP remains report-only.

---

## C. Remaining delivery phases

These are proposed delivery phases. They do not renumber or rewrite historical milestones.

### Phase 1 — Milestone 2.3 Completion

Goal: finish outstanding acceptance and delivery closure for Milestone 2.3.

- Reconcile F-02 and F-03 (closed 2026-12-08, see the F-02/F-03 rows above).
- Record the owner-approved 2026-11-27 local-use authentication change and verify it on the final checkout.
- Record formal disposition of deferred Low/Informational findings.
- Verify architecture and implementation consistency after the F-10 amendment.
- Confirm backend, frontend and CI behavior on a Git-delivered checkout.
- Confirm evidence-handling requirements with tests and manual evidence.
- Complete the project-wide acceptance checklist.

Exit criteria: no release-blocking Milestone 2.3 finding open; frontend tracked; CI green; final acceptance recorded.

### Phase 2 — Application Verification and Release Readiness

Goal: prove the application works as a deliverable, not only as source.

- Re-run automated tests on the delivered checkout.
- Perform manual end-to-end testing from startup through report.
- Verify local access without login or token and the absence of browser persistence.
- Verify upload, parsing, malformed input and forensic boundaries.
- Verify deterministic detection, risk scoring and explainability.
- Verify evidence integrity, tombstone deletion and recovery behavior.
- Verify error states and failure handling.
- Verify security headers, CSP, CORS, dependency audits and artifact hygiene.
- Verify installation and configuration instructions from a clean checkout.

Exit criteria: automated checks green, manual checklist complete, no unexplained discrepancy.

### Phase 3 — Final Release and Project Closure

Goal: prepare release material and define final acceptance.

- Resolve or formally accept all remaining findings.
- Finalize README, SECURITY, DEVELOPMENT, DATABASE and architecture references.
- Prepare a reproducible demonstration using synthetic evidence.
- Capture relevant screenshots without real email content or secrets.
- Complete final acceptance checklist.
- Prepare release notes.
- Define owner-approved tag/release criteria.

Exit criteria: owner sign-off, final checklist complete, release notes and demo available, tag criteria approved. No public deployment is implied.

---

## D. Detailed task checklist

Priorities: CRITICAL blocks release or evidence integrity; HIGH blocks acceptance; MEDIUM affects readiness or quality; LOW is nonessential.

### Phase 1 tasks

| ID | Task | Status | Priority | Dependencies | Acceptance criteria | Verification method |
|---|---|---|---|---|---|---|
| R-01 | Deliver `frontend/` through Git | COMPLETE | CRITICAL | Owner authorization | All tracked frontend files present; no `node_modules`, `dist`, `.env`, caches or `tsbuildinfo` staged | Merged PRs #17, #26, #27; `git ls-files frontend` returns 66 files, 0 under `node_modules`; `git status --short` clean of stray frontend artefacts |
| R-02 | Activate frontend CI after delivery | COMPLETE | HIGH | R-01 | Frontend job runs npm ci, tests, tsc, build, audit; guard reports tracked state | GitHub Actions run 47769571840 on `main` (2026-12-07): the `frontend` job is green, 11/11 steps including install, unit tests, TypeScript check, production build and dependency audit |
| R-03 | Record dispositions for F-04, F-07, F-08 | NEEDS REVIEW | MEDIUM | Owner review (F-07 closed 2026-12-04) | Each finding marked accepted, deferred with rationale, or scheduled | Review finding matrix and owner decision note |
| R-04 | Confirm F-10 architecture amendment | COMPLETE | LOW | None | §7.3, §9.1, §9.6 and §20.3 describe descriptor-anchored no-overwrite publication; revision number unchanged | Architecture diff and final hash in F-10 review package |
| R-05 | Maintain reproducible source archive | COMPLETE | MEDIUM | None | `--repo-root` supported; default root derived from script; deterministic hashes; required files included | `backend/scripts/build_source_archive.py`; 4 packaging tests |
| R-06 | Confirm evidence lifecycle semantics | COMPLETE | HIGH | None | Streaming write, re-read verification, tombstone-first deletion, post-commit unlink, orphan retention verified | Source inspection; evidence store and integration tests |
| R-07 | Confirm security-header deployment boundary | NEEDS REVIEW | HIGH | Deployment layer decision | Local headers correct; HSTS and enforcing CSP assigned to real HTTPS terminator | Header tests; deployment configuration review |
| R-08 | Confirm backend CI lockfile and Dependabot | COMPLETE | MEDIUM | None | CI installs from `requirements.lock.txt`; npm and Docker entries present | Workflow/config inspection; prior validation evidence |
| R-09 | Re-run full acceptance on final checkout | NEEDS REVIEW | HIGH | R-01, R-02 | Backend 634 tests, frontend 101 tests, lint, build, audit all green on delivered checkout | Execute commands in Section B |
| R-10 | Complete project-wide acceptance sign-off | NEEDS REVIEW | HIGH | R-01–R-09 | Final verdict recorded; all blocking findings closed or accepted | Acceptance checklist |

### Phase 2 tasks

| ID | Task | Status | Priority | Dependencies | Acceptance criteria | Verification method |
|---|---|---|---|---|---|---|
| R-11 | Backend automated suite | COMPLETE | HIGH | None | Full pytest green, including integration tests | Executed: 634 passed |
| R-12 | Frontend automated suite | COMPLETE | HIGH | None | Vitest, TypeScript and production build green | Executed: 101 tests; tsc/build exit 0 |
| R-13 | Dependency and artifact audits | COMPLETE | MEDIUM | None | npm audit clean; pip-audit clean with local-package limitation disclosed | npm audit executed here; pip-audit evidence from earlier review packages, not re-run here |
| R-14 | Manual end-to-end browser workflow | NEEDS REVIEW | HIGH | R-01, running local stack | Upload synthetic `.eml`, retrieve report, verify score/signals/missing evidence, clear session | Manual browser checklist in Section E |
| R-15 | Local access checks | NEEDS REVIEW | HIGH | R-01 | Frontend opens without login; API works without token; obsolete `Authorization` header not required; no browser persistence | Automated local-access tests plus manual reload test |
| R-16 | Upload and parsing safety | COMPLETE | HIGH | None | 10 MiB cap, raw body, malformed MIME/base64/QP cases pass safely | Backend parser and store tests |
| R-17 | Detection and scoring explainability | COMPLETE | HIGH | None | Every signal has reason; unevaluated contributes 0; bands and engine version stable | Score/signal tests and report inspection |
| R-18 | Evidence integrity and lifecycle | COMPLETE | HIGH | None | SHA-256 verify, integrity endpoint, check script, tombstone deletion, audit retention | Evidence store, integration and recovery-script tests |
| R-19 | Error handling and recovery | COMPLETE | MEDIUM | None | 404/409/413/415/422/500 fixed bodies; startup cleanup and orphan behavior tested | Main, ingestion and integration tests |
| R-20 | Security-control verification | COMPLETE | MEDIUM | None | Headers, CSP, CORS, SSRF guard, no raw body/paths/secrets in responses | Source inspection and prior runtime evidence |
| R-21 | Verify install/config documentation | NEEDS REVIEW | HIGH | R-01 | Clean checkout reaches running app using documented commands | Fresh clone/export walkthrough |
| R-22 | Application container images | NOT STARTED | LOW | Owner decision | Only if required by deployment scope; non-root, pinned base, read-only root | Architecture §16.10 and §13 of SECURITY.md |
| R-23 | Establish vulnerability reporting channel | NOT STARTED | MEDIUM | Owner decision | Private channel documented in SECURITY.md §14 | Documentation review |
| R-24 | License identity and contribution process | NOT STARTED | LOW | Owner decision | LICENSE placeholder replaced; contribution path defined | Documentation review |

### Phase 3 tasks

| ID | Task | Status | Priority | Dependencies | Acceptance criteria | Verification method |
|---|---|---|---|---|---|---|
| R-25 | Resolve all release-blocking findings | BLOCKED | HIGH | R-01–R-03, owner sign-off | No Critical/High blocker open | Final finding matrix |
| R-26 | Final documentation review | NEEDS REVIEW | MEDIUM | R-09, R-21 | Current docs match implementation; historical docs marked as history | Consistency checklist |
| R-27 | Reproducible demonstration and screenshots | NOT STARTED | MEDIUM | R-14 | Synthetic `.eml` demo from clean local setup; screenshots contain no secrets or real mail | Demo script/manual run and screenshot review |
| R-28 | Final acceptance checklist | NOT STARTED | HIGH | R-25, R-26, R-27 | Every Definition of Done item satisfied or explicitly waived by owner | Signed checklist |
| R-29 | Release notes | NOT STARTED | MEDIUM | R-28 | Capabilities, known limits, setup steps and verification evidence recorded | Release-note review |
| R-30 | Define tag/release criteria | NOT STARTED | HIGH | Owner approval | Clear criteria for version tag; no Git action taken in roadmap | Document review |
| R-31 | Decide deferred findings | NEEDS REVIEW | MEDIUM | Owner review (F-07 closed; trusted auth-results ingestion deferred by owner 2026-12-04, architecture §16.2) | F-04, F-07, F-08, F-11, F-16 accepted or scheduled | Decision record |
| R-32 | Production deployment decision | NOT STARTED | CRITICAL | Real infrastructure, owner approval | Separate authorization; not part of source release | Deployment checklist, not executed here |
| R-33 | Prepare owner-only Git delivery plan | COMPLETE | HIGH | R-01 | Frontend delivered through Git with R-01/R-02 evidence; no further `git add` performed for unrelated local tooling | `git ls-files frontend` (66 tracked); CI run 47769571840 |
| R-34 | Remove application-level bearer authentication | COMPLETE | HIGH | Owner approval | Auth module/dependency/handler/config/bootstrap script and auth-only tests removed; frontend opens without login; localhost binding, CORS, headers, upload, parser, SSRF and evidence controls unchanged; dated architecture record added | Backend 622 tests, frontend 98 tests, Ruff/format, tsc, build, alembic check, pip-audit and npm audit executed here; source inspection |
| R-35 | F-01 Host-header validation | COMPLETE | HIGH | Owner approval | Real Host header parsed as authority; `127.0.0.1`, `localhost` and `[::1]` accepted only on configured port; duplicate, malformed, arbitrary and attacker-suffix authorities rejected; forwarded-host headers ignored; rejected requests never reach state-changing logic | Focused guard tests, full backend suite and source inspection |
| R-37 | Mailbox ingestion over IMAPS | IMPLEMENTED | HIGH | Owner approval | Disabled by default; XOAUTH2 or app password; cursor + digest dedupe; audited skips; trusted auth evidence only from a validated provider | 27 trust tests, 14 transport tests, 12 polling tests, 4 end-to-end scoring tests, list-endpoint tests; mocked IMAP only |
| R-38 | Provider validation for authentication trust | COMPLETE (Gmail only) | HIGH | None for Gmail; a real mailbox for any other provider | **Gmail verified 2026-12-07 on real mail.** (1) External message from `hermes676@agentmail.to` ingested; Gmail wrote its own topmost header (`mx.google.com; dkim=pass; spf=pass; dmarc=pass p=REJECT`); report showed `auth_results_verified` at 0 points, `auth_status: verified`. (2) Forged-header probe: `Authentication-Results: mx.google.com; …; dmarc=fail` was present in the copy AgentMail actually sent (verified in the raw MIME) and **absent** from the message Gmail delivered — the delivered message carried exactly one AR header, Gmail's own. (3) PHISHGUARD scored that message 0 with no `dmarc_fail`, i.e. it trusted Gmail's header and ignored the forgery. Repeat probe with a forged `dmarc=pass`: same result. Every other provider remains unverified until it gets its own run | Raw MIME on both sides, report JSON, `docs/MAILBOX-CHECKLIST.md` |
| R-36 | F-02 server-side Origin validation | COMPLETE | MEDIUM | Owner approval | State-changing methods accept only explicit CORS origins; `Origin: null`, malformed, wrong scheme/port and subdomains rejected; Origin parsing rejects any whitespace and duplicate Origin headers; missing Origin supported for local non-browser clients; rejections precede route logic | Focused guard tests, full backend suite and source inspection |
| R-39 | Signal categories for Detection Findings | COMPLETE | LOW | Spec `docs/SPECS/0001-signal-category.md` approved | One `SIGNAL_CATEGORY` lookup table (28 ids); `Signal.category` computed from the id; report endpoint returns `category`, `null` for rows written before categories; no migration; frontend chip filter, default "All"; per-signal timestamps rejected | Backend 808 tests, frontend 204 tests, tsc, build, ruff; architecture record §20 |

### Task counts

```text
By status:
  COMPLETE       20   (19 plain COMPLETE + R-38, which is complete for Gmail only)
  IMPLEMENTED     1   (R-37 mailbox ingestion, pending provider runs)
  IN PROGRESS     0
  NOT STARTED     8
  BLOCKED         1   (R-25, waiting on R-03/R-07/R-09/R-10 and owner sign-off)
  NEEDS REVIEW    9
  TOTAL          39

By priority:
  CRITICAL        2
  HIGH           21
  MEDIUM         12
  LOW             4
  TOTAL          39
```

Counts re-derived from the task table on 2026-12-08 after R-01, R-02 and R-33 were
closed; the previous tally claimed 36 rows and counted IMPLEMENTED as 0 while the
table held 38 rows including R-37. R-39 was added 2026-12-10 (signal categories).

---

## E. Manual testing checklist

Use only synthetic email evidence. Never use real phishing mail, real credentials or live provider calls.

### 1. Application startup

- Start PostgreSQL on `127.0.0.1:5434` with the documented Compose service.
- Create and migrate `phishguard_test` if running integration-style checks.
- Start backend from `backend/`.
- Start frontend from `frontend/` with `npm run dev`.
- Expected: frontend loads; `/health` and `/api/v1/health` respond.
- Status to verify: NEEDS REVIEW on final delivered checkout.

### 2. Frontend accessibility

- Load the app at `127.0.0.1:5173`.
- Confirm upload control, UUID lookup and report panel are reachable by keyboard.
- Check labels, focus order and readable contrast.
- Test desktop and narrow/mobile viewport.
- Status: NEEDS REVIEW; no automated accessibility suite exists.

### 3. Local access

- Confirm the frontend opens directly in the main interface with no login or token field.
- Confirm upload and report lookup work without an `Authorization` header.
- Confirm an obsolete `Authorization` header is neither required nor trusted.
- Confirm the backend is bound to `127.0.0.1` by default.
- Authorization scope: no application authentication exists. Operating-system access control is the boundary; no roles, accounts or tenants exist.

### 4. Email submission

- Upload a synthetic `.eml`.
- Confirm raw body upload, not multipart.
- Confirm size below 10 MiB accepted.
- Confirm oversized body rejected.
- Confirm wrong content type rejected.
- Expected: evidence UUID returned.

### 5. Email parsing

- Upload plain text, multipart, malformed MIME and malformed base64/quoted-printable fixtures.
- Confirm status/metadata endpoints show parsed metadata and defect counts.
- Confirm raw body is never returned by any endpoint.
- Confirm malformed body content does not become trusted text or links.

### 6. Header analysis

- Upload fixture with forged `Authentication-Results`.
- Confirm report lists `auth:spf_dkim_dmarc` as missing evidence.
- Confirm no SPF/DKIM/DMARC pass or fail claim appears.
- Confirm sender-claimed header values are not treated as verified facts.

### 7. URL and attachment analysis

- Upload fixture with embedded URLs and attachment metadata.
- Confirm links are shown as text and are not clickable external links.
- Confirm no request is made to extracted URLs.
- Confirm attachment filename, declared type, detected type, size and digest only.
- Confirm no preview, download, decompression or execution occurs.
- Confirm a digest found in provider pulses appears as a scored attachment
  finding, and that a zero-pulse or absent record stays unscored and does not
  read as benign.
- With VirusTotal enabled, confirm the request carries the SHA-256 digest and
  no file byte, that a multi-engine hit appears as one scored finding naming
  the engine count, and that a digest with no provider record stays unscored.

### 8. Threat detection

- Run fixtures that trigger header, URL, attachment and date signals.
- Confirm each signal has identifier, severity, contribution and reason.
- Confirm provider failures appear as missing intelligence and do not fail the report.

### 9. Risk scoring

- Confirm score equals sum of evaluated contributions, clamped 0–100.
- Confirm band boundaries: 0–24 low, 25–49 medium, 50–79 high, 80–100 critical.
- Confirm engine version is shown and stable.
- Confirm repeated analysis of same input yields same deterministic result.

### 10. Investigation results

- Load report by UUID.
- Confirm score, band, signals, missing evidence, intelligence and narrative status render.
- Confirm AI narrative is marked unavailable/disabled/failed when not configured.
- Confirm narrative does not alter deterministic fields.

### 11. Evidence integrity

- Call integrity endpoint for stored evidence.
- Run `scripts/check_evidence.py`.
- Confirm registered file shows `verified=true`.
- Simulate missing file and digest mismatch using copies, not production evidence.
- Confirm mismatch creates integrity failure behavior and does not silently replace bytes.

### 12. Evidence deletion and failure handling

- Delete a synthetic evidence record.
- Confirm tombstone status, audit event, parsed-data removal and file unlink.
- Confirm report returns 404 after deletion.
- Confirm metadata/attachments behave as documented for deleted evidence.
- Confirm startup cleanup can retry pending file removal.
- Confirm orphan files are reported, never auto-deleted.

### 13. Local access control

- Confirm no application token is required by any local endpoint.
- Confirm CORS allows only explicit origins and no wildcard.
- Confirm localhost binding blocks remote exposure by default.
- Note: no multi-user authorization exists; do not test for roles.

### 14. Error handling

- Invalid UUID: 422 fixed body with no input echo.
- Unknown UUID: 404 fixed body.
- Report before analysis: 409.
- Oversized upload: 413.
- Wrong media type: 415.
- Simulated server error: 500 fixed body and class-only log entry.

Unavailable functionality: no attachment download, no URL visiting, no mailbox integration, no user accounts, no remediation actions, no multi-tenant service.

---

## F. Definition of Done

PHISHGUARD is complete when all of the following hold.

1. Core workflow works: raw `.eml` upload, safe parsing, deterministic report and frontend display.
2. Backend and frontend integration works on a Git-delivered checkout.
3. Local access works without login or token; obsolete `Authorization` headers are not required.
4. Authorization scope is honest: no application authentication; operating-system access control is the boundary; no false claim of roles or tenants.
5. Malformed email input is handled without execution, raw-body exposure or trusted partial decode.
6. Threat findings are explainable: each signal has a reason; unevaluated signals contribute zero; missing evidence is visible.
7. Evidence integrity and lifecycle requirements are satisfied: verification, tombstone deletion, audit retention, orphan safety and recovery behavior.
8. Critical and High release blockers are resolved or formally accepted by the owner.
9. Automated tests pass: backend full suite, frontend tests, TypeScript, build, lint, format, audits and migration check.
10. Manual acceptance checklist is complete on the final checkout.
11. Installation and configuration documentation reproduce a working local stack from a clean checkout.
12. Documentation reflects actual implementation; historical documents are clearly marked.
13. A synthetic-evidence demonstration can be performed reliably.
14. Release notes and final acceptance record exist.
15. Owner-approved release/tag criteria are met. No deployment is required for completion.
16. `roadmap.md` is current: statuses, evidence, task counts and dependencies reflect the delivered checkout, and its checksum is included in the milestone closure package.
17. The 2026-11-27 local-use authentication change is recorded in the authoritative architecture and this roadmap; localhost binding and all non-authentication security controls remain intact.
18. The 2026-11-27 F-01/F-02 localhost request guard is recorded in the authoritative architecture and this roadmap; rejected Host and browser-Origin requests cannot reach state-changing handlers.

---

## G. Out-of-scope and feature freeze

PHISHGUARD is maintained by one person. Finish the existing project before adding features.

Unless a demonstrated release blocker requires it, do not introduce:

- Microservices.
- Kubernetes.
- Redis, Celery, message brokers or distributed queues.
- Additional background workers.
- Additional databases.
- Large observability platforms.
- Major architectural redesigns.
- New product features not required for release.
- User accounts or multi-tenant authorization.
- Attachment sandboxing, preview or download.
- Automatic URL fetching.
- Production hosting changes without explicit owner approval.

After Milestone 2.3 acceptance, prioritize completion, verification and release readiness over new functionality. Record nonessential ideas in a separate post-release backlog. Do not put them into this roadmap.

---

## H. Final completion tracker

| Phase | Status | Remaining Tasks | Completion Criteria |
|---|---|---|---|
| Phase 1 — Milestone 2.3 Completion | IN PROGRESS | R-03, R-07, R-09, R-10, R-25, R-31 | Frontend delivered; CI green; findings dispositioned; architecture and implementation consistent including the 2026-11-27 authentication change and F-01/F-02 localhost guard; final acceptance recorded |
| Phase 2 — Application Verification and Release Readiness | NEEDS REVIEW | R-14, R-15, R-21, R-22, R-23, R-24 | Automated and manual verification complete on delivered checkout; install docs reproducible; security and evidence checks complete |
| Phase 3 — Final Release and Project Closure | NOT STARTED | R-26, R-27, R-28, R-29, R-30, R-32 | Documentation final; demo and screenshots ready; release notes and tag criteria approved; owner sign-off obtained |

No completion percentage or date is asserted. The tracker is complete when every Definition of Done item is satisfied or explicitly waived by the owner.

---

## I. Roadmap maintenance rule

`roadmap.md` at the repository root is the single source of truth for PHISHGUARD's overall completion status. The rules below apply to every future milestone, feature implementation, remediation pass and acceptance activity.

1. **Before starting new work:** inspect this roadmap. Identify relevant objectives, dependencies and acceptance criteria. Record any affected task IDs.
2. **When a milestone is approved:** add or update its entry with scope, tasks, priorities and measurable acceptance criteria. Put new features into an existing or future milestone. Do not silently expand milestone scope.
3. **During development:** update task statuses when implementation or verification evidence changes. Keep implementation evidence separate from independently verified evidence.
4. **When a milestone completes:**
   - Update the task status and phase status.
   - Record completed deliverables.
   - Record automated and manual test evidence actually executed.
   - Record unresolved findings and deferred items.
   - Update overall project status.
   - Recalculate task counts by status and priority.
   - Review remaining milestone dependencies.
   - Update the Definition of Done only where requirements legitimately changed.
5. **Historical preservation:** keep completed milestone records and acceptance evidence. Do not rewrite history to make progress appear better than it was.
6. **Evidence discipline:** never mark a task COMPLETE without supporting evidence. Do not claim a test passed unless it was actually executed.
7. **Closure package:** every milestone closure package must include the updated `roadmap.md`, its SHA-256 checksum and a short summary of roadmap changes.
8. **Git discipline:** do not commit, push, merge or deploy roadmap changes without explicit owner authorization.

### Roadmap change record

```text
2026-11-24 — Established root roadmap.md as canonical source of truth.
             Added canonical-location notice, maintenance rule and DoD item 16.
             Task counts unchanged: 33 total.

2026-11-27 — Recorded owner-approved removal of application-level bearer
             authentication for local single-user use. Added R-34 COMPLETE.
             Task counts: 34 total (COMPLETE 13, IN PROGRESS 1, NOT STARTED 8,
             BLOCKED 3, NEEDS REVIEW 9; HIGH 18). Preserved earlier automated
             evidence and added results executed for this change: backend 622
             passed, frontend 98 passed, Ruff/format, tsc, build, alembic check,
             pip-audit and npm audit passed; api_host printed 127.0.0.1.
             Revised DoD items 3, 4 and 16; added DoD item 17. Updated manual
             checklist and Phase 1 criteria. Documented that network exposure
             needs a separate security review. No Git delivery operation.

2026-11-27 — Recorded owner-approved F-01/F-02 localhost request-guard
             remediation. Added R-35 and R-36 COMPLETE. Task counts: 36 total
             (COMPLETE 15, IN PROGRESS 1, NOT STARTED 8, BLOCKED 3,
             NEEDS REVIEW 9; HIGH 19, MEDIUM 12). Recorded executed results:
             focused guard tests 27 passed, full backend suite 649 passed,
             frontend 98 passed, Ruff/format, tsc, build and alembic check
             passed. Added DoD item 18. Updated SECURITY.md, ARCHITECTURE.md,
             README.md and the authoritative architecture with a dated change
             record. Preserved all unfinished roadmap items and historical
             records. No authentication was reintroduced. No Git delivery
             operation.

2026-11-27 — F-02 Origin-parser hardening. Origin parsing rejects any
             whitespace (leading, trailing or embedded) before `urlsplit()`, and
             raw ASGI Origin inspection rejects duplicate identical or
             conflicting Origin headers. Missing Origin still works for local
             non-browser clients. Added regression tests. Recorded executed
             results: focused guard tests 48 passed, full backend suite 670
             passed, frontend 98 passed, Ruff/format passed. No Host
             validation, middleware ordering, CORS or authentication change. No
             Git delivery operation.

2026-12-08 — Reconciled R-01, R-02 and R-33 with reality: the frontend was
             delivered through Git and CI has validated it on `main`, so the
             BLOCKED reasons recorded for F-02/F-03 were stale. Evidence
             re-executed this session: `git ls-files frontend` returns 66 tracked
             files with 0 under `node_modules`; PRs #17, #26 and #27 are MERGED;
             GitHub Actions run 47769571840 on `main` (2026-12-07) is green with
             the `frontend` job at 11/11 steps (checkout, delivery/toolchain
             guard, npm ci, unit tests, TypeScript check, production build,
             dependency audit, acceptance summary). Task table now holds 38 rows;
             counts corrected to COMPLETE 19, IMPLEMENTED 1, NOT STARTED 8,
             BLOCKED 1, NEEDS REVIEW 9 (the earlier tally said 36 rows and
             IMPLEMENTED 0). Closed F-02 and F-03; trimmed the blocked list and
             Phase 1 dependencies. No code change and no Git delivery operation.
```


2026-12-26 — Website phishing scanner, phases 1-7 COMPLETE (uncommitted,
owner review pending). Plan locked in `docs/SPECS/0002-website-scanner.md`.
Built: storage and URL core (migration 0007), intelligence collector and
deterministic pipeline, hardened opt-in page fetch and page signals (migration
0008), website AI engine and combined score, API + PDF export, frontend route
`#/website` with the Website tab enabled, docs records (`ARCHITECTURE.md` §35,
`SECURITY.md` §16). Evidence executed on 2026-12-26: backend ruff check and
format passed, `alembic check` reported no drift, full backend suite passed
(1088 tests, including website unit/integration/API/PDF tests), frontend
`tsc --noEmit` passed, vitest passed (291 tests, including `WebsitePage` and
updated nav/route tests) and the production build passed. No commit, merge or
push. Live run on 2026-12-26 against the isolated test database with
`PHISHGUARD_WEBSITE_FETCH_ENABLED=true` and AI scoring off (the AI provider
was unreachable in this environment, and a previous attempt with AI on
correctly failed with `preflight_blocked`): scanned `https://example.com` from
the Website page. The scan completed, the page fetched (HTTP 200, title
"Example Domain"), the UI showed the report with the URL defanged and no
links, and `page_evidence` was stored. Observation for owner review: OTX
returns 24 pulses plus a whitelist marker for example.com, so the
deterministic score is 0 (low) but the intel-hit override sets the combined
band to high. The fetcher switch stays false by default until the owner
enables it.

2026-12-26 — E2E browser test on the website scanner (dev database migrated to
head): invalid URL message, scan with AI available (`coverage=both`),
Phishing label with audit event, history filter, full report dialog with page
evidence, PDF fetch (200, valid `%PDF-` header) and soft delete passed. The
test found one defect: the CORS preflight for DELETE returned 400 because
`allow_methods` lacked DELETE, so history delete showed "Cannot reach the local
service". Fixed in `backend/app/main.py`; covered by
`test_approved_origin_can_preflight_delete_for_website_history` in
`backend/tests/test_main.py`. A second browser run on the isolated test
database with `PHISHGUARD_WEBSITE_FETCH_ENABLED=true` and AI scoring off
scanned `https://example.com`: page fetched (HTTP 200, title "Example Domain"),
page evidence shown in the full report with no links and no raw URL, PDF fetch
200, and cleanup delete 200. Backend baseline is now 1089 passed.

2026-12-26 — Owner decision: all website scanner features are on by default.
`PHISHGUARD_WEBSITE_FETCH_ENABLED` and `PHISHGUARD_VT_URL_ENABLED` now
default to true in `backend/app/core/config.py`; set either to false to turn it
off. Updated `.env.example`, `AGENTS.md`, `docs/ARCHITECTURE.md` §35/§36,
`docs/SECURITY.md` §16 and `docs/SPECS/0002-website-scanner.md`, and added
config tests for the new defaults and explicit false overrides. Since the VT
URL check is probed by the pre-start guard when enabled, a missing VirusTotal
key blocks a website scan until the key is configured or the switch is false.
Backend checks passed on 2026-12-26: ruff check, ruff format, alembic check and
full pytest **1090 passed**.

2026-12-26 — Owner decision (Option B): a trusted-list marker
(`benign_domain_whitelisted`) cancels the website intelligence-hit override.
The combined score is unchanged and a high score is still high. Non-whitelisted
sites with `url_reputation_hit` or `vt_url_reputation_hit` still get the high
band override, and the credential-harvesting override is unchanged. Recorded in
`docs/ARCHITECTURE.md` §37; tests added in `test_website_ai_score.py`.
Backend checks passed on 2026-12-26: ruff check, ruff format, alembic check and
full pytest **1092 passed**.

2026-12-26 — Deterministic website engine strengthened (owner request: add all
recommended rules). Added URL rules for mixed-script and digit/embedded brand
look-alikes, encoded address tricks, open redirect parameters and suspicious
downloads; domain rules for missing mail records, free hosting platforms and
random-looking labels; page rules for hidden form fields, GET password forms,
many external scripts/frames, cross-domain/IP/shortener redirects, new TLS
certificates and certificate host-name mismatch; and a corroboration bonus when
at least three positive findings from two or more independent groups agree
(skipped for a trusted-list marker). Page fetch now records bounded redirect,
resource and TLS certificate facts after normal TLS verification. New fields
are declared in the fetch record, API schema, report snapshot, PDF and frontend
(`redirect_count`, `hidden_field_count`, `has_password_get_form`,
`external_script_count`, `iframe_count`, `tls_issuer`, `tls_cert_age_days`,
`tls_hostname_mismatch`). Recorded in `docs/ARCHITECTURE.md` §38 and
`docs/SECURITY.md` §16. Checks passed on 2026-12-26: ruff check, ruff format,
alembic check, backend pytest **1106 passed**, frontend `tsc --noEmit`,
vitest **292 passed**, production build. Browser E2E on an isolated test
backend (page fetch on, AI off, provider lookups off): scanned `example.com`
(score 0 low, page fetched, full report showed TLS issuer and certificate age,
page load counts, defanged URL, no links, PDF export 200); scanned the crafted
URL `https://paypa1.com/account/login/invoice.zip?next=https://evil.test/`
(score 57 high, four signals: lookalike, credential path, open redirect,
suspicious download; defanged URL, no links). No commit, merge or push.

2026-12-26 — Website AI coverage expanded (owner request). The fixed `wai_*`
table now has 68 findings in 8 groups, policy 1.1.0: credential harvesting (10),
social engineering (6), brand and identity impersonation (8), deceptive content
(12), technical evasion (6), payment and financial fraud (8), advanced phishing
(12) and a new visual impersonation group (6). Cap (25), weights, strict schema,
prompt boundary, overrides and the database model are unchanged. Recorded in
`docs/ARCHITECTURE.md` §39. Checks passed on 2026-12-26: ruff check, ruff format,
alembic check, backend pytest **1107 passed**, frontend `tsc --noEmit`, vitest
**292 passed**, production build. E2E on an isolated test backend and frontend
with a local fake OpenAI-shape provider and the operator settings file isolated:
scanned `example.com` (deterministic 0 low, AI policy 1.1.0, AI added 25 capped,
combined 25 medium) and the crafted paypa1 URL (deterministic 57 high, AI added
25 capped, combined 82 critical, `wai_visual_brand_clone` halved from 9 to 5 by
the shared `lookalike_domain` signal). API report and PDF (200) carried the new
findings and `visual_impersonation` category; browser report showed the four new
findings, defanged URL and no links. Operator settings file unchanged. No commit,
merge or push.

2026-12-28 — Advanced static analysis, Phase 1 (owner request). Added
`website_static.py` for bounded text-only HTML/CSS/JavaScript inspection. Page
evidence now includes hidden auth-form flags, field counts, hidden/off-screen/
tiny elements, external frames/stylesheets, event handlers, script encoding/eval/
dynamic-load/redirect/cookie/credential indicators, normalized extracted URLs,
image reference metadata and structured resource relationships. Ten new guarded
deterministic page rules added (fixed weights; existing weights unchanged); AI
prompt and evidence include bounded static facts as untrusted data. New fields
are declared in the fetch record, API schema, report snapshot, PDF and frontend
report. No new dependency, browser execution, script execution, extracted URL
fetch, image download or database migration. Recorded in
`docs/ARCHITECTURE.md` §42 and `docs/SECURITY.md` §16. Checks passed on
2026-12-28: ruff check/format, alembic check, backend pytest **1155 passed**,
frontend `tsc --noEmit`, vitest **293 passed**, production build. In-process
parser timing: 11.7 KB page median 3.71 ms; 32.1 KB inline-heavy page median
10.24 ms; no extra network request. No commit, merge or push.

2026-12-28 — Visual intelligence, Phase 2 (owner request). Added
`website_visual.py`: guarded per-hop image GETs for relevant Phase 1 image
references (img, CSS background, Open Graph, embedded data URIs, SVG
references), Pillow format/pixel/decompression-bomb checks, perceptual hashing,
fixed brand vocabulary with optional local reference-logo comparison and
supporting colour checks, and local Tesseract OCR with line boxes/confidence.
Five guarded deterministic rules added under the new `image` category (brand
impersonation 15, credential request 15, payment request 12, security alert
10, suspicious instruction 10); existing weights, thresholds and AI policy
1.2.0 unchanged. Evidence lives in existing JSONB `visual_analysis` (no
migration) and is exposed in API, report, PDF and frontend as plain text with
no links or image rendering. No browser, JavaScript execution or webpage
rendering; AI receives bounded OCR/brand text as untrusted data, never image
bytes. Pillow 13.0.0 is declared directly (already in lock) and local
Tesseract 5.3.4 is a system prerequisite. Recorded in
`docs/ARCHITECTURE.md` §43 and `docs/SECURITY.md` §16. Checks passed on
2026-12-28: ruff check/format, alembic check, backend pytest **1215 passed**,
frontend `tsc --noEmit`, vitest **293 passed**, production build. Timing:
720x260 login image median 128 ms; blank image with rotation retries 356 ms;

2026-12-28 — Visual intelligence Phase 2 gap closure (owner request). Added
bounded local `layout`, `typography` and `interface_appearance` observations to
`website_visual.py` from decoded pixels (max 256 px per side) and OCR line
boxes mapped back to original coordinates. No browser, renderer, script
execution or image-input model. Values feed existing image rule reasons and the
untrusted AI visual evidence block; weights, thresholds and AI policy 1.2.0 are
unchanged. API, PDF and frontend show the new plain-text fields. Checks passed
on 2026-12-28: ruff check/format, alembic check, backend pytest **1220 passed**,
frontend `tsc --noEmit`, vitest **293 passed**, production build. Recorded in
`docs/ARCHITECTURE.md` §44 and `docs/SECURITY.md` §16.

one OCR pass about 136 ms. No commit, merge or push.
