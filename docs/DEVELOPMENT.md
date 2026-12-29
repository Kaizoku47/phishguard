# PHISHGUARD Development Guide

> **Status: implementation through Milestone 2.3.9.** Backend, five-table
> database, parsing, deterministic analysis, threat intelligence, optional AI
> agent and React frontend exist. Sections 1–11 describe repository conventions;
> section 12 records the configuration the code enforces for a local install.
> Where earlier wording describes "planned" tooling, the implemented toolchain
> is: Ruff, pytest, Vitest, TypeScript, Alembic and pip-audit. Authoritative
> design: `PHISHGUARD-Milestone-2.3-Architecture-Design-Revision-5.2.2.md`.
> Redis, Celery, queues, background workers, mypy, Bandit, ESLint and Playwright
> are not in use. The frontend is tracked in Git; finding F-02 closed on
> 2026-12-08.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Getting started](#2-getting-started)
3. [Repository layout](#3-repository-layout)
4. [Branching and commits](#4-branching-and-commits)
5. [Environment and secrets](#5-environment-and-secrets)
6. [Planned toolchain](#6-planned-toolchain)
7. [Continuous integration](#7-continuous-integration)
8. [Third-party skills and licensing](#8-third-party-skills-and-licensing)
9. [Git identity and privacy](#9-git-identity-and-privacy)
10. [Planned test strategy](#10-planned-test-strategy)
11. [Troubleshooting](#11-troubleshooting)
12. [Production configuration and deployment readiness](#12-production-configuration-and-deployment-readiness)

---

## 1. Prerequisites

Expected local versions:

| Tool | Version | Why |
|---|---|---|
| Python | 3.12 or newer | Backend runtime; 3.12 is the tested baseline |
| Node.js | 20 or newer | Frontend toolchain |
| Docker Engine | current | Containerised development stack |
| Docker Compose | v2 plugin, invoked as `docker compose` | The v1 `docker-compose` script is retired |
| PostgreSQL | 16 | Local database, or the containerised service |
| Git | 2.40 or newer | Branching, hooks and filters |

Nothing above is installed by this repository.

## 2. Getting started

```bash
git clone <repository-url> phishguard
cd phishguard
cp .env.example .env
```

Then edit `.env` and replace every placeholder. `.env` is ignored by git; do not
commit a filled-in copy.

There is no build step yet. The application will be added in later milestones.

## 3. Repository layout

```
phishguard/
├── .github/
│   ├── workflows/ci.yml    # hygiene, secret scanning, Dependabot config check
│   └── dependabot.yml      # GitHub Actions ecosystem only
├── docs/
│   ├── ARCHITECTURE.md     # components, data flow, scoring, agent
│   ├── SECURITY.md         # threat model and security requirements
│   └── DEVELOPMENT.md      # this document
├── .opencode/              # local OpenCode and ECC configuration (see below)
├── .env.example            # documented environment variables, placeholders only
├── .gitignore
├── PHASE2-ARCHITECTURE.md  # Phase 2 planning record
└── README.md
```

Directories that will be added as milestones land: `backend/`, `frontend/`,
`tests/`.

`.opencode/` is a working tool configuration, not application code. Its skills
directory is excluded from version control; see
[section 8](#8-third-party-skills-and-licensing). Machine-specific state,
credentials and backups under `.opencode/` are excluded too. Today **no file
under `.opencode/` is tracked**: the whole directory stays local until its
contents are reviewed for redistribution.

## 4. Branching and commits

`main` is the default branch and must stay deployable. Work happens on short
lived branches merged by pull request.

| Kind | Pattern | Example |
|---|---|---|
| Feature | `feat/<slug>` | `feat/email-ingestion` |
| Fix | `fix/<slug>` | `fix/ssrf-redirect-bypass` |
| Documentation | `docs/<slug>` | `docs/runbook` |
| Chore | `chore/<slug>` | `chore/ci-node-version` |

Commit messages follow Conventional Commits:

```
<type>(<scope>): <subject>

[optional body: why, not what]

[optional footer: refs, breaking change]
```

Types in use: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`,
`perf`, `ci`, `revert`.

Rules:

- Subject in the imperative mood, no trailing period, roughly 50 characters.
- One logical change per commit.
- Explain the reason in the body when the reason is not obvious from the diff.
- Never commit secrets, evidence files, `node_modules`, build output or local
  environment files.

## 5. Environment and secrets

- `.env.example` documents every variable name the application reads, with a
  placeholder value. It is the single source of truth for configuration keys.
- `.env` is local, ignored, and never committed.
- Generate secret values locally:

  ```bash
  openssl rand -hex 32
  ```

- Current CI uses synthetic, non-production values and forbids workflow
  references to repository secrets; fork pull requests receive no secrets. A
  future deployment workflow must scope encrypted secrets and keep them out of
  fork pull-request runs.
- If a credential is ever committed, rotate it first, then remove it from
  history. Removal alone does not undo the exposure, because a public repository
  is copied and indexed.

## 6. Planned toolchain

Not yet configured. Listed so conventions are decided before code lands.

**Backend**

| Concern | Tool |
|---|---|
| Package and project metadata | `pyproject.toml` |
| Linting and formatting | Ruff (lint and format) |
| Type checking | mypy in strict mode for application code |
| Tests and coverage | pytest, pytest-cov |
| Security linting | Bandit |
| Dependency audit | pip-audit |

**Frontend**

| Concern | Tool |
|---|---|
| Package manager | npm |
| Linting and formatting | ESLint and Prettier |
| Type checking | TypeScript `tsc --noEmit` |
| Tests | Vitest, Testing Library |
| End-to-end tests | Playwright |

**Style conventions.** Python follows Ruff defaults with a line length of 100;
type hints are required on public functions. TypeScript runs in strict mode with
no implicit any. Shared naming: snake case in Python, camel case in TypeScript,
kebab case for file names in the frontend.

## 7. Continuous integration

The workflow at `.github/workflows/ci.yml` runs these checks:

| Job | What it proves |
|---|---|
| `repository-hygiene` | No evidence or secret files are committed; required files exist; workflows are SHA-pinned and least privilege; no `pull_request_target` |
| `backend` | Python 3.12 install, Ruff lint, Ruff format, unit tests, Alembic migration and sequential PostgreSQL integration tests |
| `secret-scan` | No credential patterns in the current tree or any commit |
| `dependabot-config` | `.github/dependabot.yml` is valid YAML and only lists ecosystems with manifests |

The backend job provisions an isolated PostgreSQL 16 service for its integration
phase. It uses throwaway workflow-local credentials and exposes no repository
secrets. Unit tests run separately before database tests.

Frontend tests, TypeScript checking, production build and `npm audit` run as a
dedicated CI job on every push and pull request. Backend CI
installs from `requirements.lock.txt` and runs `pip-audit` on the frozen closure.
Container scanning is not implemented: no application Dockerfile exists and
container work is deferred under Revision 5.2.2 §16.9. All jobs run with
`contents: read`.

## 8. Database development

Database setup, Docker isolation, migrations, readiness, integration tests,
persistence checks and troubleshooting live in
[docs/DATABASE.md](DATABASE.md). The local service is always scoped explicitly:

```bash
docker compose -p phishguard-dev -f docker-compose.yml up -d postgres
```

The service uses PostgreSQL 16 on `127.0.0.1:5434`, with a dedicated named
volume and network. It does not use Redis in this milestone.

## 8a. AI investigation (NVIDIA NIM testing)

Milestone 2.3.7 adds an optional supplementary agent using NVIDIA NIM directly
with `nvidia/nemotron-3-ultra-550b-a55b` at
`https://integrate.api.nvidia.com/v1`. Obtain an API key from
https://build.nvidia.com/ and set:

```text
PHISHGUARD_AGENT_ENABLED=true
PHISHGUARD_AGENT_PROVIDER=nvidia_nim
PHISHGUARD_AGENT_BASE_URL=https://integrate.api.nvidia.com/v1
PHISHGUARD_AGENT_MODEL=nvidia/nemotron-3-ultra-550b-a55b
PHISHGUARD_AGENT_API_KEY=<your-key>
PHISHGUARD_AGENT_MAX_STEPS=8
PHISHGUARD_AGENT_TIMEOUT_SECONDS=30
```

The agent remains disabled by default. When enabled, a valid key is required and
placeholder values are refused. The key is a `SecretStr`, is never logged, and
is sent only as a Bearer header to the fixed NIM endpoint. Requests use bounded
timeouts and response size, one bounded retry, and honour a valid `Retry-After`
up to 60 seconds; HTTP 429 becomes `quota exceeded` without further retries.
An AI failure never changes the deterministic score, band, signals or engine
version, and never blocks the report.

**Synthetic data only.** During free-tier testing submit only synthetic email
evidence. Never send real confidential mail or personal data to this
development endpoint. User-selectable providers are a future milestone; NIM is
the only implemented provider.

## 8b. Mailbox ingestion (IMAP)

Optional, disabled by default. When enabled, PHISHGUARD pulls mail from your own
mailbox so that the receiving server's SPF/DKIM/DMARC results can be treated as
evidence. Uploading a `.eml` always works and never uses this feature.

```text
PHISHGUARD_MAILBOX_ENABLED=true
PHISHGUARD_MAILBOX_HOST=imap.example.com
PHISHGUARD_MAILBOX_PORT=993              # IMAPS only; 143 is refused
PHISHGUARD_MAILBOX_USER=you@example.com
PHISHGUARD_MAILBOX_AUTH_MODE=password     # or oauth2 (Gmail)
PHISHGUARD_MAILBOX_PASSWORD=<app password>
PHISHGUARD_MAILBOX_OAUTH_ACCESS_TOKEN=    # oauth2 mode only
PHISHGUARD_MAILBOX_FOLDER=INBOX
PHISHGUARD_MAILBOX_AUTHSERV_IDS=mx.google.com
PHISHGUARD_MAILBOX_POLL_SECONDS=60
PHISHGUARD_MAILBOX_MAX_PER_POLL=10
PHISHGUARD_MAILBOX_TIMEOUT_SECONDS=20
```

Notes for operators:

- **Gmail does not accept a normal password.** Use `AUTH_MODE=oauth2` with an
  access token that has the `mail` scope; PHISHGUARD does not perform the OAuth
  flow and does not refresh tokens.
- **`AUTHSERV_IDS` must be exact.** Comma-separated DNS names, no wildcards.
  Gmail writes `mx.google.com`.
- **A configured id is not enough.** Only providers validated in
  `app/services/mailbox/trusted.py` can produce scored evidence. Anything else
  stays "Authentication could not be checked", by design.
- Polling is one cycle at a time. The cursor advances per message, so a restart
  or a transient failure never skips a message, and a digest check prevents a
  duplicate when the folder is re-scanned.
- **A first connection backfills by default**, so the whole folder is collected
  from the oldest message forward. Backfill is paced by
  `PHISHGUARD_MAILBOX_MAX_PER_POLL` and safe to interrupt. Set
  `PHISHGUARD_MAILBOX_IMPORT_HISTORY=false` to start at the newest message
  instead, so a large mailbox does not spend hours crawling its own history
  before reaching today's mail.
- Folder names are sent as IMAP quoted strings, so `[Gmail]/All Mail` and other
  names containing spaces or brackets work.
- The manual, end-to-end checklist lives in
  [MAILBOX-CHECKLIST.md](MAILBOX-CHECKLIST.md).

### Connecting from the web UI

An operator does not have to edit `.env`. Open the workspace, expand
"Connect a mailbox" and enter the mail server, address and app password. The
backend proves the login with one IMAPS connection, then stores it in
`$XDG_CONFIG_HOME/phishguard/mailbox.json` (override with
`PHISHGUARD_MAILBOX_CREDENTIALS_PATH`), mode `0600`, outside the repository, and
starts polling without a restart. `Disconnect` deletes that file and stops the
poller.

The file holds the password in clear text, the same trust level as `.env`; it is
not a vault. Values in `.env` still apply when no stored file exists, and a
stored file overrides them at startup.

## 9. Third-party skills and licensing

`.opencode/` contains a working OpenCode and ECC configuration, including skill
bundles imported from the machine-global ECC installation. The repository is
intended to be public, so licence terms decide what may be published.

Observed position at Milestone 1:

| Skill | Declared licence | Publication position |
|---|---|---|
| `banner-design` | MIT | Permissive; attributable redistribution is permitted |
| `design` | MIT | Permissive; attributable redistribution is permitted |
| `design-system` | MIT | Permissive; attributable redistribution is permitted |
| `ui-styling` | MIT (bundled `LICENSE.txt`) | Permissive; keep the notice |
| `impeccable` | Apache 2.0 | Permissive, requires NOTICE handling; carries a 21 MB prebuilt binary |
| `brand` | None declared | Not published pending confirmation |
| `slides` | None declared | Not published pending confirmation |
| `ui-ux-pro-max` | None declared | Not published pending confirmation |

Decisions taken:

1. `.opencode/skills/` is excluded from version control. Three bundles declare no
   licence, and one vendors a 21 MB platform binary that does not belong in a
   source repository. The local configuration keeps working unchanged.
2. `.opencode/package.json` and `.opencode/package-lock.json` are not required by
   the project. They are retained locally so the existing setup is not disturbed,
   and are excluded from publication. They also pin a dependency declared as
   `file:` and a caret range, so neither would install reproducibly elsewhere.
3. The global ECC installation is a development tool. No ECC code is vendored
   into this repository.
4. Machine-specific OpenCode state is excluded narrow-by-path rather than by
   ignoring `.opencode/` wholesale: `.opencode/auth.json`, `state.json`,
   `ecc-install-state.json`, `*.bak` backups, and the `agents/`, `agent/`,
   `plugins/`, `tools/`, `hooks/` and `mcp-configs/` directories. These can hold
   credentials, install state or personal agent definitions.
5. No file under `.opencode/` is tracked. `.opencode/commands/impeccable.md`
   contains no third-party code, but it invokes a skill that is not published,
   so it is excluded by exact path (`gitignore` rule at
   `.opencode/commands/impeccable.md`). Other commands under the same directory
   remain eligible, so this exclusion does not block future paperwork.

To publish a skill deliberately, in a future milestone:

1. Confirm the upstream licence and its exact terms.
2. If permissive, copy the skill together with its licence and notice files.
3. Add a `THIRD-PARTY-NOTICES.md` entry naming the source, version and licence.
4. Add a narrow negation to `.gitignore` for that one path.
5. Never publish a vendored binary unless it is required at runtime and covered
   by the licence.

## 9. Git identity and privacy

Commits carry an author name and email. A personal address in a public
repository is permanently public, it is scraped, and rewriting history does not
reliably recall copies already taken.

Check the current identity:

```bash
git config user.name
git config user.email
```

If you prefer not to publish a personal address, use the GitHub noreply address
for the account. It has the form `<id>+<username>@users.noreply.github.com`, or
the older `<username>@users.noreply.github.com`. Find the identifier in GitHub
under Settings, Emails.

Set it for this repository only:

```bash
git config user.email "<id>+<username>@users.noreply.github.com"
```

Then confirm before the first commit that no unintended address will appear in
history:

```bash
git log --format='%an <%ae>' | sort -u
```

Once a commit is published, changing the address in configuration affects only
future commits.

## 10. Planned test strategy

| Layer | Target | Notes |
|---|---|---|
| Unit | Analysis modules, scoring, guard | Fast, no network, no database |
| Integration | API endpoints, worker pipeline | Real database in a container, providers mocked |
| Contract | Intel adapters | Recorded responses for each provider shape |
| Security | Guard refusal cases, input validation | One test per refusal rule in `SECURITY.md` |
| End-to-end | Upload to report | Playwright once the frontend exists |
| Fixtures | Sanitized `.eml` samples | Synthetic only; real evidence is never committed |

Tests are written against the security requirements, not only against the happy
path. Every refusal rule in [SECURITY.md](SECURITY.md) should have a test that
proves it refuses.

## 11. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `docker compose` not found | Only the v1 script is installed | Install the Compose v2 plugin |
| CI fails on a SHA-pin check | A workflow uses `@v4` style tags | Pin the full commit SHA and keep the version in a comment |
| CI fails on a hygiene check | An evidence file or `.env` was staged | Remove it, confirm `.gitignore` covers the path, and rotate any credential it contained |
| Secret scan flags a test fixture | A fixture looks like a real credential | Use an obviously synthetic value; never add a real one, even revoked |
| `mailbox poll failed: authentication_failed` | Wrong password, or Gmail used with a password | Use an app password, or `AUTH_MODE=oauth2` with an access token |
| `mailbox poll failed: tls_failed` | Certificate or hostname mismatch | Check `MAILBOX_HOST`; never disable verification, there is no such switch |
| `mailbox poll failed: plaintext_refused` | Port 143 configured | Use IMAPS on 993 |
| Mail arrives but authentication stays unverified | authserv-id not configured, or provider not validated in code | Set `MAILBOX_AUTHSERV_IDS` exactly; only `mx.google.com` is validated today |
| Messages never ingested, cursor stuck at 0 | Folder not selected or empty, or search failing | Check `MAILBOX_FOLDER` spelling (case-sensitive on many servers) and the log reason code |

---

Questions about a requirement should be resolved in the relevant document
rather than in chat, so the reasoning survives. Architecture questions go to
[ARCHITECTURE.md](ARCHITECTURE.md); security requirements go to
[SECURITY.md](SECURITY.md).

---

## 12. Production configuration and deployment readiness

**Scope: local-only.** PHISHGUARD runs on one operator's machine and hosting is
not planned. This section is not a hosting plan: it records the configuration
the code enforces so that a build or a local run stays safe. A hosted deployment
would be a separate decision with its own security review.

No public deployment exists and none is planned. No real frontend or API
hostname has been chosen. Every hostname below is a reserved example value.

### 12.1 Development environment

- API client default: `http://127.0.0.1:8000`.
- Vite dev server: `http://127.0.0.1:5173`.
- Backend trusted origins: `http://localhost:5173` and
  `http://127.0.0.1:5173`. These are explicit; no wildcard is permitted.
- `PHISHGUARD_ENVIRONMENT=development`.

No HTTPS and no HSTS locally. Development CSP keeps the loopback API and Vite
HMR websocket in `connect-src`.

The backend starts on `127.0.0.1` by default. Start it with
`uvicorn --factory app.main:create_app --host 127.0.0.1 --port 8000`; do not
substitute `0.0.0.0` for local use. The application has no login or token, so
trusted loopback deployment is the default security model. A LAN, public
network or reverse-proxy deployment requires a separate security review. Local
users are responsible for operating-system access control and host protection.

### 12.2 Frontend production configuration

`VITE_API_BASE_URL` is required for `npm run build` and `npm run preview`. It is
validated at Vite config load and again in the API client. The build fails when
the value is missing, not HTTPS, localhost or loopback, wildcard-bearing,
credential-bearing, malformed, or carries a query string or fragment. There is
no silent fallback.

```bash
VITE_API_BASE_URL=https://phishguard.example.invalid npm run build
```

`VITE_API_BASE_URL` is public by design. It is the only `VITE_*` variable. Never
place an API token, database password or AI provider key in a `VITE_*` variable:
those values are inlined into the browser bundle.

Production CSP is generated from the same validated HTTPS API origin:

```text
connect-src 'self' https://phishguard.example.invalid
```

Development API and HMR sources are absent. Fonts are self-hosted under
`frontend/public/fonts/`, so `style-src` and `font-src` allow no third-party
origin. All restrictive directives (`object-src 'none'`,
`frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`,
`frame-src 'none'`, `worker-src 'none'`) are unchanged, and CSP stays
report-only pending production evidence.

### 12.3 Backend production configuration

`PHISHGUARD_ENVIRONMENT=production` enforces these startup checks:

- `debug` must be false.
- No application token or signing secret is required; the local application has
  no login or bearer authentication.
- `POSTGRES_PASSWORD` must not be a template value.
- `PHISHGUARD_CORS_ORIGINS` must be a non-empty list of explicit HTTPS origins.
  Wildcard origins are rejected in every environment. An empty list is safe in
  development but rejected in production because a deployed SPA is a separate
  origin.
- `PHISHGUARD_EVIDENCE_ROOT` must be outside the project tree, the filesystem
  root and the home directory.
- PostgreSQL connection parts and connection URLs must agree. SQLite is not
  used by any environment.

Set the production frontend origin explicitly:

```text
PHISHGUARD_ENVIRONMENT=production
PHISHGUARD_CORS_ORIGINS=["https://phishguard.example.invalid"]
```

Replace the example hostname with the real frontend origin. Do not widen CORS
to work around a TLS mismatch.

### 12.4 Secrets and AI provider

- Backend secrets stay server-side. `.env` is ignored at the repository root and
  in `frontend/`; `.env.example` holds placeholders only.
- Generate provider and database credentials locally. Do not commit them. No
  application token or session-signing secret exists.
- The optional AI agent is disabled by default. When enabled it requires
  `PHISHGUARD_AGENT_PROVIDER=nvidia_nim`, the fixed HTTPS NIM endpoint and a
  server-side `PHISHGUARD_AGENT_API_KEY`. Credentials are `SecretStr`, never
  logged and never sent to the browser.
- No secret-manager integration is introduced. Supplying production secrets to
  the runtime is the deployment owner's responsibility.

### 12.5 HTTPS prerequisites

- Serve the frontend and the API over HTTPS from the same TLS termination
  layer chosen by the owner. No reverse proxy or hosting platform is added by
  this repository.
- The API origin in `VITE_API_BASE_URL` must be HTTPS so browsers do not block
  it as mixed content.
- HSTS belongs only at the real HTTPS termination layer. Suggested starting
  value: `Strict-Transport-Security: max-age=31536000`. Do not add
  `includeSubDomains` or `preload` without explicit domain-wide approval. HSTS
  is not emitted by the Vite servers or the FastAPI app in this pass.
- PostgreSQL: a reachable PostgreSQL 16 instance with the configured host,
  port, database, user and password. Apply Alembic migrations before serving
  traffic.
- Evidence storage: a persistent directory outside the project tree with
  appropriate filesystem permissions and a backup policy. Raw evidence is
  sensitive and is never placed in a served directory.

### 12.6 Production startup checklist

1. Confirm HTTPS termination for both origins.
2. Set `PHISHGUARD_ENVIRONMENT=production` and real secret values.
3. Set the explicit HTTPS `PHISHGUARD_CORS_ORIGINS` list.
4. Set the PostgreSQL connection variables and apply migrations.
5. Set `PHISHGUARD_EVIDENCE_ROOT` outside the project tree.
6. Build the frontend with an explicit HTTPS `VITE_API_BASE_URL`.
7. Inspect the emitted bundle for loopback URLs and secrets before publishing.
8. Confirm report-only CSP violations in the real deployment before any move
   to an enforcing CSP.

### 12.7 Outstanding limitations

- No production domain, TLS terminator or secret manager has been selected.
- CSP remains report-only; enforcement requires production observation.
- HSTS is documented but not active.
- Fonts are self-hosted OFL latin subsets; no third-party font request remains.
  Non-latin text falls back to system fonts.
- No deployment is performed by this pass.
