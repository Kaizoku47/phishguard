# PHISHGUARD Backend

FastAPI service for the PHISHGUARD phishing investigation platform.

> **Status: Milestone 2.3.9 implementation.** The backend provides raw `.eml`
> ingestion, streaming evidence storage, strict MIME parsing, deterministic
> scoring, fixed-host threat intelligence, an optional supplementary NVIDIA NIM
> narrative and report/delete/integrity endpoints. It has no application login
> or bearer token and is intended for local single-user use. Five tables and
> Alembic migrations are present. Authoritative design:
> `PHISHGUARD-Milestone-2.3-Architecture-Design-Revision-5.2.2.md`, plus the
> dated 2026-11-27 local-use authentication change record.

## Requirements

| Tool | Version |
|---|---|
| Python | 3.12 or newer |
| PostgreSQL | 16 (required for integration tests and migrations) |

## Local setup

All commands run from `backend/`. Dependencies go into a project-local virtual
environment; the system interpreter is never modified.

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
```

`backend/.venv/` is already ignored by the root `.gitignore`.

## Configuration

Settings come from the environment, optionally supplemented by a `.env` file in
`backend/`. Copy the root template and trim it if you prefer:

```bash
cp ../.env.example .env
```

No application token or signing secret is required. Optional provider keys are
read only when their features are enabled, and they are held as `SecretStr`.

The service refuses to start when:

- `PHISHGUARD_CORS_ORIGINS` contains `*` or a non-http(s) URL;
- `debug` is enabled while `environment=production`;
- the database password is still a documented placeholder outside tests.

Secrets are held as `SecretStr`, so they do not appear in `repr()`, logs or
exception output.

## Running

```bash
cd backend
.venv/bin/uvicorn --factory app.main:create_app --reload --host 127.0.0.1 --port 8000
```

`--factory` is required: `create_app` builds a configured instance and opens no
connection at import time, which is what keeps tests isolated.

The command above binds to `127.0.0.1`. Do not change it to `0.0.0.0` for normal
use. Disabling application authentication is safe only for the intended trusted
local deployment. A LAN, public network or reverse proxy requires a separate
security review and appropriate access controls.

A central guard also rejects requests with untrusted Host authorities and
untrusted browser `Origin` values on state-changing methods. Local non-browser
clients that omit `Origin` still work when the Host is valid.

| Endpoint | Purpose |
|---|---|
| `GET /health`, `GET /ready`, `GET /api/v1/health` | Liveness and readiness |
| `POST /api/v1/emails` | Raw `message/rfc822` upload |
| `GET /api/v1/emails/{id}/metadata`, `.../attachments` | Parsed metadata and attachment summaries |
| `GET /api/v1/emails/{id}/integrity` | Evidence presence and digest verification |
| `DELETE /api/v1/emails/{id}` | Tombstone deletion with retained audit event |
| `GET /api/v1/emails/{id}/report` | Deterministic report plus supplementary narrative |
| `GET /docs`, `GET /openapi.json` | OpenAPI documentation |

Example response:

```json
{
  "status": "ok",
  "service": "phishguard-api",
  "version": "0.1.0",
  "checks": []
}
```

The readiness endpoint checks the database when one is configured. Liveness
remains dependency-free.

## Tests

Unit tests need no external services. Integration tests use the isolated
`phishguard_test` database on `127.0.0.1:5434`; see `docs/DATABASE.md`.

```bash
cd backend
.venv/bin/python -m pytest                    # suite
.venv/bin/python -m pytest --cov=app          # with coverage
.venv/bin/python -m pytest -m "not integration"
```

The suite uses a throwaway test environment and does not depend on a local
`.env` or shell credentials.

## Linting and formatting

```bash
cd backend
.venv/bin/ruff check .          # lint (includes security rules)
.venv/bin/ruff format --check .  # formatting
.venv/bin/ruff format .          # apply formatting
```

## Layout

```
backend/
├── app/
│   ├── main.py            # application factory, lifespan, error handlers
│   ├── __main__.py        # ASGI entry point
│   ├── api/
│   │   ├── dependencies.py  # shared FastAPI dependencies
│   │   ├── health.py        # GET /health
│   │   └── v1/router.py     # versioned API mount point
│   ├── core/
│   │   ├── config.py      # pydantic-settings configuration
│   │   ├── exceptions.py  # domain error types
│   │   └── logging.py     # log setup with credential redaction
│   ├── db/                # async engine, session, Alembic environment
│   ├── models/            # five ORM models plus declarative base
│   ├── schemas/           # request and response models
│   └── services/
│       ├── ingestion.py   # two-transaction upload sequence
│       ├── email/         # strict MIME parser and limits
│       ├── evidence/      # filesystem storage and integrity (store.py)
│       └── analysis/      # signals, score, intel adapters, NIM agent
├── alembic/versions/      # migration chain
├── scripts/               # operator commands
├── tests/
├── pyproject.toml
└── requirements.lock.txt  # CI-pinned dependency closure
```

### The framework boundary

`app/services/` holds business logic and imports no web framework. `app/api/`
translates HTTP into calls on those services. Ingestion, parsing, scoring and
the optional agent run inline in the single supported process with one uvicorn
worker; no Redis, Celery, broker or background job system exists.

## Dependency versions

Resolved versions pinned in `requirements.lock.txt` for Python 3.12:

| Package | Version |
|---|---|
| fastapi | 0.162.0 |
| starlette | 1.10.0 |
| pydantic | 2.14.3 |
| pydantic-settings | 2.16.2 |
| pillow | 13.0.0 |
| SQLAlchemy | 2.0.57 |
| uvicorn | 0.54.0 |
| pytest | 9.2.0 |
| pytest-cov | 7.1.0 |
| pytest-asyncio | 1.4.1.post1 |
| pytest-env | 1.8.5 |
| httpx | 0.28.1 |
| ruff | 0.17.4 |

`pyproject.toml` declares compatible ranges; `requirements.lock.txt` records the
exact resolved versions used by CI. Installation is from the lockfile so
builds are reproducible.

## Known limitations and implementation details

- The supported deployment is one process with one worker. Parsing occupies
  that worker; concurrency is bounded by an in-process semaphore.
- `original_filename` on `email_evidence` is currently unused. The raw-body
  upload contract supplies no trustworthy client filename, and logging
  filenames is prohibited by the architecture log allow-list.
- Evidence publication uses `os.link` plus unlink rather than `os.replace`.
  This is atomic, fails if a destination already exists, and can be anchored to
  a validated no-follow directory descriptor; it cannot silently overwrite
  evidence.
- Risk-band cut-offs (25/50/80) and the additional analysis-result index are
  implementation details, not formal architecture requirements.
- `pip-audit` cannot assess the local `phishguard-backend` distribution because
  it is not published on PyPI. It audits the resolved third-party closure only.
- Application container images and image scanning are deferred.
- `uvicorn --reload` is for development only.
- A Starlette deprecation warning about `httpx` appears in test output; it comes
  from the test client and does not affect runtime behaviour.
