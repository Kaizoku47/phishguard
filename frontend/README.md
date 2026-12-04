# PHISHGUARD frontend — Neural Sentinel (Pass 2)

React + TypeScript + Vite, plain CSS, Lucide SVG icons. Pass 1 intake is preserved; Pass 2 adds on-demand investigation report retrieval and rendering.

## Run

```bash
cd frontend
npm ci
npm run dev
```

The dev server binds to `http://127.0.0.1:5173`. The API client targets
`http://127.0.0.1:8000` by default. Override at build time with
`VITE_API_BASE_URL` if the backend runs elsewhere on the local host:

```bash
VITE_API_BASE_URL=http://127.0.0.1:8000 npm run dev
```

## Production build

Production builds require an explicit HTTPS API base URL. There is no fallback
to `http://127.0.0.1:8000`. Missing, HTTP, localhost, loopback, credential-bearing
and malformed values fail the build before any bundle is emitted.

```bash
VITE_API_BASE_URL=https://phishguard.example.invalid npm run build
VITE_API_BASE_URL=https://phishguard.example.invalid npm run preview
```

`https://phishguard.example.invalid` is a reserved example domain. No real
deployment hostname has been configured. The owner supplies the actual HTTPS
API origin when deployment is planned.

Only `VITE_*` variables reach the browser bundle. Never put a database password
or AI provider key in one: `VITE_API_BASE_URL` is the only frontend configuration
variable. Local `.env` files are ignored by Git at the repository root and inside
`frontend/`. The frontend needs no token, login or identity provider.

Development and production use separate CSP policies:

- Development `connect-src` includes the loopback API and Vite HMR websocket.
- Production `connect-src` is `'self'` plus the configured HTTPS API origin only.
- Both stay `Content-Security-Policy-Report-Only`, preserve `frame-ancestors 'none'`
  and `object-src 'none'`, and emit no HSTS. HSTS belongs at the HTTPS termination
  layer and must not be enabled for local HTTP.

## Typography and privacy

Fonts are self-hosted under `public/fonts/`. The browser loads them from the
PHISHGUARD origin only; there is no runtime request to `fonts.googleapis.com`
or `fonts.gstatic.com`. Sources, SHA-256 hashes and SIL OFL 1.1 licence texts
are recorded in `fonts/SOURCES.md` and `public/fonts/licenses/`.
The development and production CSPs therefore allow no third-party font origin.

## Local use

The app opens directly in the main interface. No login, registration, token
entry or session-clear control exists. The backend must be running on the local
host. If it is exposed beyond loopback, a separate security review and access
controls are required.

## Upload an `.eml`

Use **Evidence workspace** to drag or pick one `.eml` file (maximum 10 MiB). The
raw file is posted to:

- `POST /api/v1/emails` with `Content-Type: message/rfc822`

Real XHR upload progress is displayed. On success the investigation UUID is
shown in **Investigation access** with a copy action.

## Retrieve a report

Enter any known evidence UUID in **Investigation access** and choose **Load
report**. The frontend validates the UUID format, trims whitespace, then calls:

- `GET /api/v1/emails/{id}/report`
- `GET /api/v1/emails/{id}/attachments`
- `GET /api/v1/emails/{id}/metadata`

None of the three requests sends an `Authorization` header. No UUID, report or
credential is persisted. No background polling or investigation history exists.
Entering a new UUID cancels the previous in-flight lookup so stale results
cannot overwrite a newer selection.

### Report states

- `200`: report rendered.
- `401`: local service rejected the request; check the API address and retry.
- `404`: no evidence for that UUID.
- `409`: analysis has not been performed yet; the email exists.
- `422`: invalid request/UUID.
- Network/server errors: safe message with retry.
- Raw backend error details are never displayed; known HTTP statuses map to approved user-facing messages.

If attachments or metadata fail while the report succeeds, the report remains
visible and a partial-data warning is shown.

## Why the narrative is supplementary

The deterministic score, risk band and signals are authoritative. The AI
narrative is a plain-text explanation with its own availability state
(`available`, `unavailable`, `disabled`, `failed`). It is rendered as text only,
never as HTML/Markdown, and never changes deterministic fields.

## Untrusted data

Extracted links and attachment metadata are displayed as ordinary text. The UI
never visits extracted URLs, never previews or downloads attachments, never
renders raw email bodies, and never fetches external indicators. Filenames,
signal reasons, intelligence values and narrative text are escaped by React
because no `dangerouslySetInnerHTML` is used.

## Tests

```bash
npm test
```

Tests mock `fetch`/XHR and make no real backend, AI or threat-intelligence calls.

## Current limitations

- No live backend integration test is performed by the test suite.
- Full report rendering is limited to the stored fields returned by the API; no
  raw body, attachment bytes or external lookups are available.
- There is no lint script configured; TypeScript is checked by `npm run build`
  and `npx tsc --noEmit -p tsconfig.json`.

See `DESIGN_SYSTEM.md` for design decisions.
