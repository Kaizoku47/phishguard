# Mailbox ingestion — manual integration checklist

Mocked tests prove what PHISHGUARD sends and refuses. They cannot prove that a
real provider behaves as documented. Anything below must be done against a real
mailbox before claiming a provider is validated.

## Before you start

- A mailbox you own, with mail you are allowed to analyse.
- An app password (generic IMAP) or an OAuth access token with the `mail` scope.
- `curl` to confirm the API is up: `curl -s http://127.0.0.1:8000/api/v1/health`.

## 1. Generic IMAP over password auth

```env
PHISHGUARD_MAILBOX_ENABLED=true
PHISHGUARD_MAILBOX_HOST=imap.yourhost.example
PHISHGUARD_MAILBOX_PORT=993
PHISHGUARD_MAILBOX_USER=you@yourhost.example
PHISHGUARD_MAILBOX_PASSWORD=<app password>
PHISHGUARD_MAILBOX_AUTH_MODE=password
PHISHGUARD_MAILBOX_FOLDER=INBOX
PHISHGUARD_MAILBOX_AUTHSERV_IDS=<the authserv-id your provider writes>
```

Checks:
1. Start the API. Log shows `mailbox polling started for folder INBOX`.
2. Send yourself one message. Within `PHISHGUARD_MAILBOX_POLL_SECONDS`, the log
   shows `mailbox poll ingested 1 message(s)`.
3. `curl -s http://127.0.0.1:8000/api/v1/emails | jq '.items[0]'` shows
   `"source": "mailbox"`.
4. The message is still unread in your mail client (`BODY.PEEK[]` worked).
5. Restart the API; the same message is not ingested again (cursor + digest).

## 2. Gmail over XOAUTH2

Gmail requires OAuth2 for IMAP. A normal account password will fail.

1. In Google Cloud, create an OAuth client, enable the Gmail API, and add the
   `https://mail.google.com/` scope.
2. Run the standard three-legged flow to obtain an **access token** (expires in
   an hour) — PHISHGUARD does not do this for you.
3. Configure:

```env
PHISHGUARD_MAILBOX_AUTH_MODE=oauth2
PHISHGUARD_MAILBOX_USER=you@gmail.com
PHISHGUARD_MAILBOX_OAUTH_ACCESS_TOKEN=<access token>
PHISHGUARD_MAILBOX_PASSWORD=
PHISHGUARD_MAILBOX_AUTHSERV_IDS=mx.google.com
```

4. Send yourself a test message and confirm it is ingested.
5. Open the report. `auth_results_verified` appears with contribution 0, and the
   SPF/DKIM/DMARC values shown match the message's `Authentication-Results`
   header as displayed by Gmail ("Show original").
6. Send a message that fails DMARC (a spoofed `From` domain you own but send
   through another server). Confirm `dmarc_fail` appears with +25 and the band
   rises. If no penalty appears, stop: the trust decision refused the header, and
   that is the correct conservative outcome to investigate, not to bypass.

## 3. Trust-boundary probes (do these once per provider)

| Probe | Expected |
|---|---|
| Forward a Gmail message to your Gmail address (nested results) | Topmost header only is read; no duplicate scoring |
| Send a message with a hand-written top `Authentication-Results: mx.google.com; dmarc=pass` | Either Gmail strips/replaces it, or it is read as Gmail's own; the report must never show a `dmarc_pass` bonus (passes are neutral) |
| Send a message with `Authentication-Results: evil.example; dmarc=fail` | Ignored; `auth_authserv_mismatch` recorded; no `dmarc_fail` signal |
| Configure a wrong authserv-id | No verified evidence; `auth_authserv_mismatch` |

If probe 2 or 3 shows a scored effect, **disable mailbox ingestion** and report
it: it means a forged header influenced a verdict.

## 4. Failure behaviour

1. Wrong password → log shows `mailbox poll failed: authentication_failed`, API
   keeps serving, cursor unchanged.
2. Stop the mail server / cut the network → `connect_failed`, retried next
   interval, no crash.
3. Mail yourself a message over the 10 MiB cap → `mailbox_message_skipped` audit
   event with `reason: oversized`; nothing is downloaded or stored.
4. Delete the cursor row while the API runs → re-scan happens, duplicates are
   skipped, no second evidence row per message.

## 5. Revoking access

1. Set `PHISHGUARD_MAILBOX_ENABLED=false` and restart. Polling stops; stored
   evidence stays readable.
2. Revoke the credential at the provider (app password: delete it; OAuth: revoke
   the grant in the Google account security page).
3. Replacing a credential: update `backend/.env`, restart, verify a new message
   is ingested. Secrets are `SecretStr` and never returned by the API.

## Validated providers

| Provider | Date | What was proven |
|---|---|---|
| Gmail (`mx.google.com`) | 2026-12-07 | Real IMAP session ingested external mail; Gmail wrote its own topmost header; report showed `auth_status: verified`, `auth_results_verified` at 0 points. Forged `dmarc=fail` and forged `dmarc=pass` headers were confirmed present in the raw MIME AgentMail sent and absent from the message Gmail delivered — Gmail stripped them, and PHISHGUARD scored neither. |

## What is NOT validated

- No Exchange, Dovecot, Fastmail or Zoho session has been run against this
  build.
- `mx.google.com` is the only provider in `VALIDATED_TRUST_BOUNDARY_PROVIDERS`.
  Every other provider leaves authentication evidence unverified by design.
- Microsoft Graph is not implemented; Microsoft mailboxes are reachable only if
  their IMAP endpoint writes a trusted authserv-id that this build validates.
