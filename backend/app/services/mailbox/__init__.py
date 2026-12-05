"""Optional IMAP mailbox ingestion.

Three parts, deliberately separate:

* :mod:`app.services.mailbox.client`  - IMAPS transport (TLS, auth, UID fetch)
* :mod:`app.services.mailbox.poller`  - the background cycle and cursor
* :mod:`app.services.mailbox.trusted` - deciding whether an
  ``Authentication-Results`` header can be believed

Nothing here runs unless ``PHISHGUARD_MAILBOX_ENABLED`` is true.

This package deliberately re-exports nothing. ``poller`` depends on the ingestion
service, which depends on the analysis service, which imports ``mailbox.trusted``
- re-exporting the poller here would close that circle at import time.
"""
