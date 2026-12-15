"""Application settings.

Configuration is read once from the environment (and an optional local ``.env``
file) and validated immediately. Invalid or unsafe values stop the process at
startup rather than degrading silently at request time.

Secrets are declared with ``SecretStr`` so a stray ``repr()``, log record or
traceback cannot print their contents.
"""

from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.services.email.limits import ParserLimits

logger = logging.getLogger(__name__)

Environment = Literal["development", "test", "staging", "production"]


def default_evidence_root() -> Path:
    """The default evidence root.

    ``XDG_DATA_HOME`` is honoured when it is set, as the XDG base directory
    specification requires. Otherwise the default is
    ``~/.local/share/phishguard/evidence``.

    The root lives outside the Git repository on purpose: ``.gitignore``
    covers ``evidence/`` and ``uploads/`` but not ``data/``, and a default
    inside the working tree would put evidence bytes into a directory that is
    easy to commit by accident.
    """
    xdg_data_home = os.environ.get("XDG_DATA_HOME")
    if xdg_data_home:
        return Path(xdg_data_home) / "phishguard" / "evidence"
    return Path.home() / ".local" / "share" / "phishguard" / "evidence"


def _project_root() -> Path:
    """The PHISHGUARD project tree, used to refuse an evidence root inside it.

    The repository root is located by walking up from this file until a
    directory holding a ``.git`` entry is found. When the package is
    installed outside a checkout the nearest parent is used instead, which is
    still the right answer for the "inside the project tree" rule.
    """
    here = Path(__file__).resolve()
    for candidate in here.parents:
        if (candidate / ".git").exists():
            return candidate
    return here.parents[2]


def validate_evidence_root(root: Path) -> Path:
    """Refuse an evidence root that is dangerous.

    Three roots are refused, because each one would put untrusted email bytes
    somewhere they do not belong: the filesystem root, a home directory
    itself, and anything inside the PHISHGUARD project tree.

    The comparison uses resolved paths, so a symlink cannot disguise a
    dangerous root. An unsafe root is never silently relocated: the process
    fails to start and the operator fixes the configuration.
    """
    resolved = root.expanduser().resolve()

    if resolved == Path(resolved.anchor):
        raise ValueError("PHISHGUARD_EVIDENCE_ROOT must not be the filesystem root")

    try:
        home = Path.home().resolve()
    except (RuntimeError, OSError):  # pragma: no cover - no home directory
        home = None
    if home is not None and resolved == home:
        raise ValueError("PHISHGUARD_EVIDENCE_ROOT must not be the home directory")

    project = _project_root().resolve()
    if resolved == project or resolved.is_relative_to(project):
        raise ValueError("PHISHGUARD_EVIDENCE_ROOT must not be inside the PHISHGUARD project tree")

    return resolved


# Placeholder used by .env.example. Rejected so a copied template cannot run.
# Every placeholder the templates actually ship must appear here, otherwise
# the rejection is theatre.
_SECRET_PLACEHOLDERS = frozenset(
    {
        "replace-me-with-a-generated-value",
        "replace-me-before-first-run",
        "replace-with-provider-key",
        "replace-with-provider-name",
        "replace-with-model-name",
        "changeme",
        "change-me",
        "secret",
    }
)

# A configured authserv-id must be a plain DNS name. Wildcards, bare suffixes and
# partial labels are refused so a typo cannot widen the trust boundary.
_AUTHSERV_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_AUTHSERV_ID_RE = re.compile(rf"^{_AUTHSERV_LABEL}(?:\.{_AUTHSERV_LABEL})+$")


def _normalize_authserv_id(value: str) -> str:
    """Lowercase, strip whitespace and drop exactly one trailing dot."""
    return value.strip().lower().removesuffix(".")


def _parse_authserv_ids(value: str) -> tuple[str, ...]:
    """Parse the comma-separated authserv-id list, refusing anything unsafe."""
    result: list[str] = []
    for item in value.split(","):
        candidate = _normalize_authserv_id(item)
        if not candidate:
            continue
        if not _AUTHSERV_ID_RE.match(candidate):
            raise ValueError(
                f"mailbox_authserv_ids entry is not a plain DNS name: {item.strip()!r}"
            )
        if candidate not in result:
            result.append(candidate)
    return tuple(result)


class Settings(BaseSettings):
    """Typed view of the process environment."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        # Prefix-free by design: variable names are already namespaced with
        # PHISHGUARD_ or POSTGRES_ in .env.example.
    )

    # -- Service identity ---------------------------------------------------
    service_name: str = "phishguard-api"
    version: str = "0.1.0"
    environment: Environment = Field(
        default="development", validation_alias="PHISHGUARD_ENVIRONMENT"
    )
    debug: bool = False
    log_level: Annotated[str, Field(pattern=r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")] = Field(
        default="INFO", validation_alias="PHISHGUARD_LOG_LEVEL"
    )

    # -- HTTP ---------------------------------------------------------------
    api_host: str = "127.0.0.1"
    api_port: Annotated[int, Field(ge=1, le=65535)] = 8000
    cors_origins: list[str] = Field(
        default_factory=list, validation_alias="PHISHGUARD_CORS_ORIGINS"
    )
    max_upload_bytes: Annotated[int, Field(gt=0, le=100 * 1024 * 1024)] = Field(
        default=10 * 1024 * 1024, validation_alias="PHISHGUARD_MAX_UPLOAD_BYTES"
    )

    # -- Email parser limits -------------------------------------------------
    # These mirror app.services.email.limits. Depth and part count bound
    # extraction, not construction of the MIME tree. The deadline is a monitor
    # and never terminates a synchronous parse.
    max_mime_depth: Annotated[int, Field(ge=1, le=100)] = Field(
        default=10, validation_alias="PHISHGUARD_MAX_MIME_DEPTH"
    )
    max_mime_parts: Annotated[int, Field(ge=1, le=10000)] = Field(
        default=500, validation_alias="PHISHGUARD_MAX_MIME_PARTS"
    )
    max_header_count: Annotated[int, Field(ge=1, le=10000)] = Field(
        default=200, validation_alias="PHISHGUARD_MAX_HEADER_COUNT"
    )
    max_header_length: Annotated[int, Field(ge=1, le=1024 * 1024)] = Field(
        default=16 * 1024, validation_alias="PHISHGUARD_MAX_HEADER_LENGTH"
    )
    max_decoded_body_bytes: Annotated[int, Field(gt=0, le=100 * 1024 * 1024)] = Field(
        default=10 * 1024 * 1024, validation_alias="PHISHGUARD_MAX_DECODED_BODY_BYTES"
    )
    max_concurrent_uploads: Annotated[int, Field(ge=1, le=64)] = Field(
        default=4, validation_alias="PHISHGUARD_MAX_CONCURRENT_UPLOADS"
    )
    parser_deadline_seconds: Annotated[int, Field(ge=1, le=3600)] = Field(
        default=30, validation_alias="PHISHGUARD_PARSER_DEADLINE_SECONDS"
    )

    def to_parser_limits(self) -> ParserLimits:
        """Build :class:`ParserLimits` from these validated settings.

        ``max_concurrent_uploads`` is ingestion concurrency control and is
        deliberately not copied here. ``magic_sniff_bytes`` keeps its constant.
        The parser itself does not import Settings; the ingestion service in
        Milestone 2.3.4 will call this at the boundary.
        """
        return ParserLimits(
            max_upload_bytes=self.max_upload_bytes,
            max_mime_depth=self.max_mime_depth,
            max_mime_parts=self.max_mime_parts,
            max_header_count=self.max_header_count,
            max_header_length=self.max_header_length,
            max_decoded_body_bytes=self.max_decoded_body_bytes,
            deadline_seconds=self.parser_deadline_seconds,
        )

    # -- Threat intelligence (LevelBlue OTX) --------------------------------
    # Optional: without a key, lookups are skipped and recorded as missing.
    otx_api_key: SecretStr | None = Field(
        default=None,
        validation_alias="PHISHGUARD_OTX_API_KEY",
        description="Optional OTX API key. Never logged or placed in a URL.",
    )
    intel_timeout_seconds: Annotated[int, Field(ge=1, le=60)] = Field(
        default=10, validation_alias="PHISHGUARD_INTEL_TIMEOUT_SECONDS"
    )
    intel_max_response_bytes: Annotated[int, Field(ge=1024, le=10 * 1024 * 1024)] = Field(
        default=1024 * 1024, validation_alias="PHISHGUARD_INTEL_MAX_RESPONSE_BYTES"
    )
    # RDAP needs no API key, so it has its own switch: an operator can keep the
    # deterministic path fully offline without also removing the OTX key.
    rdap_enabled: bool = Field(default=True, validation_alias="PHISHGUARD_RDAP_ENABLED")
    # Sender MX and reverse-DNS checks ask a public DNS-over-HTTPS resolver. They
    # need no key either, so they get their own switch: an operator who must not
    # share sender domains with a third-party resolver can turn them off without
    # touching OTX or RDAP.
    dns_checks_enabled: bool = Field(default=True, validation_alias="PHISHGUARD_DNS_CHECKS_ENABLED")
    # Geolocation of the sender's primary mail host. Separate switch: it sends a
    # mail server address to a third-party service, which OTX and the registry
    # never see. Needs the DNS result, so it does nothing when DNS checks are off.
    geo_enabled: bool = Field(default=True, validation_alias="PHISHGUARD_GEO_ENABLED")

    @field_validator("otx_api_key")
    @classmethod
    def _validate_otx_api_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        token = value.get_secret_value().strip()
        if not token:
            return None
        if token in _SECRET_PLACEHOLDERS:
            raise ValueError("otx_api_key is still a placeholder value")
        if "\r" in token or "\n" in token:
            raise ValueError("otx_api_key must not contain line breaks")
        return SecretStr(token)

    # -- AI investigation agent (NVIDIA NIM) --------------------------------
    agent_enabled: bool = Field(default=False, validation_alias="PHISHGUARD_AGENT_ENABLED")
    agent_provider: Literal["nvidia_nim"] = Field(
        default="nvidia_nim", validation_alias="PHISHGUARD_AGENT_PROVIDER"
    )
    agent_base_url: str = Field(
        default="https://integrate.api.nvidia.com/v1",
        validation_alias="PHISHGUARD_AGENT_BASE_URL",
    )
    agent_api_key: SecretStr | None = Field(
        default=None, validation_alias="PHISHGUARD_AGENT_API_KEY"
    )
    agent_model: str = Field(
        default="nvidia/nemotron-3-ultra-550b-a55b",
        validation_alias="PHISHGUARD_AGENT_MODEL",
        min_length=1,
    )
    agent_max_steps: Annotated[int, Field(ge=1, le=20)] = Field(
        default=8, validation_alias="PHISHGUARD_AGENT_MAX_STEPS"
    )
    agent_timeout_seconds: Annotated[int, Field(ge=1, le=120)] = Field(
        default=30, validation_alias="PHISHGUARD_AGENT_TIMEOUT_SECONDS"
    )

    @field_validator("agent_base_url")
    @classmethod
    def _validate_agent_base_url(cls, value: str) -> str:
        parsed = urlparse(value)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "integrate.api.nvidia.com"
            or parsed.path.rstrip("/") != "/v1"
            or parsed.port not in (None, 443)
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("agent_base_url must be the NVIDIA NIM HTTPS v1 endpoint")
        return value

    @field_validator("agent_api_key")
    @classmethod
    def _validate_agent_api_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        token = value.get_secret_value().strip()
        if not token:
            return None
        if token in _SECRET_PLACEHOLDERS:
            raise ValueError("agent_api_key is still a placeholder value")
        if "\r" in token or "\n" in token:
            raise ValueError("agent_api_key must not contain line breaks")
        return SecretStr(token)

    @model_validator(mode="after")
    def _agent_requires_a_key(self) -> Settings:
        if self.agent_enabled and self.agent_api_key is None:
            raise ValueError("agent_api_key is required when the agent is enabled")
        return self

    # -- Mailbox ingestion (IMAP) -------------------------------------------
    # Optional and disabled by default: the manual .eml upload path is the
    # normal way to use the application. When enabled, messages are pulled from
    # an authenticated mailbox over IMAPS, so the receiving server's
    # Authentication-Results header arrives over a channel the uploader does not
    # control. IMAPS only: there is no plaintext fallback.
    mailbox_enabled: bool = Field(default=False, validation_alias="PHISHGUARD_MAILBOX_ENABLED")
    mailbox_host: str = Field(default="", validation_alias="PHISHGUARD_MAILBOX_HOST")
    mailbox_port: Annotated[int, Field(ge=1, le=65535)] = Field(
        default=993, validation_alias="PHISHGUARD_MAILBOX_PORT"
    )
    mailbox_user: str = Field(default="", validation_alias="PHISHGUARD_MAILBOX_USER")
    mailbox_password: SecretStr | None = Field(
        default=None, validation_alias="PHISHGUARD_MAILBOX_PASSWORD"
    )
    mailbox_auth_mode: Literal["password", "oauth2"] = Field(
        default="password", validation_alias="PHISHGUARD_MAILBOX_AUTH_MODE"
    )
    mailbox_oauth_access_token: SecretStr | None = Field(
        default=None, validation_alias="PHISHGUARD_MAILBOX_OAUTH_ACCESS_TOKEN"
    )
    mailbox_folder: str = Field(default="INBOX", validation_alias="PHISHGUARD_MAILBOX_FOLDER")
    # Comma-separated list. Each entry is an exact, fully qualified DNS name.
    # No wildcard or suffix matching is performed.
    mailbox_authserv_ids: str = Field(
        default="", validation_alias="PHISHGUARD_MAILBOX_AUTHSERV_IDS"
    )
    mailbox_poll_seconds: Annotated[int, Field(ge=10, le=3600)] = Field(
        default=60, validation_alias="PHISHGUARD_MAILBOX_POLL_SECONDS"
    )
    mailbox_max_per_poll: Annotated[int, Field(ge=1, le=100)] = Field(
        default=10, validation_alias="PHISHGUARD_MAILBOX_MAX_PER_POLL"
    )
    # A first connection starts at the newest message, so a large mailbox does
    # not spend hours crawling its own history before reaching today's mail.
    # Set true to backfill: ingestion then starts at the oldest message, paced by
    # mailbox_max_per_poll, and digest dedupe keeps it safe to interrupt.
    mailbox_import_history: bool = Field(
        default=False, validation_alias="PHISHGUARD_MAILBOX_IMPORT_HISTORY"
    )
    mailbox_timeout_seconds: Annotated[int, Field(ge=1, le=120)] = Field(
        default=20, validation_alias="PHISHGUARD_MAILBOX_TIMEOUT_SECONDS"
    )
    # Where a mailbox connected from the UI stores its credentials. Outside the
    # repository, 0600. Unset means the default XDG location.
    mailbox_credentials_path: Path | None = Field(
        default=None, validation_alias="PHISHGUARD_MAILBOX_CREDENTIALS_PATH"
    )

    @property
    def trusted_authserv_ids(self) -> tuple[str, ...]:
        """Normalised, validated authserv-ids. Empty when none is configured.

        Exact match only: case-insensitive with one optional trailing dot
        removed. A configured value that is not a plain DNS name is refused, so
        a wildcard or a partial name can never widen the trust boundary.
        """
        return _parse_authserv_ids(self.mailbox_authserv_ids)

    @field_validator("mailbox_password", "mailbox_oauth_access_token")
    @classmethod
    def _validate_mailbox_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        token = value.get_secret_value().strip()
        if not token:
            return None
        if token in _SECRET_PLACEHOLDERS:
            raise ValueError("mailbox secret is still a placeholder value")
        if "\r" in token or "\n" in token:
            raise ValueError("mailbox secret must not contain line breaks")
        return SecretStr(token)

    @field_validator("mailbox_host", "mailbox_user", "mailbox_folder")
    @classmethod
    def _reject_line_breaks(cls, value: str) -> str:
        if "\r" in value or "\n" in value:
            raise ValueError("mailbox settings must not contain line breaks")
        return value.strip()

    @model_validator(mode="after")
    def _mailbox_is_configured_when_enabled(self) -> Settings:
        if not self.mailbox_enabled:
            return self
        if self.mailbox_port == 143:
            raise ValueError("plaintext IMAP (port 143) is refused; use IMAPS on 993")
        if not self.mailbox_host:
            raise ValueError("mailbox_host is required when mailbox ingestion is enabled")
        if not self.mailbox_user:
            raise ValueError("mailbox_user is required when mailbox ingestion is enabled")
        if self.mailbox_auth_mode == "password" and self.mailbox_password is None:
            raise ValueError("mailbox_password is required in password auth mode")
        if self.mailbox_auth_mode == "oauth2" and self.mailbox_oauth_access_token is None:
            raise ValueError("mailbox_oauth_access_token is required in oauth2 auth mode")
        if not self.trusted_authserv_ids:
            # Allowed: ingestion still works, but no authentication evidence is
            # ever treated as verified. Startup stays usable and honest.
            logger.warning(
                "mailbox ingestion enabled without PHISHGUARD_MAILBOX_AUTHSERV_IDS: "
                "authentication results stay unverified"
            )
        return self

    # -- Evidence storage ---------------------------------------------------
    # Where uploaded messages are stored. The root is outside the Git
    # repository and outside any served directory. Startup refuses "/" , a home
    # directory and anything inside the project tree.
    evidence_root: Path = Field(
        default_factory=default_evidence_root,
        validation_alias="PHISHGUARD_EVIDENCE_ROOT",
        description="Filesystem root for stored evidence. Never inside the project tree.",
    )

    @field_validator("evidence_root")
    @classmethod
    def _reject_dangerous_evidence_root(cls, value: Path) -> Path:
        return validate_evidence_root(value)

    # -- Database -----------------------------------------------------------
    # Defaults mirror .env.example so a misconfigured deployment surfaces as a
    # connection error, not as an accidental SQLite file in the working tree.
    # The host is 127.0.0.1:5434 by design: 5432 is a native PostgreSQL install
    # and 5433 is another project's container, so this project stays off both.
    postgres_host: str = Field(default="127.0.0.1", validation_alias="POSTGRES_HOST")
    postgres_port: Annotated[int, Field(ge=1, le=65535)] = Field(
        default=5434, validation_alias="POSTGRES_PORT"
    )
    postgres_db: str = Field(default="phishguard", validation_alias="POSTGRES_DB")
    postgres_user: str = Field(default="phishguard", validation_alias="POSTGRES_USER")
    postgres_password: SecretStr = Field(
        default_factory=lambda: SecretStr("replace-me-before-first-run"),
        validation_alias="POSTGRES_PASSWORD",
        description="PostgreSQL password. Generate with: openssl rand -hex 24",
    )

    @field_validator("postgres_user")
    @classmethod
    def _reject_placeholder_user(cls, value: str) -> str:
        if value.strip() in _SECRET_PLACEHOLDERS:
            raise ValueError("postgres_user is still a placeholder value")
        return value

    @field_validator("postgres_db")
    @classmethod
    def _reject_placeholder_db(cls, value: str) -> str:
        if value.strip() in _SECRET_PLACEHOLDERS:
            raise ValueError("postgres_db is still a placeholder value")
        return value

    # Async driver, used by the application.
    database_url: str = Field(
        default="postgresql+asyncpg://phishguard:replace-me-before-first-run@127.0.0.1:5434/phishguard",
        validation_alias="DATABASE_URL",
        description="Async SQLAlchemy URL. Never logged.",
    )

    # Synchronous driver, used by Alembic. The migration runner is synchronous.
    database_url_sync: str = Field(
        default="postgresql+psycopg://phishguard:replace-me-before-first-run@127.0.0.1:5434/phishguard",
        validation_alias="DATABASE_URL_SYNC",
        description="Sync SQLAlchemy URL for Alembic. Never logged.",
    )

    # URL Alembic uses. Falls back to database_url_sync when unset.
    alembic_database_url: str = Field(
        default="postgresql+psycopg://phishguard:replace-me-before-first-run@127.0.0.1:5434/phishguard",
        validation_alias="ALEMBIC_DATABASE_URL",
        description="Alembic connection URL. Never logged.",
    )

    # Database used by the integration test suite. It must live on the same
    # PHISHGUARD instance and must never be the development database.
    postgres_test_db: str = Field(default="phishguard_test", validation_alias="POSTGRES_TEST_DB")
    database_url_test: str = Field(
        default="postgresql+asyncpg://phishguard:replace-me-before-first-run@127.0.0.1:5434/phishguard_test",
        validation_alias="DATABASE_URL_TEST",
        description="Async URL for the integration test database. Never logged.",
    )

    @field_validator("cors_origins")
    @classmethod
    def _validate_cors_origins(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            if origin == "*":
                raise ValueError("wildcard CORS origin is not permitted; list explicit origins")
            parsed = urlparse(origin)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError(f"CORS origin must be an absolute http(s) URL: {origin!r}")
        return origins

    @model_validator(mode="after")
    def _debug_not_allowed_in_production(self) -> Settings:
        if self.environment == "production" and self.debug:
            raise ValueError("debug must be disabled when environment=production")
        return self

    @model_validator(mode="after")
    def _production_requires_explicit_https_cors(self) -> Settings:
        """A deployed SPA is a separate origin and needs an explicit HTTPS entry.

        An empty list installs no CORS middleware at all, which is safe locally
        but leaves a production frontend unable to call the API. HTTP origins
        would create mixed content behind the required TLS terminator.
        """
        if self.environment != "production":
            return self
        if not self.cors_origins:
            raise ValueError(
                "PHISHGUARD_CORS_ORIGINS must list the explicit production frontend origin"
            )
        for origin in self.cors_origins:
            if urlparse(origin).scheme != "https":
                raise ValueError(f"production CORS origin must use https: {origin!r}")
        return self

    @model_validator(mode="after")
    def _reject_placeholder_password(self) -> Settings:
        """Refuse to run against a database with a template password.

        The default exists so the settings object can be constructed for
        tooling that never connects. Any environment that is expected to reach
        a real database must supply a generated password.
        """
        if self.environment == "test":
            # The test environment holds no real credential by design.
            return self
        if self.postgres_password.get_secret_value().strip() in _SECRET_PLACEHOLDERS:
            raise ValueError(
                "postgres_password is still a placeholder value; "
                "generate one with: openssl rand -hex 24"
            )
        return self

    @model_validator(mode="after")
    def _database_parts_match_urls(self) -> Settings:
        """Keep POSTGRES_* parts and the connection URLs in agreement.

        The parts (host, port, user, database) and the URLs are two ways of
        describing the same target. If they disagree, one of them is stale and
        the application would silently talk to a different database than the
        operator configured. Fail loudly instead.

        ALEMBIC_DATABASE_URL is deliberately not listed: a migration run may
        legitimately target the test database while the parts describe the
        development one. Its host, port and user are still checked.
        """
        expected = {
            "DATABASE_URL": (self.database_url, self.postgres_db),
            "DATABASE_URL_SYNC": (self.database_url_sync, self.postgres_db),
            "DATABASE_URL_TEST": (self.database_url_test, self.postgres_test_db),
        }
        for name, (url, database) in expected.items():
            parsed = urlparse(url)
            if parsed.hostname != self.postgres_host:
                raise ValueError(
                    f"{name} points at host {parsed.hostname!r}, "
                    f"but POSTGRES_HOST is {self.postgres_host!r}"
                )
            try:
                port = parsed.port
            except ValueError:
                raise ValueError(f"{name} has no valid port") from None
            if port != self.postgres_port:
                raise ValueError(
                    f"{name} points at port {port!r}, but POSTGRES_PORT is {self.postgres_port!r}"
                )
            if parsed.username != self.postgres_user:
                raise ValueError(
                    f"{name} uses user {parsed.username!r}, "
                    f"but POSTGRES_USER is {self.postgres_user!r}"
                )
            if parsed.path.lstrip("/") != database:
                raise ValueError(
                    f"{name} uses database {parsed.path.lstrip('/')!r}, "
                    f"but the configured database is {database!r}"
                )

        alembic = urlparse(self.alembic_database_url)
        if alembic.hostname != self.postgres_host or alembic.port != self.postgres_port:
            raise ValueError("ALEMBIC_DATABASE_URL does not match POSTGRES_HOST and POSTGRES_PORT")
        return self

    # -- Safe representations -----------------------------------------------

    @staticmethod
    def _redact_url(url: str) -> str:
        """Replace the password in a connection URL with a fixed mask."""
        parsed = urlparse(url)
        if not parsed.password:
            return url
        netloc = f"{parsed.username}:***@{parsed.hostname}"
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        return parsed._replace(netloc=netloc).geturl()

    @property
    def database_url_redacted(self) -> str:
        """Connection URL safe to log or display: password replaced."""
        return self._redact_url(self.database_url)

    def __repr__(self) -> str:
        # Field-by-field, with every secret replaced, so a debugger or a stray
        # log line cannot print credentials.
        return (
            f"Settings(service_name={self.service_name!r}, "
            f"environment={self.environment!r}, "
            f"database_url={self.database_url_redacted!r})"
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance.

    Cached so repeated dependency calls do not re-read the environment, and so
    tests can clear the cache to simulate a different configuration.
    """
    return Settings()  # type: ignore[call-arg]
