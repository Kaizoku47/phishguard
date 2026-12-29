"""Configuration tests.

Settings must fail loudly on unsafe or malformed input rather than falling back
to a permissive default.
"""

from __future__ import annotations

import pytest
from app.core.config import Settings
from pydantic import ValidationError


def _settings(**overrides: object) -> Settings:
    """Build Settings from an explicit mapping, ignoring any local .env file."""
    base: dict[str, object] = {
        "PHISHGUARD_CORS_ORIGINS": [],
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


def test_defaults_are_safe() -> None:
    settings = _settings()

    assert settings.service_name == "phishguard-api"
    assert settings.version == "0.1.0"
    assert settings.debug is False
    assert settings.cors_origins == []
    assert settings.api_host == "127.0.0.1"
    # Website scanner features are on by default; the switches only turn them off.
    assert settings.website_fetch_enabled is True
    assert settings.vt_url_enabled is True


def test_website_scanner_switches_can_be_turned_off() -> None:
    settings = _settings(
        PHISHGUARD_WEBSITE_FETCH_ENABLED=False,
        PHISHGUARD_VT_URL_ENABLED=False,
    )

    assert settings.website_fetch_enabled is False
    assert settings.vt_url_enabled is False


def test_application_has_no_api_token_configuration() -> None:
    """Local use has no application login or bearer-token setting."""
    settings = _settings()

    assert not hasattr(settings, "api_token")
    assert not hasattr(settings, "secret_key")


def test_wildcard_cors_origin_is_rejected() -> None:
    with pytest.raises(ValidationError, match="wildcard"):
        _settings(PHISHGUARD_CORS_ORIGINS=["*"])


def test_non_http_cors_origin_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _settings(PHISHGUARD_CORS_ORIGINS=["ftp://example.com"])


def test_valid_cors_origins_are_accepted() -> None:
    settings = _settings(PHISHGUARD_CORS_ORIGINS=["http://localhost:5173"])

    assert settings.cors_origins == ["http://localhost:5173"]


def test_database_url_default_targets_postgres_async_driver() -> None:
    """The default must be async Postgres, never SQLite, so drift is visible."""
    url = _settings().database_url

    assert url.startswith("postgresql+asyncpg://")


def test_debug_is_rejected_in_production() -> None:
    with pytest.raises(ValidationError, match="debug"):
        _settings(PHISHGUARD_ENVIRONMENT="production", debug=True)


def test_production_requires_explicit_cors_origins() -> None:
    with pytest.raises(ValidationError, match="CORS_ORIGINS"):
        _settings(PHISHGUARD_ENVIRONMENT="production", PHISHGUARD_CORS_ORIGINS=[])


def test_production_rejects_http_cors_origins() -> None:
    with pytest.raises(ValidationError, match="must use https"):
        _settings(
            PHISHGUARD_ENVIRONMENT="production",
            PHISHGUARD_CORS_ORIGINS=["http://127.0.0.1:5173"],
        )


def test_production_accepts_explicit_https_cors_origins() -> None:
    origin = "https://phishguard.example.invalid"
    settings = _settings(
        PHISHGUARD_ENVIRONMENT="production",
        PHISHGUARD_CORS_ORIGINS=[origin],
        POSTGRES_PASSWORD="synthetic-production-password-value",  # noqa: S106
    )

    assert settings.cors_origins == [origin]


def test_development_keeps_explicit_local_cors_origins() -> None:
    origins = ["http://localhost:5173", "http://127.0.0.1:5173"]
    settings = _settings(PHISHGUARD_CORS_ORIGINS=origins)

    assert settings.cors_origins == origins
