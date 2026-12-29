"""Settings the operator changes from the Settings page.

Provider API keys (OTX, VirusTotal) and the AI provider setup are stored here.
The environment remains the base configuration; values saved here override it
for the running process and survive a restart. Check on/off flags stay in the
environment only.

Why a file and not the database: a key in a JSONB row is readable by anyone who
can read the database, and this project has no at-rest encryption. A ``0600``
file next to the mailbox credential is the same trust level as ``.env``.

Security properties, all enforced below:
  * the directory is created ``0700`` and the file written ``0600``;
  * the write is atomic (temp file in the same directory, then rename);
  * a malformed file raises instead of silently half-applying settings;
  * nothing here ever logs or returns a key.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import SecretStr

from app.core.config import AIProviderConfig

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.core.config import Settings

SETTINGS_FILENAME = "settings.json"

#: Provider keys managed by the Settings page, mapped to their Settings field.
KEY_NAMES: tuple[str, ...] = ("otx_api_key", "vt_api_key")

#: AI provider fields stored from the Settings page. ``api_key`` lives beside
#: the other secrets in the 0600 file; ``needs_api_key`` keeps a keyless local
#: endpoint distinct from a provider whose key is missing.
AI_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "base_url",
    "api_mode",
    "context_tokens",
    "model",
    "needs_api_key",
    "api_key",
)

_PROVIDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def default_settings_path() -> Path:
    """``$XDG_CONFIG_HOME/phishguard/settings.json`` or the home fallback."""
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / "phishguard" / SETTINGS_FILENAME


def settings_path(settings: Settings) -> Path:
    """The configured settings path, or the XDG default."""
    return settings.runtime_settings_path or default_settings_path()


def mask_key(value: str | None) -> str | None:
    """Show only the first and last 4 characters; mask the rest with ``*``.

    A short key is hidden completely so the mask never shows the whole key.
    """
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if len(text) <= 8:
        return "*" * len(text)
    return f"{text[:4]}{'*' * (len(text) - 8)}{text[-4:]}"


class RuntimeSettingsError(Exception):
    """A safe, non-secret reason why the settings file could not be used."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class RuntimeSettings:
    """Stored overrides for managed provider keys.

    ``keys`` holds only keys the operator saved here. An empty string means
    "cleared by the operator", so a key that came from the environment can be
    removed from the page. An absent entry means "no stored value": keep what
    the environment defines.
    """

    keys: dict[str, str] = field(default_factory=dict)
    #: Ordered AI providers. Position 1 is active; the rest are fallbacks.
    ai_providers: tuple[dict[str, Any], ...] = ()


def load(path: Path | None = None) -> RuntimeSettings:
    """Read the settings file, or return defaults when it does not exist.

    A malformed file raises rather than silently half-applying settings. Older
    files may still contain a ``switches`` entry; it is ignored.
    """
    target = path or default_settings_path()
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return RuntimeSettings()
    except OSError:
        raise RuntimeSettingsError("settings_unreadable") from None

    try:
        data = json.loads(raw)
    except ValueError:
        raise RuntimeSettingsError("settings_malformed") from None
    if not isinstance(data, dict):
        raise RuntimeSettingsError("settings_malformed")

    keys: dict[str, str] = {}
    raw_keys = data.get("keys")
    if isinstance(raw_keys, dict):
        for name in KEY_NAMES:
            if name not in raw_keys:
                continue
            value = raw_keys[name]
            if value is None:
                keys[name] = ""
            elif isinstance(value, str):
                keys[name] = value.strip()

    providers: list[dict[str, Any]] = []
    raw_providers = data.get("ai_providers")
    if isinstance(raw_providers, list):
        for index, item in enumerate(raw_providers):
            if not isinstance(item, dict):
                continue
            cleaned = _clean_ai(item, index)
            if cleaned:
                providers.append(cleaned)
    else:
        # Older files stored one provider under "ai". Read it as the first
        # entry so a saved setup survives the upgrade without a rewrite.
        raw_ai = data.get("ai")
        if isinstance(raw_ai, dict):
            cleaned = _clean_ai(raw_ai, 0)
            if cleaned:
                providers.append(cleaned)
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for entry in providers:
        provider_id = entry["id"]
        if provider_id in seen:
            provider_id = _legacy_provider_id(entry, len(unique))
            entry = {**entry, "id": provider_id}
        seen.add(provider_id)
        unique.append(entry)

    return RuntimeSettings(keys=keys, ai_providers=tuple(unique))


def _clean_ai(raw_ai: dict[str, Any], index: int) -> dict[str, Any]:
    """Keep only known AI fields with valid types from one stored provider."""
    entry: dict[str, Any] = {}
    for name in AI_FIELDS:
        if name not in raw_ai:
            continue
        value = raw_ai[name]
        if name == "api_key":
            if value is None:
                entry[name] = ""
            elif isinstance(value, str):
                entry[name] = value.strip()
        elif name == "context_tokens":
            if value is None or isinstance(value, int) and not isinstance(value, bool):
                entry[name] = value
        elif name == "needs_api_key":
            if isinstance(value, bool):
                entry[name] = value
        elif isinstance(value, str):
            entry[name] = value.strip() if name in ("name", "model") else value
    provider_id = entry.get("id")
    if not isinstance(provider_id, str) or not _PROVIDER_ID_RE.fullmatch(provider_id):
        entry["id"] = _legacy_provider_id(entry, index)
    return entry


def _legacy_provider_id(entry: dict[str, Any], index: int) -> str:
    """Stable id for a provider saved before ids existed."""
    seed = f"{entry.get('base_url', '')}|{entry.get('model', '')}|{index}"
    return "p" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


def save(runtime: RuntimeSettings, path: Path | None = None) -> Path:
    """Write the file atomically with ``0600`` permissions."""
    target = path or default_settings_path()
    directory = target.parent
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _harden_directory(directory)
    except OSError:
        raise RuntimeSettingsError("settings_unwritable") from None

    document: dict[str, Any] = {
        "keys": {name: runtime.keys[name] for name in KEY_NAMES if name in runtime.keys},
    }
    if runtime.ai_providers:
        document["ai_providers"] = [
            {name: entry[name] for name in AI_FIELDS if name in entry}
            for entry in runtime.ai_providers
        ]
    payload = json.dumps(document, separators=(",", ":")).encode("utf-8")
    handle = None
    temp_name = ""
    try:
        descriptor, temp_name = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=directory)
        os.fchmod(descriptor, 0o600)
        handle = os.fdopen(descriptor, "wb")
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        handle = None
        os.replace(temp_name, target)
        temp_name = ""
    except OSError:
        raise RuntimeSettingsError("settings_unwritable") from None
    finally:
        if handle is not None:
            handle.close()
        if temp_name:
            Path(temp_name).unlink(missing_ok=True)
    return target


def apply_runtime(settings: Settings, runtime: RuntimeSettings) -> Settings:
    """Return a Settings copy with the stored keys applied.

    ``model_copy`` skips validation by design: the API validates a key format
    and checks it with the provider before saving, and the Settings class stays
    the single place that reads the environment.
    """
    updates: dict[str, Any] = {"agent_providers": ()}
    for name in KEY_NAMES:
        if name not in runtime.keys:
            continue
        raw = runtime.keys[name]
        updates[name] = SecretStr(raw) if raw else None
    if runtime.ai_providers:
        from app.core.config import default_ai_name

        configs = []
        for entry in runtime.ai_providers:
            base_url = str(entry.get("base_url") or settings.agent_base_url)
            model = str(entry.get("model") or settings.agent_model)
            name = str(entry.get("name") or "")
            if not name:
                name = default_ai_name(settings.agent_provider, "", base_url)
            api_mode = entry.get("api_mode")
            if api_mode not in ("auto", "openai", "claude"):
                api_mode = settings.agent_api_mode
            context_tokens = entry.get("context_tokens", settings.agent_context_tokens)
            needs_api_key = entry.get("needs_api_key")
            if not isinstance(needs_api_key, bool):
                needs_api_key = settings.agent_needs_api_key
            if "api_key" in entry:
                raw_key = entry["api_key"]
                api_key = SecretStr(raw_key) if raw_key else None
            else:
                api_key = settings.agent_api_key
            configs.append(
                AIProviderConfig.model_construct(
                    id=str(entry["id"]),
                    name=name,
                    base_url=base_url,
                    api_mode=api_mode,
                    context_tokens=context_tokens,
                    model=model,
                    needs_api_key=needs_api_key,
                    api_key=api_key,
                )
            )

        active = configs[0]
        updates["agent_provider"] = "custom"
        updates["agent_display_name"] = active.name
        updates["agent_base_url"] = active.base_url
        updates["agent_api_mode"] = active.api_mode
        updates["agent_context_tokens"] = active.context_tokens
        updates["agent_model"] = active.model
        updates["agent_needs_api_key"] = active.needs_api_key
        updates["agent_api_key"] = active.api_key
        updates["agent_providers"] = tuple(configs)
    return settings.model_copy(update=updates)


def _harden_directory(directory: Path) -> None:
    """Refuse a world-writable directory and tighten permissions to 0700."""
    info = directory.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise RuntimeSettingsError("settings_unwritable")
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeSettingsError("settings_unwritable")
    if info.st_mode & 0o002:  # world-writable
        raise RuntimeSettingsError("settings_unwritable")
    os.chmod(directory, 0o700)


__all__ = [
    "AI_FIELDS",
    "KEY_NAMES",
    "SETTINGS_FILENAME",
    "RuntimeSettings",
    "RuntimeSettingsError",
    "apply_runtime",
    "default_settings_path",
    "load",
    "mask_key",
    "save",
    "settings_path",
]
