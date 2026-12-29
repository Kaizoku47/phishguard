"""Settings page endpoints: provider keys and the AI provider setup.

* ``GET    /api/v1/settings``                   - key and AI status, never a key
* ``POST   /api/v1/settings/keys/{provider}``   - check a key, then store it
* ``DELETE /api/v1/settings/keys/{provider}``   - forget a key
* ``POST   /api/v1/settings/ai/probe``          - check endpoint and list models
* ``PUT    /api/v1/settings/ai``                - check and store the AI provider

A key is checked with the provider before it is saved, so a wrong key is never
written to disk. No endpoint returns a key or its text: the page only learns
whether one is connected. Check on/off flags stay in the environment, not here.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr

from app.api.dependencies import SettingsDep
from app.core.config import (
    AIProviderConfig,
    Settings,
    configured_ai_providers,
)
from app.services import ai_endpoint, runtime_settings
from app.services.analysis import agent, intel
from app.services.runtime_settings import RuntimeSettings, RuntimeSettingsError

router = APIRouter(prefix="/settings")

PROVIDER_KEY_NAMES: dict[str, str] = {
    "otx": "otx_api_key",
    "vt": "vt_api_key",
}

KEY_REJECTED_DETAIL = "The provider rejected that key. Check the key and try again."
KEY_EXISTS_DETAIL = "Remove the existing key before you connect a new one."
KEY_UNREACHABLE_DETAIL = "The provider could not be reached to check the key. Try again shortly."
KEY_INCOMPLETE_DETAIL = "That key looks incomplete. Paste the full key and try again."
SAVE_FAILED_DETAIL = "The setting could not be saved. Try again."
READ_FAILED_DETAIL = "The settings file could not be read. Check its permissions and try again."
AI_URL_INVALID_DETAIL = "That base URL is not valid. Use an HTTPS URL."
AI_NAME_INVALID_DETAIL = "Add a provider name."
AI_KEY_REQUIRED_DETAIL = "Add the API key for this provider, then try again."
AI_RATE_LIMITED_DETAIL = "The provider is rate limited. Try again shortly."
AI_BAD_RESPONSE_DETAIL = (
    "The provider did not return a model list. Check the base URL and chat completions type."
)
AI_BAD_ANSWER_DETAIL = (
    "The provider did not answer correctly. Check the base URL and model, then try again."
)
AI_MODEL_UNAVAILABLE_DETAIL = "That model is not available at this endpoint. Pick another model."
AI_PROVIDER_NOT_FOUND_DETAIL = "That AI provider is not saved. Reload the page and try again."
AI_PROVIDERS_FULL_DETAIL = "You can save up to 10 AI providers. Remove one first."
AI_ORDER_INVALID_DETAIL = "The provider order is not valid. Reload the page and try again."

MAX_AI_PROVIDERS = 10
_PROVIDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class KeyState(BaseModel):
    configured: bool
    masked: str | None = None


class SettingsKeys(BaseModel):
    otx: KeyState
    vt: KeyState


class AIProviderView(BaseModel):
    id: str
    name: str
    base_url: str
    api_mode: Literal["auto", "openai", "claude"]
    resolved_api_mode: Literal["openai", "claude"]
    context_tokens: int | None = None
    model: str
    needs_api_key: bool
    key: KeyState
    configured: bool
    saved: bool


class SettingsView(BaseModel):
    keys: SettingsKeys
    ai_providers: list[AIProviderView]


class KeyRequest(BaseModel):
    api_key: str = Field(min_length=1, max_length=512)


class AIProbeRequest(BaseModel):
    base_url: str = Field(min_length=1, max_length=512)
    api_mode: Literal["auto", "openai", "claude"] = "auto"
    # None means "use the saved key"; an empty string means "no key".
    api_key: str | None = Field(default=None, max_length=512)
    # Optional saved provider whose key is used when api_key is None.
    provider_id: str | None = Field(default=None, max_length=64)


class AIModelView(BaseModel):
    id: str
    context_tokens: int | None = None


class AIProbeResponse(BaseModel):
    api_mode: Literal["openai", "claude"]
    models: list[AIModelView]


class AIConfigRequest(BaseModel):
    # Present when an existing saved provider is edited.
    id: str | None = Field(default=None, max_length=64)
    name: str = Field(min_length=1, max_length=64)
    base_url: str = Field(min_length=1, max_length=512)
    api_mode: Literal["auto", "openai", "claude"] = "auto"
    model: str = Field(min_length=1, max_length=256)
    context_tokens: int | None = Field(default=None, ge=1, le=100_000_000)
    needs_api_key: bool = True
    api_key: str | None = Field(default=None, max_length=512)


class AIOrderRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=MAX_AI_PROVIDERS)


def _key_state(secret: object) -> KeyState:
    """Key status only: a masked hint, never the key text."""
    if secret is None:
        return KeyState(configured=False, masked=None)
    raw = secret.get_secret_value() if hasattr(secret, "get_secret_value") else str(secret)
    return KeyState(configured=True, masked=runtime_settings.mask_key(raw))


def _provider_view(provider: AIProviderConfig, *, saved: bool) -> AIProviderView:
    key = _key_state(provider.api_key)
    configured = bool(
        provider.base_url and provider.model and (key.configured or not provider.needs_api_key)
    )
    return AIProviderView(
        id=provider.id,
        name=provider.name,
        base_url=provider.base_url,
        api_mode=provider.api_mode,
        resolved_api_mode=ai_endpoint.resolve_api_mode(provider.api_mode, provider.base_url),
        context_tokens=provider.context_tokens,
        model=provider.model,
        needs_api_key=provider.needs_api_key,
        key=key,
        configured=configured,
        saved=saved,
    )


def _view(settings: Settings) -> SettingsView:
    saved = bool(settings.agent_providers)
    return SettingsView(
        keys=SettingsKeys(
            otx=_key_state(settings.otx_api_key),
            vt=_key_state(settings.vt_api_key),
        ),
        ai_providers=[
            _provider_view(provider, saved=saved) for provider in configured_ai_providers(settings)
        ],
    )


def _fail(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def _load_runtime(settings: Settings) -> RuntimeSettings | None:
    """Load the stored settings, or None when the file cannot be used."""
    try:
        return runtime_settings.load(runtime_settings.settings_path(settings))
    except RuntimeSettingsError:
        return None


def _store_runtime(
    request: Request, settings: Settings, runtime: RuntimeSettings
) -> SettingsView | JSONResponse:
    """Save the settings, then swap them into the running process."""
    try:
        runtime_settings.save(runtime, runtime_settings.settings_path(settings))
    except RuntimeSettingsError:
        return _fail(503, SAVE_FAILED_DETAIL)
    base = getattr(request.app.state, "base_settings", settings)
    updated = runtime_settings.apply_runtime(base, runtime)
    request.app.state.settings = updated
    return _view(updated)


def _valid_key_format(api_key: str) -> bool:
    """A key must be one printable ASCII token: no blanks, no line breaks."""
    return bool(api_key) and all(0x21 <= ord(char) <= 0x7E for char in api_key)


def _ai_failure(exc: agent.AgentProviderError, *, model_list: bool) -> JSONResponse:
    """Map a provider failure to one plain sentence and status."""
    if exc.reason == "unauthorized":
        return _fail(400, KEY_REJECTED_DETAIL)
    if exc.reason == "quota exceeded":
        return _fail(503, AI_RATE_LIMITED_DETAIL)
    if exc.reason in ("provider timeout", "provider error"):
        return _fail(503, KEY_UNREACHABLE_DETAIL)
    if model_list:
        return _fail(502, AI_BAD_RESPONSE_DETAIL)
    return _fail(502, AI_BAD_ANSWER_DETAIL)


def _candidate_settings(
    settings: Settings,
    *,
    base_url: str,
    api_mode: Literal["auto", "openai", "claude"],
    api_key: SecretStr | None,
    model: str | None = None,
    context_tokens: int | None = None,
) -> Settings:
    updates: dict[str, object] = {
        "agent_provider": "custom",
        "agent_base_url": base_url,
        "agent_api_mode": api_mode,
        "agent_api_key": api_key,
        # Candidate calls use only these scalar fields, never the saved list.
        "agent_providers": (),
    }
    if model is not None:
        updates["agent_model"] = model
        updates["agent_context_tokens"] = context_tokens
    return settings.model_copy(update=updates)


def _probe_settings(settings: Settings, payload: AIProbeRequest) -> Settings | JSONResponse:
    try:
        base_url = ai_endpoint.normalize_base_url(payload.base_url)
    except ValueError:
        return _fail(400, AI_URL_INVALID_DETAIL)

    key = settings.agent_api_key
    if payload.provider_id is not None:
        saved = next(
            (
                provider
                for provider in configured_ai_providers(settings)
                if provider.id == payload.provider_id
            ),
            None,
        )
        if saved is not None:
            key = saved.api_key
    if payload.api_key is not None:
        token = payload.api_key.strip()
        if not token:
            key = None
        elif not _valid_key_format(token):
            return _fail(400, KEY_INCOMPLETE_DETAIL)
        else:
            key = SecretStr(token)
    return _candidate_settings(settings, base_url=base_url, api_mode=payload.api_mode, api_key=key)


@router.get("", response_model=SettingsView)
async def get_settings(settings: SettingsDep) -> SettingsView:
    return _view(settings)


@router.post("/keys/{provider}", response_model=SettingsView)
async def connect_key(
    provider: Literal["otx", "vt"],
    payload: KeyRequest,
    request: Request,
    settings: SettingsDep,
) -> SettingsView | JSONResponse:
    key_name = PROVIDER_KEY_NAMES[provider]
    if getattr(settings, key_name) is not None:
        return _fail(409, KEY_EXISTS_DETAIL)

    token = payload.api_key.strip()
    if not _valid_key_format(token):
        return _fail(400, KEY_INCOMPLETE_DETAIL)

    verify = intel.verify_otx_key if provider == "otx" else intel.verify_vt_key
    try:
        await asyncio.to_thread(verify, SecretStr(token), settings)
    except intel.IntelligenceUnavailableError as exc:
        if exc.reason == "unauthorized":
            return _fail(400, KEY_REJECTED_DETAIL)
        return _fail(503, KEY_UNREACHABLE_DETAIL)

    runtime = _load_runtime(settings)
    if runtime is None:
        return _fail(503, READ_FAILED_DETAIL)
    updated = RuntimeSettings(
        keys={**runtime.keys, key_name: token}, ai_providers=runtime.ai_providers
    )
    return _store_runtime(request, settings, updated)


@router.delete("/keys/{provider}", response_model=SettingsView)
async def disconnect_key(
    provider: Literal["otx", "vt"],
    request: Request,
    settings: SettingsDep,
) -> SettingsView | JSONResponse:
    runtime = _load_runtime(settings)
    if runtime is None:
        return _fail(503, READ_FAILED_DETAIL)
    key_name = PROVIDER_KEY_NAMES[provider]
    # An empty string means "cleared": it also overrides a key that came from
    # the environment, so Remove actually disconnects the key the page shows.
    updated = RuntimeSettings(
        keys={**runtime.keys, key_name: ""}, ai_providers=runtime.ai_providers
    )
    return _store_runtime(request, settings, updated)


@router.post("/ai/probe", response_model=AIProbeResponse)
async def probe_ai_provider(
    payload: AIProbeRequest, settings: SettingsDep
) -> AIProbeResponse | JSONResponse:
    """Check the endpoint and return the models it offers."""
    candidate = _probe_settings(settings, payload)
    if isinstance(candidate, JSONResponse):
        return candidate
    try:
        models = await asyncio.to_thread(agent.list_models, candidate)
    except agent.AgentProviderError as exc:
        return _ai_failure(exc, model_list=True)
    resolved = ai_endpoint.resolve_api_mode(payload.api_mode, candidate.agent_base_url)
    return AIProbeResponse(api_mode=resolved, models=[AIModelView(**m) for m in models])


@router.put("/ai", response_model=SettingsView)
async def save_ai_provider(
    payload: AIConfigRequest,
    request: Request,
    settings: SettingsDep,
) -> SettingsView | JSONResponse:
    """Verify the provider, model and key, then add or update it."""
    name = payload.name.strip()
    if not name or any(ord(char) < 0x20 or ord(char) == 0x7F for char in name):
        return _fail(400, AI_NAME_INVALID_DETAIL)
    try:
        base_url = ai_endpoint.normalize_base_url(payload.base_url)
    except ValueError:
        return _fail(400, AI_URL_INVALID_DETAIL)

    runtime = _load_runtime(settings)
    if runtime is None:
        return _fail(503, READ_FAILED_DETAIL)
    entries = [dict(entry) for entry in runtime.ai_providers]
    existing_index: int | None = None
    existing_entry: dict[str, object] | None = None
    if payload.id is not None and payload.id != "default":
        for index, entry in enumerate(entries):
            if entry.get("id") == payload.id:
                existing_index = index
                existing_entry = entry
                break
        if existing_entry is None:
            return _fail(404, AI_PROVIDER_NOT_FOUND_DETAIL)
    elif payload.id is None and len(entries) >= MAX_AI_PROVIDERS:
        return _fail(400, AI_PROVIDERS_FULL_DETAIL)

    if payload.needs_api_key:
        if payload.api_key and payload.api_key.strip():
            token = payload.api_key.strip()
            if not _valid_key_format(token):
                return _fail(400, KEY_INCOMPLETE_DETAIL)
        else:
            existing = None
            if existing_entry is not None:
                raw_existing = existing_entry.get("api_key")
                if isinstance(raw_existing, str) and raw_existing:
                    existing = raw_existing
            elif payload.id == "default" and not entries and settings.agent_api_key:
                existing = settings.agent_api_key.get_secret_value()
            if not existing:
                return _fail(400, AI_KEY_REQUIRED_DETAIL)
            token = existing
        candidate_key: SecretStr | None = SecretStr(token)
        stored_key = token
    else:
        candidate_key = None
        stored_key = ""

    candidate = _candidate_settings(
        settings, base_url=base_url, api_mode=payload.api_mode, api_key=candidate_key
    )
    try:
        models = await asyncio.to_thread(agent.list_models, candidate)
    except agent.AgentProviderError as exc:
        return _ai_failure(exc, model_list=True)

    selected = next((item for item in models if item["id"] == payload.model.strip()), None)
    if selected is None:
        return _fail(400, AI_MODEL_UNAVAILABLE_DETAIL)

    context_tokens = payload.context_tokens
    if context_tokens is None:
        context_tokens = selected.get("context_tokens")
    verified = _candidate_settings(
        settings,
        base_url=base_url,
        api_mode=payload.api_mode,
        api_key=candidate_key,
        model=selected["id"],
        context_tokens=context_tokens,
    )
    try:
        await asyncio.to_thread(agent.probe_provider, verified)
    except agent.AgentProviderError as exc:
        return _ai_failure(exc, model_list=False)

    if existing_index is None:
        if len(entries) >= MAX_AI_PROVIDERS:
            return _fail(400, AI_PROVIDERS_FULL_DETAIL)
        provider_id = secrets.token_hex(8)
        entry = {
            "id": provider_id,
            "name": name,
            "base_url": base_url,
            "api_mode": payload.api_mode,
            "context_tokens": context_tokens,
            "model": selected["id"],
            "needs_api_key": payload.needs_api_key,
            "api_key": stored_key,
        }
        entries.append(entry)
    else:
        provider_id = str(entries[existing_index]["id"])
        entries[existing_index] = {
            "id": provider_id,
            "name": name,
            "base_url": base_url,
            "api_mode": payload.api_mode,
            "context_tokens": context_tokens,
            "model": selected["id"],
            "needs_api_key": payload.needs_api_key,
            "api_key": stored_key,
        }
    updated = RuntimeSettings(keys=dict(runtime.keys), ai_providers=tuple(entries))
    return _store_runtime(request, settings, updated)


@router.delete("/ai/{provider_id}", response_model=SettingsView)
async def delete_ai_provider(
    provider_id: str,
    request: Request,
    settings: SettingsDep,
) -> SettingsView | JSONResponse:
    """Remove one saved provider. A later provider becomes active if it was first."""
    runtime = _load_runtime(settings)
    if runtime is None:
        return _fail(503, READ_FAILED_DETAIL)
    entries = [dict(entry) for entry in runtime.ai_providers]
    remaining = [entry for entry in entries if entry.get("id") != provider_id]
    if len(remaining) == len(entries):
        return _fail(404, AI_PROVIDER_NOT_FOUND_DETAIL)
    updated = RuntimeSettings(keys=dict(runtime.keys), ai_providers=tuple(remaining))
    return _store_runtime(request, settings, updated)


@router.put("/ai/order", response_model=SettingsView)
async def reorder_ai_providers(
    payload: AIOrderRequest,
    request: Request,
    settings: SettingsDep,
) -> SettingsView | JSONResponse:
    """Store a new provider order. Position 1 is active."""
    if any(not _PROVIDER_ID_RE.fullmatch(item) for item in payload.ids):
        return _fail(400, AI_ORDER_INVALID_DETAIL)
    if len(set(payload.ids)) != len(payload.ids):
        return _fail(400, AI_ORDER_INVALID_DETAIL)
    runtime = _load_runtime(settings)
    if runtime is None:
        return _fail(503, READ_FAILED_DETAIL)
    entries = [dict(entry) for entry in runtime.ai_providers]
    if not entries:
        if payload.ids == ["default"]:
            return _view(settings)
        return _fail(400, AI_ORDER_INVALID_DETAIL)
    by_id = {str(entry.get("id")): entry for entry in entries}
    if len(payload.ids) != len(entries) or set(payload.ids) != set(by_id):
        return _fail(400, AI_ORDER_INVALID_DETAIL)
    updated = RuntimeSettings(
        keys=dict(runtime.keys),
        ai_providers=tuple(by_id[provider_id] for provider_id in payload.ids),
    )
    return _store_runtime(request, settings, updated)


__all__ = ["router"]
