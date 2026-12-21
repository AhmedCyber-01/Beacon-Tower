"""One small class per model vendor. They only build a request and read the answer.

All traffic goes through the same ``SafeHttpClient`` as the collectors, so host allowlists,
size and time limits and redirect rules apply here too.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from backend.config import Settings
from backend.errors import ConfigurationError, MalformedResponseError
from backend.security.http_client import SafeHttpClient
from backend.security.url_guard import UrlPolicy

DEFAULT_MODELS = {
    "ollama": "llama3.2:1b",
    "anthropic": "claude-haiku-5-5",
    "openai": "gpt-4o-mini",
}
EXTERNAL = {"anthropic", "openai"}


@dataclass
class LlmReply:
    text: str
    model: str
    input_tokens: int | None
    output_tokens: int | None


class LlmProvider(Protocol):
    name: str
    model: str
    sends_data_off_machine: bool

    def policy(self, settings: Settings) -> UrlPolicy: ...

    async def complete(
        self, client: SafeHttpClient, system: str, user: str, max_tokens: int, schema: dict
    ) -> LlmReply: ...


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _json(content: bytes) -> dict[str, Any]:
    try:
        data = json.loads(content)
    except ValueError as exc:
        raise MalformedResponseError("model server did not return JSON") from exc
    if not isinstance(data, dict):
        raise MalformedResponseError("model server did not return a JSON object")
    return data


class OllamaProvider:
    name = "ollama"
    sends_data_off_machine = False

    def __init__(self, model: str, base_url: str):
        self.model = model or DEFAULT_MODELS["ollama"]
        self.base_url = base_url.rstrip("/")

    def policy(self, settings: Settings) -> UrlPolicy:
        parts = urlsplit(self.base_url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        # The operator chose this address, so it may be private and may be plain http.
        return UrlPolicy(
            allowed_hosts=frozenset({host}),
            allowed_ports=frozenset({port}),
            private_hosts=frozenset({host}),
            http_hosts=frozenset({host}) if parts.scheme == "http" else frozenset(),
            allow_loopback=settings.allow_loopback or host in ("localhost", "127.0.0.1"),
        )

    async def complete(
        self, client: SafeHttpClient, system: str, user: str, max_tokens: int, schema: dict
    ) -> LlmReply:
        response = await client.request(
            "POST",
            f"{self.base_url}/api/chat",
            json={
                "model": self.model,
                "stream": False,
                "format": schema,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "options": {"temperature": 0, "num_predict": max_tokens},
            },
        )
        data = _json(response.content)
        message = data.get("message") or {}
        return LlmReply(
            str(message.get("content", "")),
            str(data.get("model") or self.model),
            _int(data.get("prompt_eval_count")),
            _int(data.get("eval_count")),
        )


class AnthropicProvider:
    name = "anthropic"
    sends_data_off_machine = True
    host = "api.anthropic.com"

    def __init__(self, model: str, api_key: str):
        self.model = model or DEFAULT_MODELS["anthropic"]
        self._key = api_key

    def policy(self, settings: Settings) -> UrlPolicy:
        return UrlPolicy(allowed_hosts=frozenset({self.host}), allowed_ports=frozenset({443}))

    async def complete(
        self, client: SafeHttpClient, system: str, user: str, max_tokens: int, schema: dict
    ) -> LlmReply:
        response = await client.request(
            "POST",
            f"https://{self.host}/v1/messages",
            headers={"anthropic-version": "2023-06-01"},
            secret_headers={"x-api-key": self._key},
            json={
                "model": self.model,
                "max_tokens": max_tokens,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )
        data = _json(response.content)
        blocks = data.get("content") or []
        text = "".join(
            b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"
        )
        usage = data.get("usage") or {}
        return LlmReply(
            text,
            str(data.get("model") or self.model),
            _int(usage.get("input_tokens")),
            _int(usage.get("output_tokens")),
        )


class OpenAIProvider:
    name = "openai"
    sends_data_off_machine = True
    host = "api.openai.com"

    def __init__(self, model: str, api_key: str):
        self.model = model or DEFAULT_MODELS["openai"]
        self._key = api_key

    def policy(self, settings: Settings) -> UrlPolicy:
        return UrlPolicy(allowed_hosts=frozenset({self.host}), allowed_ports=frozenset({443}))

    async def complete(
        self, client: SafeHttpClient, system: str, user: str, max_tokens: int, schema: dict
    ) -> LlmReply:
        response = await client.request(
            "POST",
            f"https://{self.host}/v1/chat/completions",
            secret_headers={"Authorization": f"Bearer {self._key}"},
            json={
                "model": self.model,
                "temperature": 0,
                "max_tokens": max_tokens,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
        )
        data = _json(response.content)
        choices = data.get("choices") or []
        message = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
        usage = data.get("usage") or {}
        return LlmReply(
            str(message.get("content") or ""),
            str(data.get("model") or self.model),
            _int(usage.get("prompt_tokens")),
            _int(usage.get("completion_tokens")),
        )


def make_provider(settings: Settings) -> tuple[LlmProvider | None, str | None]:
    """Return (provider, reason it is off). Exactly one of the two is ``None``."""
    name = settings.llm_provider.strip().lower()
    if name in ("", "none", "off"):
        return None, "NW_LLM_PROVIDER is not set"
    if name == "ollama":
        return OllamaProvider(settings.llm_model, settings.llm_base_url), None
    if name in EXTERNAL:
        if not settings.llm_allow_external:
            return (
                None,
                f"{name} sends report text to a third party; set NW_LLM_ALLOW_EXTERNAL=true",
            )
        key = (
            settings.cred_anthropic_api_key if name == "anthropic" else settings.cred_openai_api_key
        ).get_secret_value()
        if not key:
            return None, f"no API key for {name}"
        cls = AnthropicProvider if name == "anthropic" else OpenAIProvider
        return cls(settings.llm_model, key), None
    return None, f"unknown provider '{name}' (use ollama, anthropic or openai)"


def require_provider(settings: Settings) -> LlmProvider:
    provider, reason = make_provider(settings)
    if provider is None:
        raise ConfigurationError(reason or "no provider")
    return provider
