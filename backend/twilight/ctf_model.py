from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import ipaddress
import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


MAX_MODEL_REQUEST_BYTES = 2 * 1024 * 1024
MAX_MODEL_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_MODEL_CONTENT_CHARS = 32_000
MAX_MODEL_TOOL_CALLS = 16


class LocalModelError(RuntimeError):
    pass


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise LocalModelError("local model HTTP redirects are disabled")


@dataclass(frozen=True, slots=True)
class LocalModelProfile:
    provider: str
    base_url: str
    model: str
    timeout_seconds: int = 180
    context_tokens: int = 16_384
    temperature: float = 0.1

    def __post_init__(self) -> None:
        if self.provider not in {"ollama", "openai-compatible"}:
            raise ValueError("provider must be ollama or openai-compatible")
        _validated_loopback_url(self.base_url)
        if not self.model.strip() or len(self.model) > 256:
            raise ValueError("model must contain 1 to 256 characters")
        if not 5 <= self.timeout_seconds <= 600:
            raise ValueError("timeout_seconds must be between 5 and 600")
        if not 2_048 <= self.context_tokens <= 131_072:
            raise ValueError("context_tokens must be between 2048 and 131072")
        if not 0 <= self.temperature <= 1:
            raise ValueError("temperature must be between 0 and 1")

    @classmethod
    def ollama(
        cls,
        model: str,
        *,
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: int = 180,
        context_tokens: int = 16_384,
    ) -> LocalModelProfile:
        return cls(
            provider="ollama",
            base_url=base_url,
            model=model,
            timeout_seconds=timeout_seconds,
            context_tokens=context_tokens,
        )

    @classmethod
    def llama_cpp(
        cls,
        model: str,
        *,
        base_url: str = "http://127.0.0.1:8080",
        timeout_seconds: int = 180,
        context_tokens: int = 16_384,
    ) -> LocalModelProfile:
        return cls(
            provider="openai-compatible",
            base_url=base_url,
            model=model,
            timeout_seconds=timeout_seconds,
            context_tokens=context_tokens,
        )


@dataclass(frozen=True, slots=True)
class ModelToolCall:
    id: str
    name: str
    arguments: dict[str, object]


@dataclass(frozen=True, slots=True)
class LocalModelReply:
    provider: str
    model: str
    content: str
    tool_calls: tuple[ModelToolCall, ...]
    usage: dict[str, int]


Transport = Callable[[str, str, dict[str, object] | None, int], dict[str, Any]]


class LocalCtfModelClient:
    """Non-streaming loopback-only adapter for Ollama and llama-server."""

    def __init__(
        self,
        profile: LocalModelProfile,
        *,
        transport: Transport | None = None,
    ) -> None:
        self.profile = profile
        self._transport = transport or _request_json

    def probe(self) -> dict[str, object]:
        endpoint = "/api/tags" if self.profile.provider == "ollama" else "/v1/models"
        document = self._transport(
            "GET",
            _endpoint(self.profile.base_url, endpoint),
            None,
            min(self.profile.timeout_seconds, 30),
        )
        models = _model_names(document, self.profile.provider)
        return {
            "provider": self.profile.provider,
            "base_url": self.profile.base_url,
            "requested_model": self.profile.model,
            "available": self.profile.model in models,
            "models": models[:256],
            "network_scope": "loopback-only",
        }

    def chat(
        self,
        messages: Sequence[Mapping[str, object]],
        tools: Sequence[Mapping[str, object]],
    ) -> LocalModelReply:
        if self.profile.provider == "ollama":
            endpoint = "/api/chat"
            payload = {
                "model": self.profile.model,
                "messages": [_ollama_message(row) for row in messages],
                "stream": False,
                "think": False,
                "tools": [_provider_tool(row) for row in tools],
                "options": {
                    "temperature": self.profile.temperature,
                    "num_ctx": self.profile.context_tokens,
                },
            }
        else:
            endpoint = "/v1/chat/completions"
            payload = {
                "model": self.profile.model,
                "messages": [_openai_message(row) for row in messages],
                "stream": False,
                "temperature": self.profile.temperature,
                "tools": [_provider_tool(row) for row in tools],
                "tool_choice": "auto",
            }
        _ensure_json_size(payload, MAX_MODEL_REQUEST_BYTES, "model request")
        document = self._transport(
            "POST",
            _endpoint(self.profile.base_url, endpoint),
            payload,
            self.profile.timeout_seconds,
        )
        return (
            _parse_ollama_reply(document, self.profile)
            if self.profile.provider == "ollama"
            else _parse_openai_reply(document, self.profile)
        )


def _validated_loopback_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "http":
        raise ValueError("local model URL must use http")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("local model URL cannot contain credentials, query, or fragment")
    if parsed.path not in {"", "/"}:
        raise ValueError("local model URL must not contain an API path")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("local model URL contains an invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("local model URL contains an invalid port")
    hostname = (parsed.hostname or "").casefold()
    if hostname == "localhost":
        return value.rstrip("/")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError as exc:
        raise ValueError("local model URL must use localhost or a loopback IP") from exc
    if not address.is_loopback:
        raise ValueError("local model URL must use a loopback IP")
    return value.rstrip("/")


def _endpoint(base_url: str, path: str) -> str:
    return _validated_loopback_url(base_url) + path


def _provider_tool(row: Mapping[str, object]) -> dict[str, object]:
    return {
        "type": "function",
        "function": {
            "name": str(row.get("name", ""))[:128],
            "description": str(row.get("description", ""))[:512],
            "parameters": row.get("input_schema", {}),
        },
    }


def _ollama_message(row: Mapping[str, object]) -> dict[str, object]:
    output: dict[str, object] = {
        "role": str(row.get("role", "")),
        "content": str(row.get("content", ""))[:MAX_MODEL_CONTENT_CHARS],
    }
    if row.get("tool_calls"):
        output["tool_calls"] = row["tool_calls"]
    if row.get("tool_name"):
        output["tool_name"] = str(row["tool_name"])[:128]
    return output


def _openai_message(row: Mapping[str, object]) -> dict[str, object]:
    output: dict[str, object] = {
        "role": str(row.get("role", "")),
        "content": str(row.get("content", ""))[:MAX_MODEL_CONTENT_CHARS],
    }
    if row.get("tool_calls"):
        output["tool_calls"] = _openai_tool_calls(row["tool_calls"])
    if row.get("tool_call_id"):
        output["tool_call_id"] = str(row["tool_call_id"])[:256]
    if row.get("name"):
        output["name"] = str(row["name"])[:128]
    return output


def _parse_ollama_reply(
    document: Mapping[str, object],
    profile: LocalModelProfile,
) -> LocalModelReply:
    message = document.get("message")
    if not isinstance(message, Mapping):
        raise LocalModelError("Ollama response is missing message")
    return LocalModelReply(
        provider=profile.provider,
        model=str(document.get("model") or profile.model)[:256],
        content=str(message.get("content", ""))[:MAX_MODEL_CONTENT_CHARS],
        tool_calls=_tool_calls(message.get("tool_calls")),
        usage={
            "prompt_tokens": _safe_int(document.get("prompt_eval_count")),
            "completion_tokens": _safe_int(document.get("eval_count")),
        },
    )


def _parse_openai_reply(
    document: Mapping[str, object],
    profile: LocalModelProfile,
) -> LocalModelReply:
    choices = document.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], Mapping):
        raise LocalModelError("OpenAI-compatible response is missing choices")
    message = choices[0].get("message")
    if not isinstance(message, Mapping):
        raise LocalModelError("OpenAI-compatible response is missing message")
    usage = document.get("usage")
    usage = usage if isinstance(usage, Mapping) else {}
    return LocalModelReply(
        provider=profile.provider,
        model=str(document.get("model") or profile.model)[:256],
        content=str(message.get("content", ""))[:MAX_MODEL_CONTENT_CHARS],
        tool_calls=_tool_calls(message.get("tool_calls")),
        usage={
            "prompt_tokens": _safe_int(usage.get("prompt_tokens")),
            "completion_tokens": _safe_int(usage.get("completion_tokens")),
        },
    )


def _tool_calls(value: object) -> tuple[ModelToolCall, ...]:
    if not isinstance(value, list):
        return ()
    output = []
    for index, row in enumerate(value[:MAX_MODEL_TOOL_CALLS]):
        if not isinstance(row, Mapping):
            continue
        function = row.get("function")
        if not isinstance(function, Mapping):
            continue
        name = str(function.get("name", ""))[:128]
        arguments = function.get("arguments", {})
        if isinstance(arguments, str):
            if len(arguments) > 64_000:
                raise LocalModelError("tool arguments exceed the local bound")
            try:
                arguments = json.loads(arguments or "{}")
            except json.JSONDecodeError as exc:
                raise LocalModelError(f"tool arguments are not valid JSON: {exc.msg}") from exc
        if not isinstance(arguments, Mapping):
            raise LocalModelError("tool arguments must be a JSON object")
        _ensure_json_size(arguments, 64_000, "tool arguments")
        output.append(
            ModelToolCall(
                id=str(row.get("id") or f"call-{index}")[:256],
                name=name,
                arguments=dict(arguments),
            )
        )
    return tuple(output)


def _model_names(document: Mapping[str, object], provider: str) -> list[str]:
    key = "models" if provider == "ollama" else "data"
    values = document.get(key)
    if not isinstance(values, list):
        return []
    output = []
    for row in values:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name") if provider == "ollama" else row.get("id")
        if isinstance(name, str) and name:
            output.append(name[:256])
    return output


def _openai_tool_calls(value: object) -> list[dict[str, object]]:
    if not isinstance(value, (list, tuple)):
        return []
    output = []
    for row in value[:MAX_MODEL_TOOL_CALLS]:
        if not isinstance(row, Mapping):
            continue
        function = row.get("function")
        if not isinstance(function, Mapping):
            continue
        arguments = function.get("arguments", {})
        if not isinstance(arguments, str):
            arguments = json.dumps(
                arguments,
                ensure_ascii=False,
                separators=(",", ":"),
            )
        output.append(
            {
                "id": str(row.get("id", ""))[:256],
                "type": "function",
                "function": {
                    "name": str(function.get("name", ""))[:128],
                    "arguments": arguments[:64_000],
                },
            }
        )
    return output


def _request_json(
    method: str,
    url: str,
    payload: dict[str, object] | None,
    timeout_seconds: int,
) -> dict[str, Any]:
    _validated_loopback_url(url.rsplit("/api/", 1)[0].rsplit("/v1/", 1)[0])
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if len(data) > MAX_MODEL_REQUEST_BYTES:
            raise LocalModelError("model request exceeds the local bound")
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=headers, method=method)
    opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            raw = response.read(MAX_MODEL_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        raise LocalModelError(f"local model HTTP {exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise LocalModelError(f"local model is unavailable: {exc}") from exc
    if len(raw) > MAX_MODEL_RESPONSE_BYTES:
        raise LocalModelError("model response exceeds the local bound")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LocalModelError("local model returned invalid JSON") from exc
    if not isinstance(document, dict):
        raise LocalModelError("local model response must be a JSON object")
    return document


def _ensure_json_size(value: object, maximum: int, label: str) -> None:
    size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
    if size > maximum:
        raise LocalModelError(f"{label} exceeds {maximum} bytes")


def _safe_int(value: object) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0
