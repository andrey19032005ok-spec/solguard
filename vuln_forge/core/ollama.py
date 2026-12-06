"""Small dependency-free Ollama discovery helper.

Ollama exposes an OpenAI-compatible endpoint at ``/v1`` and a native model
catalog at ``/api/tags``. Centurion uses the native endpoint only for discovery;
generation still goes through the OpenAI-compatible ``/v1/chat/completions``
path shared with Gemini/DeepSeek.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

DEFAULT_HOST = "http://127.0.0.1:11434"
PREFERRED_MODELS = (
    "centurion-deep",
    "centurion-fast",
    "qwen2.5-coder:7b",
    "qwen2.5-coder:3b",
    "qwen2.5-coder",
    "qwen2.5:3b",
    "qwen2.5",
    "llama3.1",
    "llama3",
)


def _with_scheme(value: str) -> str:
    value = value.strip().rstrip("/")
    if not value:
        return DEFAULT_HOST
    if not value.startswith(("http://", "https://")):
        value = "http://" + value
    return value


def api_root(base_url: str | None = None) -> str:
    """Return the native Ollama root (``http://host:port``)."""
    value = _with_scheme(
        base_url
        or os.environ.get("SOLGUARD_OLLAMA_BASE_URL")
        or os.environ.get("OLLAMA_HOST")
        or DEFAULT_HOST
    )
    if value.endswith("/v1"):
        value = value[:-3]
    return value.rstrip("/")


def openai_base_url(base_url: str | None = None) -> str:
    """Return the OpenAI-compatible ``/v1`` endpoint."""
    root = api_root(base_url)
    return root + "/v1"


def list_models(base_url: str | None = None, timeout: float = 2.0) -> list[dict[str, Any]]:
    """List locally installed Ollama models; raise on connection errors."""
    request = urllib.request.Request(api_root(base_url) + "/api/tags", method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    models = []
    for item in payload.get("models", []):
        name = item.get("name") or item.get("model") or ""
        if not name:
            continue
        models.append(
            {
                "name": name,
                "size": item.get("size"),
                "modified_at": item.get("modified_at"),
            }
        )
    return models


def preferred_model(models: list[dict[str, Any]], requested: str = "") -> str:
    if requested and requested.lower() not in {"auto", "default"}:
        return requested
    names = [item["name"] for item in models]
    for preferred in PREFERRED_MODELS:
        for name in names:
            if name == preferred or name.startswith(preferred + ":"):
                return name
    return names[0] if names else ""


def detect(base_url: str | None = None, timeout: float = 1.0) -> dict[str, Any]:
    """Probe Ollama without raising; useful for CLI/UI status."""
    root = api_root(base_url)
    try:
        models = list_models(root, timeout=timeout)
        return {
            "available": True,
            "base_url": root,
            "openai_base_url": root + "/v1",
            "models": models,
            "preferred": preferred_model(models),
        }
    except (OSError, urllib.error.URLError, ValueError, json.JSONDecodeError) as error:
        return {
            "available": False,
            "base_url": root,
            "openai_base_url": root + "/v1",
            "models": [],
            "preferred": "",
            "error": str(error),
        }
