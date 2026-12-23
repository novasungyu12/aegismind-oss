"""실제 LLM 클라이언트 (로컬 Ollama 자동 감지 + OpenAI 호환 API 지원)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

DEFAULT_OLLAMA_BASE = "http://127.0.0.1:11434"


@dataclass
class LLMResponse:
    content: str
    model: str
    latency_ms: int
    live: bool
    provider: str
    error: str | None = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


class RealLLMClient:
    def __init__(
        self,
        upstream_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        auto_discover_ollama: bool = True,
    ) -> None:
        self.explicit_url = upstream_url.rstrip("/") if upstream_url else None
        self.api_key = api_key
        self.auto_discover_ollama = auto_discover_ollama
        self.provider: str = "offline_mock"
        self.base_url: str | None = None
        self.model: str = model or ""
        self.available_models: list[str] = []
        self.connected: bool = False
        self.last_error: str | None = None
        self.refresh()

    def _probe_ollama(self, base: str = DEFAULT_OLLAMA_BASE, timeout: float = 2.0) -> list[str]:
        url = f"{base.rstrip('/')}/api/tags"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return [str(m["name"]) for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
        except (urllib.error.URLError, ValueError, OSError, KeyError):
            return []

    def refresh(self) -> dict[str, Any]:
        self.last_error = None
        if self.explicit_url:
            if self.explicit_url.endswith("/chat/completions"):
                self.base_url = self.explicit_url
            elif self.explicit_url.endswith("/v1"):
                self.base_url = f"{self.explicit_url}/chat/completions"
            else:
                self.base_url = f"{self.explicit_url}/v1/chat/completions"
            if "11434" in self.explicit_url or "ollama" in self.explicit_url.lower():
                self.provider = "ollama"
                models = self._probe_ollama(self.explicit_url.split("/v1")[0].rstrip("/"))
                self.available_models = models
                self.connected = bool(models)
                if models and (not self.model or self.model not in models):
                    self.model = models[0]
            else:
                self.provider = "openai_compat"
                self.connected = True
                if not self.model:
                    self.model = "gpt-4o-mini"
                self.available_models = [self.model]
            return self.status()

        if self.auto_discover_ollama:
            models = self._probe_ollama(DEFAULT_OLLAMA_BASE)
            if models:
                self.provider = "ollama"
                self.base_url = f"{DEFAULT_OLLAMA_BASE}/v1/chat/completions"
                self.available_models = models
                self.connected = True
                if not self.model or self.model not in models:
                    self.model = models[0]
                return self.status()

        self.provider = "offline_mock"
        self.base_url = None
        self.available_models = []
        self.connected = False
        return self.status()

    def configure(
        self,
        upstream_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        if upstream_url is not None:
            self.explicit_url = upstream_url.strip().rstrip("/") or None
        if api_key is not None:
            self.api_key = api_key.strip() or None
        if model is not None:
            self.model = model.strip()
        return self.refresh()

    def status(self) -> dict[str, Any]:
        return {
            "connected": self.connected,
            "provider": self.provider,
            "base_url": self.base_url or "",
            "model": self.model or "",
            "available_models": list(self.available_models),
            "last_error": self.last_error,
        }

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 240,
        timeout: int = 30,
    ) -> LLMResponse:
        if not self.connected or not self.base_url:
            return LLMResponse("", self.model or "offline-mock", 0, False, self.provider, "연결된 실제 LLM이 없습니다.")
        target_model = model or self.model
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            self.base_url,
            data=json.dumps({
                "model": target_model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens, "stream": False,
            }).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                elapsed = int((time.perf_counter() - t0) * 1000)
                msg = data["choices"][0]["message"]
                raw_tcs = msg.get("tool_calls") or []
                return LLMResponse(
                    str(msg.get("content") or "").strip(),
                    str(data.get("model", target_model)),
                    elapsed,
                    True,
                    self.provider,
                    tool_calls=raw_tcs if isinstance(raw_tcs, list) else [],
                )
        except (urllib.error.URLError, KeyError, IndexError, ValueError, OSError) as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            self.last_error = str(exc)
            return LLMResponse("", target_model, elapsed, False, self.provider, str(exc))
