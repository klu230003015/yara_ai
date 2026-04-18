from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Literal

from thkme.yara import YaraInputs, generate_yara_rule


Provider = Literal["none", "ollama", "openai_compat"]


@dataclass(frozen=True)
class AIConfig:
    provider: Provider = "none"
    base_url: str = "http://localhost:11434"
    model: str = "llama3.1"
    api_key: str = ""
    timeout_s: float = 60.0

    @staticmethod
    def from_env() -> "AIConfig":
        provider = (os.getenv("THKME_AI_PROVIDER") or "none").strip().lower()
        if provider not in {"none", "ollama", "openai_compat"}:
            provider = "none"
        base_url = (os.getenv("THKME_AI_BASE_URL") or "http://localhost:11434").strip()
        model = (os.getenv("THKME_AI_MODEL") or "llama3.1").strip()
        api_key = (os.getenv("THKME_AI_API_KEY") or "").strip()
        return AIConfig(provider=provider, base_url=base_url, model=model, api_key=api_key)


def _http_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout_s: float) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    for k, v in headers.items():
        req.add_header(k, v)
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _ollama_generate(cfg: AIConfig, prompt: str) -> str:
    url = cfg.base_url.rstrip("/") + "/api/generate"
    payload = {"model": cfg.model, "prompt": prompt, "stream": False}
    try:
        out = _http_json(url, payload, headers={}, timeout_s=cfg.timeout_s)
    except (urllib.error.URLError, socket.timeout) as e:
        raise RuntimeError(f"Ollama call failed: {e}") from e
    text = (out.get("response") or "").strip()
    if not text:
        raise RuntimeError("Ollama returned empty response")
    return text


def _openai_compat_generate(cfg: AIConfig, prompt: str) -> str:
    if not cfg.api_key:
        raise RuntimeError("Set THKME_AI_API_KEY (or enter it in Settings) for openai_compat.")
    url = cfg.base_url.rstrip("/") + "/v1/chat/completions"
    payload = {
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": "You write YARA rules. Output only the rule text."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }
    headers = {"Authorization": f"Bearer {cfg.api_key}"}
    try:
        out = _http_json(url, payload, headers=headers, timeout_s=cfg.timeout_s)
    except (urllib.error.URLError, socket.timeout) as e:
        raise RuntimeError(f"openai_compat call failed: {e}") from e
    choices = out.get("choices") or []
    if not choices:
        raise RuntimeError("openai_compat returned no choices")
    msg = (choices[0].get("message") or {}).get("content") or ""
    msg = msg.strip()
    if not msg:
        raise RuntimeError("openai_compat returned empty message")
    return msg


def _prompt_yara(inputs: YaraInputs, hint: str) -> str:
    base = generate_yara_rule(inputs)
    return (
        "Improve this YARA rule to better match the intent.\n"
        "Constraints:\n"
        "- Keep rule name the same.\n"
        "- Keep it valid YARA syntax.\n"
        "- Prefer reducing false positives.\n"
        "- Don't add external module dependencies.\n"
        f"User intent: {hint or '(none)'}\n\n"
        "Current rule:\n"
        f"{base}\n"
    )


def ai_generate_yara(cfg: AIConfig, inputs: YaraInputs, hint: str) -> str:
    if cfg.provider == "none":
        return generate_yara_rule(inputs)

    prompt = _prompt_yara(inputs, hint)
    if cfg.provider == "ollama":
        return _ollama_generate(cfg, prompt)
    if cfg.provider == "openai_compat":
        return _openai_compat_generate(cfg, prompt)
    raise RuntimeError(f"Unknown provider: {cfg.provider}")
