"""Code generation via the canonical cloud_dog_llm client (NF1.6 / FR1.8).

cloud_dog_llm is a hard runtime dependency — the service refuses to generate code
without it (no silent FakeCodeGenerator fallback at runtime). FakeCodeGenerator is
retained ONLY for unit tests and is never wired by the app factory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

# Required at import time — NF1.6 forbids a bespoke/absent LLM path at runtime.
from cloud_dog_llm import LLMRequest, Message, SessionContext, get_llm_client


@dataclass(frozen=True)
class GenerationResult:
    code: str
    language: str
    explanation: str = ""


@runtime_checkable
class CodeGenerator(Protocol):
    async def generate(
        self,
        description: str,
        language: str = "python",
        context: str = "",
    ) -> GenerationResult: ...


class LLMCodeGenerator:
    """Code generation via cloud_dog_llm. Ollama is the default provider; when a
    fallback base_url is configured the generator retries llm1 → llm2."""

    def __init__(
        self,
        *,
        provider: str = "ollama",
        model: str = "",
        base_url: str = "",
        api_key: str = "",
        fallback_base_url: str = "",
        temperature: float = 0.2,
        max_tokens: int = 2048,
        timeout_seconds: float = 360.0,
        system_prompt: str = "",
    ) -> None:
        self.provider = provider or "ollama"
        self.model = model
        self.base_url = base_url
        self.api_key = api_key
        self.fallback_base_url = fallback_base_url
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout_seconds = timeout_seconds
        self.system_prompt = system_prompt

    def _client_config(self, base_url: str) -> dict[str, Any]:
        return {
            "llm": {"default_provider": self.provider},
            "providers": {
                self.provider: {
                    "enabled": True,
                    "base_url": base_url,
                    "model": self.model,
                    "api_key": self.api_key,
                    "timeout_seconds": self.timeout_seconds,
                }
            },
        }

    async def generate(
        self,
        description: str,
        language: str = "python",
        context: str = "",
    ) -> GenerationResult:
        prompt = self._build_prompt(description, language, context)
        text = await self._invoke(prompt)
        code = self._extract_code(text, language)
        return GenerationResult(code=code, language=language, explanation=text)

    async def _invoke(self, prompt: str) -> str:
        endpoints = [u for u in (self.base_url, self.fallback_base_url) if u]
        if not endpoints:
            raise RuntimeError("LLMCodeGenerator: no LLM base_url configured (llm.base_url)")
        messages: list[Message] = []
        if self.system_prompt:
            messages.append(Message(role="system", content=self.system_prompt))
        messages.append(Message(role="user", content=prompt))

        last_error: Exception | None = None
        for base_url in endpoints:
            try:
                client = get_llm_client(self._client_config(base_url))
                request = LLMRequest(
                    messages=messages,
                    model=self.model,
                    provider_id=self.provider,
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                )
                session_id = uuid4().hex
                response = await client.chat(
                    request, session=SessionContext(session_id=session_id, correlation_id=session_id)
                )
                return str(getattr(response, "content", "") or "")
            except Exception as exc:  # noqa: BLE001 — try next endpoint (llm1 -> llm2)
                last_error = exc
        raise RuntimeError(f"LLM generation failed on all endpoints {endpoints}: {last_error}")

    @staticmethod
    def _build_prompt(description: str, language: str, context: str) -> str:
        lang_label = "Python 3" if language == "python" else "Node.js"
        parts = [
            f"Generate {lang_label} code that does the following:\n\n{description}",
            "\nReturn ONLY the code inside a single fenced code block.",
        ]
        if context:
            parts.insert(1, f"\nContext:\n{context}")
        return "\n".join(parts)

    @staticmethod
    def _extract_code(response: str, language: str) -> str:
        pattern = rf"```(?:{language}|python|javascript|js|node)?\s*\n(.*?)```"
        match = re.search(pattern, response, re.DOTALL)
        if match:
            return match.group(1).strip()
        lines = response.strip().splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()


class FakeCodeGenerator:
    """Test fake — deterministic code, no LLM calls. UNIT TESTS ONLY (never wired at runtime)."""

    def __init__(self, *, code: str = "", language: str = "python") -> None:
        self._code = code
        self._language = language

    async def generate(
        self,
        description: str,
        language: str = "python",
        context: str = "",
    ) -> GenerationResult:
        lang = language or self._language
        code = self._code or self._default_code(lang, description)
        return GenerationResult(code=code, language=lang, explanation=f"Fake: {description}")

    @staticmethod
    def _default_code(language: str, description: str) -> str:
        if language == "node":
            return 'console.log("Generated");'
        return 'print("Generated")'
