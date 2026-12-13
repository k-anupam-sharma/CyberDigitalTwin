"""Local LM Studio AI Analyst for plain-English file safety explanations."""

import json
from collections.abc import Iterator
from typing import Any

import httpx

from sandbox.config import LLMConfig

SYSTEM_PROMPT = (
    "You are a friendly cybersecurity helper explaining to a non-technical user "
    "whether a downloaded file is safe or unsafe to install. "
    "Use ONLY the facts provided in the JSON. Never invent numbers or claims. "
    "Give: (1) A clear Safe / Unsafe / Caution verdict, (2) Why in 2 simple sentences, "
    "and (3) What the user should do next."
)


class LMStudioAnalyst:
    """OpenAI-compatible client for local LM Studio."""

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self.base_url = config.base_url.rstrip("/")

    def detect_model(self) -> str | None:
        if self.config.model and self.config.model.lower() != "auto":
            return self.config.model
        try:
            with httpx.Client(timeout=2.5) as client:
                resp = client.get(f"{self.base_url}/models")
                resp.raise_for_status()
                data = resp.json().get("data", [])
                if data:
                    return str(data[0]["id"])
        except Exception:
            pass
        return None

    def explain(self, facts: dict[str, Any]) -> Iterator[str]:
        model_id = self.detect_model()
        if not model_id:
            yield "AI analyst offline (start LM Studio local server to get plain-English explanations)."
            return

        payload = {
            "model": model_id,
            "temperature": self.config.temperature,
            "stream": True,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"Explain these scan results:\n{json.dumps(facts, indent=2)}"},
            ],
        }
        try:
            with httpx.Client(timeout=self.config.timeout) as client:
                with client.stream("POST", f"{self.base_url}/chat/completions", json=payload) as resp:
                    resp.raise_for_status()
                    for line in resp.iter_lines():
                        if not line or not line.startswith("data: "):
                            continue
                        chunk_str = line[6:].strip()
                        if chunk_str == "[DONE]":
                            break
                        try:
                            chunk = json.loads(chunk_str)
                            delta = chunk["choices"][0].get("delta", {}).get("content")
                            if delta:
                                yield delta
                        except (json.JSONDecodeError, KeyError, IndexError):
                            continue
        except Exception:
            yield "\n[AI analyst offline]"
