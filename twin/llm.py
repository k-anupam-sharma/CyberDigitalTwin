"""LM Studio OpenAI-compatible LLM client for plain-English explanations."""

import json
import logging
from collections.abc import Iterator
from typing import Any

import httpx

from twin.config import LLMConfig

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are a defensive cybersecurity analyst explaining a Digital Twin risk report "
    "to a non-technical teacher. Use ONLY the numbers, asset names, and facts provided "
    "in the JSON context. NEVER invent, estimate, or modify any numbers or scores. "
    "Keep your response clear, concise, and structured into:\n"
    "1. Short Explanation (plain English)\n"
    "2. Attack Story (what could happen if unaddressed)\n"
    "3. Top 3 Prioritized Fixes"
)


class LMStudioClient:
    """Client for local LM Studio OpenAI-compatible API."""

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self.base_url = config.base_url.rstrip("/")

    def detect_model(self) -> str | None:
        """Auto-detect loaded model via GET /models, or return configured model."""
        if self.config.model and self.config.model.lower() != "auto":
            return self.config.model
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.base_url}/models")
                resp.raise_for_status()
                data = resp.json().get("data", [])
                if data:
                    return str(data[0]["id"])
        except Exception as exc:
            logger.debug("LM Studio model detection failed: %s", exc)
        return None

    def stream_analysis(self, context_json: dict[str, Any], user_prompt: str) -> Iterator[str]:
        """Stream explanation tokens from LM Studio; yields 'AI analyst offline' if unreachable."""
        model_id = self.detect_model()
        if not model_id:
            yield "AI analyst offline (LM Studio server unreachable or no model loaded)."
            return

        payload = {
            "model": model_id,
            "temperature": self.config.temperature,
            "stream": True,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": f"{user_prompt}\n\nComputed Facts (JSON):\n{json.dumps(context_json, indent=2)}",
                },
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
        except Exception as exc:
            logger.debug("LM Studio streaming failed: %s", exc)
            yield "\n[AI analyst offline]"

    def ask(self, context_json: dict[str, Any], question: str) -> str:
        """Synchronous question answering over computed twin facts."""
        return "".join(self.stream_analysis(context_json, f"Answer this question: {question}"))
