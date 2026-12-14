"""Local LM Studio AI Analyst for plain-English file safety explanations."""

import json
import re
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

    def _candidate_base_urls(self) -> list[str]:
        urls = [self.base_url]
        if "://localhost:" in self.base_url:
            urls.append(self.base_url.replace("://localhost:", "://127.0.0.1:", 1))
        elif "://localhost/" in self.base_url or self.base_url.endswith("://localhost"):
            urls.append(self.base_url.replace("://localhost", "://127.0.0.1", 1))
        return urls

    @staticmethod
    def _root_url(base_url: str) -> str:
        return base_url[:-3] if base_url.endswith("/v1") else base_url

    def _probe_models(self) -> tuple[str | None, str | None, str]:
        """
        Return (active_base_url, model_id, status_reason).
        Prefers LM Studio's /api/v0/models to pick an actually *loaded* chat model.
        """
        if self.config.model and self.config.model.lower() != "auto":
            return self.base_url, self.config.model, "configured"

        last_err = ""
        for base in self._candidate_base_urls():
            root = self._root_url(base)
            # 1. Prefer LM Studio native /api/v0/models so we only pick a loaded non-embedding model
            try:
                with httpx.Client(timeout=3.0) as client:
                    resp = client.get(f"{root}/api/v0/models")
                    if resp.status_code == 200:
                        models = resp.json().get("data", [])
                        loaded = [
                            m
                            for m in models
                            if m.get("state") == "loaded" and m.get("type") != "embeddings"
                        ]
                        if loaded:
                            # Prefer standard LLM over VLM if both are loaded
                            llms = [m for m in loaded if m.get("type") == "llm"]
                            chosen = llms[0] if llms else loaded[0]
                            return base, str(chosen["id"]), "loaded"
                        if models:
                            return (
                                base,
                                None,
                                "LM Studio server is running, but no chat model is currently loaded.",
                            )
            except Exception as exc:
                last_err = str(exc)

            # 2. Fallback to standard OpenAI /v1/models
            try:
                with httpx.Client(timeout=3.0) as client:
                    resp = client.get(f"{base}/models")
                    resp.raise_for_status()
                    data = resp.json().get("data", [])
                    candidates = [
                        str(m["id"])
                        for m in data
                        if "embed" not in str(m.get("id", "")).lower()
                        and "diffusion" not in str(m.get("id", "")).lower()
                    ]
                    if candidates:
                        return base, candidates[0], "v1_models"
                    if data:
                        return base, str(data[0]["id"]), "v1_models"
            except Exception as exc:
                last_err = str(exc)

        reason = (
            f"AI analyst offline (could not reach LM Studio at {self.base_url}: {last_err})."
            if last_err
            else "AI analyst offline (start LM Studio local server to get plain-English explanations)."
        )
        return None, None, reason

    def detect_model(self) -> str | None:
        _, model_id, _ = self._probe_models()
        return model_id

    @staticmethod
    def _strip_think_tags(text: str) -> str:
        return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    def explain(self, facts: dict[str, Any]) -> Iterator[str]:
        active_base, model_id, status_reason = self._probe_models()
        if not model_id or not active_base:
            yield status_reason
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
        timeout = httpx.Timeout(connect=5.0, read=max(self.config.timeout, 30.0), write=15.0, pool=5.0)
        emitted_any = False
        in_think = False
        try:
            with httpx.Client(timeout=timeout) as client:
                with client.stream("POST", f"{active_base}/chat/completions", json=payload) as resp:
                    resp.raise_for_status()
                    for line in resp.iter_lines():
                        if not line or not line.startswith("data: "):
                            continue
                        chunk_str = line[6:].strip()
                        if chunk_str == "[DONE]":
                            break
                        try:
                            chunk = json.loads(chunk_str)
                            delta_obj = chunk["choices"][0].get("delta", {})
                            delta = delta_obj.get("content")
                            if not delta:
                                continue
                            # Suppress <think>...</think> blocks if a reasoning model emits them inline
                            if "<think>" in delta:
                                in_think = True
                                delta = delta.split("<think>", 1)[0]
                            if in_think:
                                if "</think>" in delta:
                                    in_think = False
                                    delta = delta.split("</think>", 1)[1]
                                else:
                                    continue
                            if delta:
                                emitted_any = True
                                yield delta
                        except (json.JSONDecodeError, KeyError, IndexError):
                            continue

            # Fallback to non-streaming if server returned empty stream
            if not emitted_any:
                payload["stream"] = False
                with httpx.Client(timeout=timeout) as client:
                    resp = client.post(f"{active_base}/chat/completions", json=payload)
                    resp.raise_for_status()
                    content = resp.json()["choices"][0]["message"].get("content", "")
                    cleaned = self._strip_think_tags(content)
                    if cleaned:
                        yield cleaned
                    else:
                        yield "LM Studio responded without text output."
        except httpx.TimeoutException:
            yield "\n[AI analyst timed out waiting for LM Studio response — try a faster model or increase llm.timeout in config.yaml]"
        except httpx.HTTPStatusError as exc:
            yield f"\n[LM Studio returned HTTP {exc.response.status_code}: {exc.response.text[:160]}]"
        except Exception as exc:
            yield f"\n[AI analyst offline: {exc}]"
