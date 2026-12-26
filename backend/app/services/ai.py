"""AI copilot helpers.

The deterministic risk, validation and remediation engines remain authoritative.
This module only produces explanatory text from already-computed, tenant-scoped
data when an AI provider is configured. It never changes scores or actions.
"""
from __future__ import annotations

from typing import Any

from ..config import get_settings


def ai_available() -> bool:
    s = get_settings()
    return bool(s.narrative_enabled and s.narrative_base_url and s.narrative_api_key)


def _chat(prompt: str, *, max_tokens: int = 400) -> str:
    s = get_settings()
    if not ai_available():
        return ""
    try:
        import httpx

        with httpx.Client(timeout=30) as client:
            res = client.post(
                s.narrative_base_url.rstrip("/") + "/chat/completions",
                headers={"Authorization": f"Bearer {s.narrative_api_key}"},
                json={
                    "model": s.narrative_model,
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "You are the RAT Flea CoadBeat AI copilot. "
                                "Explain security posture in plain English. "
                                "Never change, invent or override scores, priorities, approvals or actions. "
                                "If data is missing, say so."
                            ),
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "max_tokens": max_tokens,
                    "temperature": 0.2,
                },
            )
            res.raise_for_status()
            data = res.json()
            return (data["choices"][0]["message"]["content"] or "").strip()
    except Exception:
        return ""


def executive_summary(context: dict[str, Any]) -> str:
    prompt = "Summarise this security posture in 5 short bullets. Data: " + str(context)
    return _chat(prompt, max_tokens=300) or "AI is not configured. Enable COADBEAT_NARRATIVE_ENABLED and set provider credentials."


def explain_finding(context: dict[str, Any]) -> str:
    prompt = "Explain this finding in plain English for a security engineer. Data: " + str(context)
    return _chat(prompt, max_tokens=300) or "AI is not configured. Enable COADBEAT_NARRATIVE_ENABLED and set provider credentials."


def summarise_text(text: str) -> str:
    prompt = "Summarise the following in 3 short bullets: " + text
    return _chat(prompt, max_tokens=200) or "AI is not configured. Enable COADBEAT_NARRATIVE_ENABLED and set provider credentials."
