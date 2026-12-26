"""Optional narrative phrasing layer.

The deterministic risk and remediation engines remain authoritative. This
module only rephrases a supplied summary when explicitly enabled and configured.
"""
from __future__ import annotations

from ..config import get_settings


def narrative_available() -> bool:
    s = get_settings()
    return bool(s.narrative_enabled and s.narrative_base_url and s.narrative_api_key)


def rephrase(text: str, *, max_tokens: int = 200) -> str:
    s = get_settings()
    if not narrative_available():
        return text
    try:
        import httpx

        with httpx.Client(timeout=20) as client:
            res = client.post(
                s.narrative_base_url.rstrip("/") + "/chat/completions",
                headers={"Authorization": f"Bearer {s.narrative_api_key}"},
                json={
                    "model": s.narrative_model,
                    "messages": [
                        {"role": "system", "content": "You rephrase security summaries. Do not change facts, numbers, scores or recommendations."},
                        {"role": "user", "content": text},
                    ],
                    "max_tokens": max_tokens,
                    "temperature": 0.2,
                },
            )
            res.raise_for_status()
            data = res.json()
            return data["choices"][0]["message"]["content"].strip() or text
    except Exception:
        return text
