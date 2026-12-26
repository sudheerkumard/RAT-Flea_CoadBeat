"""Local storage adapter for report artifacts."""
from __future__ import annotations

from pathlib import Path

from ..config import get_settings


def save_bytes(key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
    path = get_settings().data_dir / "storage" / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return str(path)


def read_bytes(location: str) -> bytes:
    return Path(location).read_bytes()


def exists(location: str) -> bool:
    try:
        Path(location).read_bytes()
        return True
    except Exception:
        return False