"""Storage adapter for report artifacts and workspaces.

Local filesystem is the default. When ``COADBEAT_STORAGE_BACKEND=s3`` and the
required S3 settings are present, artifacts are stored in an S3-compatible
bucket using server-side encryption.
"""
from __future__ import annotations

import io
from pathlib import Path
from typing import BinaryIO

from ..config import get_settings


def _s3_client():
    settings = get_settings()
    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError("boto3 is required for S3 storage. Install it or use local storage.") from exc
    kwargs = {"region_name": settings.s3_region}
    if settings.s3_endpoint_url:
        kwargs["endpoint_url"] = settings.s3_endpoint_url
    if settings.s3_access_key_id and settings.s3_secret_access_key:
        kwargs["aws_access_key_id"] = settings.s3_access_key_id
        kwargs["aws_secret_access_key"] = settings.s3_secret_access_key
    return boto3.client("s3", **kwargs)


def storage_backend() -> str:
    settings = get_settings()
    if settings.storage_backend == "s3" and settings.s3_bucket:
        return "s3"
    return "local"


def save_bytes(key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
    settings = get_settings()
    if storage_backend() == "s3":
        client = _s3_client()
        client.put_object(Bucket=settings.s3_bucket, Key=key, Body=data, ContentType=content_type, ServerSideEncryption="AES256")
        return f"s3://{settings.s3_bucket}/{key}"
    path = settings.data_dir / "storage" / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return str(path)


def read_bytes(location: str) -> bytes:
    settings = get_settings()
    if location.startswith("s3://"):
        import boto3

        _, _, rest = location.partition("s3://")
        bucket, _, key = rest.partition("/")
        client = _s3_client()
        obj = client.get_object(Bucket=bucket, Key=key)
        return obj["Body"].read()
    return Path(location).read_bytes()


def exists(location: str) -> bool:
    try:
        read_bytes(location)
        return True
    except Exception:
        return False
