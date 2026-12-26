"""Pytest configuration. Sets an isolated data directory before the app is imported."""
from __future__ import annotations

import os
import tempfile

os.environ["COADBEAT_DATA_DIR"] = tempfile.mkdtemp(prefix="coadbeat-test-")
os.environ["COADBEAT_ENV"] = "development"
os.environ["COADBEAT_DEMO_MODE"] = "true"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


def demo_headers(client: TestClient, role: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/demo", json={"role": role})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture(scope="session")
def tokens(client):
    return {role: demo_headers(client, role) for role in [
        "platform_admin", "security_architect", "security_analyst", "developer", "cloud_engineer",
        "remediation_approver", "compliance_auditor", "executive_readonly",
    ]}


def finding_id_by_code(client: TestClient, headers: dict[str, str], code: str) -> int:
    items = client.get("/api/v1/findings?page_size=100", headers=headers).json()["items"]
    return next(f["id"] for f in items if f["code"] == code)
