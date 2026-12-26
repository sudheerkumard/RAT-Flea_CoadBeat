"""Tests for the live read-only Wazuh connector."""
from __future__ import annotations

import json

import httpx

from app.connectors import wazuh

ALERTS = [
    {
        "_id": "wzh-live-1",
        "_index": "wazuh-alerts-4.x-2026.12.26",
        "_source": {
            "timestamp": "2026-12-26T05:00:00.000Z",
            "rule": {
                "id": "5710",
                "level": 12,
                "description": "SSH brute force attempt",
                "groups": ["syslog", "sshd"],
                "mitre": {"id": ["T1110"]},
            },
            "agent": {"id": "001", "name": "analytics-storage", "ip": "10.0.0.5"},
            "location": "/var/log/auth.log",
            "full_log": "Dec 26 05:00:00 host sshd[1]: Failed password for root",
            "data": {"srcip": "203.0.113.9"},
        },
    },
    {
        "_id": "wzh-live-2",
        "_index": "wazuh-alerts-4.x-2026.12.26",
        "_source": {
            "timestamp": "2026-12-26T05:01:00.000Z",
            "rule": {"id": "5501", "level": 5, "description": "PAM login session opened"},
            "agent": {"id": "002", "name": "unknown-host"},
        },
    },
]


def _set_env(monkeypatch, tenant_slug: str = "rat-flea-demo") -> None:
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://wazuh.test:9200")
    monkeypatch.setenv("WAZUH_INDEXER_USER", "wazuh-ro")
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "reader-secret")
    monkeypatch.setenv("WAZUH_TENANT_SLUG", tenant_slug)
    monkeypatch.delenv("WAZUH_MIN_LEVEL", raising=False)
    monkeypatch.delenv("WAZUH_SYNC_LIMIT", raising=False)


def _wazuh_integration(client, headers) -> dict:
    items = client.get("/api/v1/integrations", headers=headers).json()["items"]
    return next(i for i in items if i["key"] == "wazuh")


def _alerts(client, headers) -> list[dict]:
    return client.get("/api/v1/alerts?page_size=100", headers=headers).json()["items"]


def _mock_client(handler):
    return lambda: httpx.Client(transport=httpx.MockTransport(handler), base_url="https://wazuh.test:9200")


def test_wazuh_refuses_when_env_missing(client, tokens, monkeypatch):
    for name in wazuh.REQUIRED_ENV:
        monkeypatch.delenv(name, raising=False)
    headers = tokens["security_architect"]
    integration = _wazuh_integration(client, headers)
    assert integration["live_connector"] is True
    assert "WAZUH_INDEXER_URL" in integration["env_missing"]
    assert "WAZUH_TENANT_SLUG" in integration["env_missing"]
    before = len(_alerts(client, headers))
    checked = client.post(f"/api/v1/integrations/{integration['id']}/check", headers=headers)
    assert checked.status_code == 200
    body = checked.json()["integration"]
    assert body["health"]["last_result"] == "not_configured"
    assert body["health"]["live"] is False
    assert body["status"] == "not_configured"
    refused = client.post(f"/api/v1/integrations/{integration['id']}/sync", headers=headers)
    assert refused.status_code == 409
    assert "WAZUH_INDEXER_URL" in refused.json()["detail"]
    assert len(_alerts(client, headers)) == before


def test_wazuh_reports_bad_credentials_honestly(client, tokens, monkeypatch):
    _set_env(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    monkeypatch.setattr(wazuh, "_client", _mock_client(handler))
    headers = tokens["security_architect"]
    integration = _wazuh_integration(client, headers)
    res = client.post(f"/api/v1/integrations/{integration['id']}/check", headers=headers)
    assert res.status_code == 200
    payload = res.json()["integration"]
    assert payload["health"]["live"] is False
    assert payload["health"]["last_result"] == "auth_failed"
    assert payload["status"] == "error"
    assert "reader-secret" not in res.text
    refused = client.post(f"/api/v1/integrations/{integration['id']}/sync", headers=headers)
    assert refused.status_code == 502
    assert "reader-secret" not in refused.text


def test_wazuh_live_sync_is_idempotent_and_tenant_bound(client, tokens, monkeypatch):
    _set_env(monkeypatch)
    monkeypatch.setenv("WAZUH_MIN_LEVEL", "4")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET" and request.url.path == "/":
            return httpx.Response(200, json={"cluster_name": "wazuh-cluster", "version": {"number": "4.14.0"}})
        if request.method == "POST" and request.url.path.endswith("/_search"):
            return httpx.Response(200, json={"hits": {"total": {"value": 2, "relation": "eq"}, "hits": ALERTS}})
        return httpx.Response(404, json={})

    monkeypatch.setattr(wazuh, "_client", _mock_client(handler))
    headers = tokens["security_architect"]
    integration = _wazuh_integration(client, headers)

    checked = client.post(f"/api/v1/integrations/{integration['id']}/check", headers=headers)
    assert checked.status_code == 200
    payload = checked.json()["integration"]
    assert payload["health"]["live"] is True
    assert payload["health"]["last_result"] == "ok"
    assert payload["status"] == "configured"

    before = len(_alerts(client, headers))
    synced = client.post(f"/api/v1/integrations/{integration['id']}/sync", headers=headers)
    assert synced.status_code == 200, synced.text
    body = synced.json()
    assert body["live"] is True
    assert body["result"]["created"] == 2
    assert body["result"]["updated"] == 0
    assert "reader-secret" not in synced.text

    search_calls = [json.loads(r.content) for r in seen if r.url.path.endswith("/_search")]
    assert search_calls[0]["query"]["bool"]["filter"][0]["range"]["rule.level"]["gte"] == 4
    assert all(r.url.path == "/" or "wazuh-alerts" in r.url.path for r in seen)

    alerts = _alerts(client, headers)
    assert len(alerts) == before + 2
    imported = {a["external_id"]: a for a in alerts if a["external_id"].startswith("wzh-live-")}
    first = imported["wzh-live-1"]
    assert first["severity"] == "critical"
    assert first["status"] == "open"
    assert first["source"] == "Wazuh"
    assert first["asset_name"] == "analytics-storage"
    assert first["recommended_actions"] == []
    assert first["details"]["rule_id"] == "5710"
    assert first["details"]["source_ip"] == "203.0.113.9"
    second = imported["wzh-live-2"]
    assert second["severity"] == "medium"
    assert second["asset_id"] is None

    again = client.post(f"/api/v1/integrations/{integration['id']}/sync", headers=headers)
    assert again.status_code == 200
    assert again.json()["result"]["created"] == 0
    assert again.json()["result"]["updated"] == 2
    assert len(_alerts(client, headers)) == before + 2

    # The same Wazuh instance cannot feed another tenant.
    _set_env(monkeypatch, tenant_slug="another-tenant")
    denied = client.post(f"/api/v1/integrations/{integration['id']}/sync", headers=headers)
    assert denied.status_code == 409
    assert "different tenant" in denied.json()["detail"]
    wrong = client.post(f"/api/v1/integrations/{integration['id']}/check", headers=headers)
    assert wrong.json()["integration"]["health"]["last_result"] == "wrong_tenant"
    assert len(_alerts(client, headers)) == before + 2
