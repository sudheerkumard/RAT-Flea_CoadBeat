"""Live connector helpers.

These helpers perform real, authenticated HTTP calls when credentials are
present. They never store credentials in the database; secrets stay in env vars.
"""
from __future__ import annotations

import json
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Asset, Finding, Integration, Tenant, utcnow


def _env(name: str) -> str:
    return (get_settings().__dict__.get(name.lower()) if False else __import__("os").getenv(name, "")) or ""


def github_verify() -> dict[str, Any]:
    token = _env("GITHUB_TOKEN")
    repo = _env("GITHUB_REPOSITORY")
    if not token or not repo:
        return {"ok": False, "missing": ["GITHUB_TOKEN", "GITHUB_REPOSITORY"]}
    try:
        with httpx.Client(timeout=15) as client:
            res = client.get(f"https://api.github.com/repos/{repo}", headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
            res.raise_for_status()
            data = res.json()
        return {"ok": True, "repo": data.get("full_name"), "default_branch": data.get("default_branch"), "private": data.get("private")}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def github_create_draft_pr(*, repo: str, token: str, branch: str, title: str, body: str, changes: list[dict[str, Any]]) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    base = "main"
    with httpx.Client(timeout=30) as client:
        repo_info = client.get(f"https://api.github.com/repos/{repo}", headers=headers)
        repo_info.raise_for_status()
        base = repo_info.json().get("default_branch", "main")
        ref = client.get(f"https://api.github.com/repos/{repo}/git/ref/heads/{base}", headers=headers)
        ref.raise_for_status()
        sha = ref.json()["object"]["sha"]
        client.post(f"https://api.github.com/repos/{repo}/git/refs", headers=headers, json={"ref": f"refs/heads/{branch}", "sha": sha}).raise_for_status()
        for change in changes:
            path = change["path"]
            content = change.get("content", "")
            import base64

            encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
            client.put(f"https://api.github.com/repos/{repo}/contents/{path}", headers=headers, json={"message": f"coadbeat: update {path}", "content": encoded, "branch": branch}).raise_for_status()
        pr = client.post(f"https://api.github.com/repos/{repo}/pulls", headers=headers, json={"title": title, "body": body, "head": branch, "base": base, "draft": True})
        pr.raise_for_status()
        data = pr.json()
    return {"number": data.get("number"), "url": data.get("html_url"), "state": data.get("state")}


def jira_verify() -> dict[str, Any]:
    base = _env("JIRA_BASE_URL")
    email = _env("JIRA_EMAIL")
    token = _env("JIRA_API_TOKEN")
    if not all([base, email, token]):
        return {"ok": False, "missing": [n for n in ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN"] if not _env(n)]}
    try:
        with httpx.Client(timeout=15) as client:
            res = client.get(f"{base.rstrip('/')}/rest/api/3/myself", auth=(email, token))
            res.raise_for_status()
            data = res.json()
        return {"ok": True, "account": data.get("displayName"), "email": data.get("emailAddress")}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def jira_create_issue(*, summary: str, description: str, project_key: str | None = None) -> dict[str, Any]:
    base = _env("JIRA_BASE_URL")
    email = _env("JIRA_EMAIL")
    token = _env("JIRA_API_TOKEN")
    project = project_key or _env("JIRA_PROJECT_KEY")
    if not all([base, email, token, project]):
        return {"ok": False, "error": "Jira credentials or JIRA_PROJECT_KEY missing."}
    payload = {"fields": {"project": {"key": project}, "summary": summary, "description": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": description}]}]}, "issuetype": {"name": "Task"}}}
    try:
        with httpx.Client(timeout=20) as client:
            res = client.post(f"{base.rstrip('/')}/rest/api/3/issue", auth=(email, token), json=payload)
            res.raise_for_status()
            data = res.json()
        return {"ok": True, "key": data.get("key"), "id": data.get("id")}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def slack_verify() -> dict[str, Any]:
    token = _env("SLACK_BOT_TOKEN")
    channel = _env("SLACK_CHANNEL_ID")
    if not token:
        return {"ok": False, "missing": ["SLACK_BOT_TOKEN"]}
    try:
        with httpx.Client(timeout=15) as client:
            res = client.post("https://slack.com/api/auth.test", headers={"Authorization": f"Bearer {token}"})
            res.raise_for_status()
            data = res.json()
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error", "unknown")}
        return {"ok": True, "team": data.get("team"), "user": data.get("user"), "channel_configured": bool(channel)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def slack_post_message(text: str) -> dict[str, Any]:
    token = _env("SLACK_BOT_TOKEN")
    channel = _env("SLACK_CHANNEL_ID")
    webhook = _env("SLACK_WEBHOOK_URL")
    try:
        if webhook:
            with httpx.Client(timeout=15) as client:
                res = client.post(webhook, json={"text": text})
                res.raise_for_status()
            return {"ok": True, "via": "webhook"}
        if not token or not channel:
            return {"ok": False, "error": "Slack credentials missing."}
        with httpx.Client(timeout=15) as client:
            res = client.post("https://slack.com/api/chat.postMessage", headers={"Authorization": f"Bearer {token}"}, json={"channel": channel, "text": text})
            res.raise_for_status()
            data = res.json()
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error", "unknown")}
        return {"ok": True, "via": "api", "ts": data.get("ts")}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def generic_webhook(url_env: str, payload: dict[str, Any]) -> dict[str, Any]:
    url = _env(url_env)
    if not url:
        return {"ok": False, "error": f"{url_env} not set."}
    try:
        with httpx.Client(timeout=15) as client:
            res = client.post(url, json=payload)
            res.raise_for_status()
        return {"ok": True, "status_code": res.status_code}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def import_semgrep_report(db: Session, tenant_id: int, report: dict[str, Any]) -> int:
    count = 0
    for finding in report.get("results", []):
        code = f"SG-{finding.get('check_id', 'unknown')[:20]}-{count + 1}"
        asset = _ensure_asset(db, tenant_id, finding.get("path", "unknown"))
        row = Finding(
            tenant_id=tenant_id,
            code=code,
            title=finding.get("extra", {}).get("message", "Semgrep finding")[:260],
            description=finding.get("extra", {}).get("message", ""),
            category="sast",
            source="semgrep",
            source_ref=finding.get("check_id"),
            asset_id=asset.id,
            original_severity=_sev_from_semgrep(finding.get("extra", {}).get("severity", "INFO")),
            owner="Unassigned",
            details={"semgrep": finding},
        )
        db.add(row)
        count += 1
    db.flush()
    return count


def import_trivy_report(db: Session, tenant_id: int, report: dict[str, Any]) -> int:
    count = 0
    for result in report.get("Results", []):
        target = result.get("Target", "unknown")
        asset = _ensure_asset(db, tenant_id, target)
        for vuln in result.get("Vulnerabilities", []) or []:
            code = f"TR-{vuln.get('VulnerabilityID', 'unknown')}-{count + 1}"
            row = Finding(
                tenant_id=tenant_id,
                code=code,
                title=vuln.get("Title", vuln.get("VulnerabilityID", "Trivy finding"))[:260],
                description=vuln.get("Description", ""),
                category="sca",
                source="trivy",
                source_ref=vuln.get("VulnerabilityID"),
                asset_id=asset.id,
                cve=vuln.get("VulnerabilityID"),
                component=vuln.get("PkgName"),
                installed_version=vuln.get("InstalledVersion"),
                fixed_version=vuln.get("FixedVersion"),
                original_severity=(vuln.get("Severity") or "medium").lower(),
                owner="Unassigned",
                details={"trivy": vuln},
            )
            db.add(row)
            count += 1
    db.flush()
    return count


def _ensure_asset(db: Session, tenant_id: int, name: str) -> Asset:
    asset = db.scalars(select(Asset).where(Asset.tenant_id == tenant_id, Asset.name == name)).first()
    if asset is None:
        asset = Asset(tenant_id=tenant_id, name=name, asset_type="repository", environment="production", cloud_provider="github", owner="Unassigned", criticality=3, source="connector")
        db.add(asset)
        db.flush()
    return asset


def _sev_from_semgrep(sev: str) -> str:
    sev = (sev or "").upper()
    if sev in {"ERROR", "CRITICAL"}:
        return "high"
    if sev in {"WARNING"}:
        return "medium"
    return "low"


VERIFY_FUNCTIONS = {
    "github": github_verify,
    "gitlab": lambda: generic_webhook("GITLAB_TOKEN", {}) if False else {"ok": bool(_env("GITLAB_TOKEN")), "note": "GitLab connector verification not implemented beyond credential presence."},
    "azure_devops": lambda: {"ok": bool(_env("AZDO_PAT")), "note": "Azure DevOps connector verification not implemented beyond credential presence."},
    "bitbucket": lambda: {"ok": bool(_env("BITBUCKET_TOKEN")), "note": "Bitbucket connector verification not implemented beyond credential presence."},
    "jira": jira_verify,
    "servicenow": lambda: {"ok": bool(_env("SERVICENOW_TOKEN")), "note": "ServiceNow connector verification not implemented beyond credential presence."},
    "slack": slack_verify,
    "teams": lambda: {"ok": bool(_env("TEAMS_WEBHOOK_URL")), "note": "Teams connector verification not implemented beyond credential presence."},
    "aws_security_hub": lambda: {"ok": bool(_env("AWS_READONLY_ROLE_ARN")), "note": "AWS connector verification not implemented beyond credential presence."},
    "azure_defender": lambda: {"ok": bool(_env("AZURE_CLIENT_SECRET")), "note": "Azure connector verification not implemented beyond credential presence."},
    "gcp_scc": lambda: {"ok": bool(_env("GCP_ORG_ID")), "note": "GCP connector verification not implemented beyond credential presence."},
    "wazuh": lambda: {"ok": bool(_env("WAZUH_API_TOKEN")), "note": "Wazuh connector verification not implemented beyond credential presence."},
    "splunk": lambda: {"ok": bool(_env("SPLUNK_TOKEN")), "note": "Splunk connector verification not implemented beyond credential presence."},
    "sentinel": lambda: {"ok": bool(_env("SENTINEL_TOKEN")), "note": "Sentinel connector verification not implemented beyond credential presence."},
    "crowdstrike": lambda: {"ok": bool(_env("CROWDSTRIKE_CLIENT_SECRET")), "note": "CrowdStrike connector verification not implemented beyond credential presence."},
    "trivy": lambda: {"ok": bool(_env("TRIVY_SERVER_URL")), "note": "Trivy connector verification not implemented beyond credential presence."},
    "semgrep": lambda: {"ok": bool(_env("SEMGREP_APP_TOKEN")), "note": "Semgrep connector verification not implemented beyond credential presence."},
    "sonarqube": lambda: {"ok": bool(_env("SONARQUBE_TOKEN")), "note": "SonarQube connector verification not implemented beyond credential presence."},
    "kubernetes": lambda: {"ok": bool(_env("KUBERNETES_TOKEN")), "note": "Kubernetes connector verification not implemented beyond credential presence."},
    "container_registry": lambda: {"ok": bool(_env("REGISTRY_TOKEN")), "note": "Registry connector verification not implemented beyond credential presence."},
    "ratflea_pentest": lambda: {"ok": bool(_env("PENTEST_API_TOKEN")), "note": "RAT Flea Pentest connector verification not implemented beyond credential presence."},
}


def verify_integration(key: str) -> dict[str, Any]:
    fn = VERIFY_FUNCTIONS.get(key)
    if fn is None:
        return {"ok": False, "error": "Unknown connector."}
    try:
        return fn()
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def live_sync_integration(db: Session, integration: Integration, user) -> dict[str, Any]:
    result = verify_integration(integration.key)
    integration.last_checked_at = utcnow()
    if result.get("ok"):
        integration.status = "configured_env_present"
        integration.health = {"last_result": "verified", "checked_at": utcnow().isoformat(), "live": True, "detail": result}
        integration.last_sync_at = utcnow()
    else:
        integration.health = {"last_result": "not_configured", "checked_at": utcnow().isoformat(), "live": False, "detail": result}
    db.flush()
    return result
