"""Agent management, integrations, reports, audit, administration and global search."""
from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__
from ..audit import append_event, verify_chain
from ..connectors import wazuh as wazuh_connector
from ..config import get_settings
from ..database import get_db
from ..models import (
    Agent,
    AgentRun,
    Alert,
    Asset,
    AuditEvent,
    Finding,
    Integration,
    RemediationProposal,
    Report,
    Tenant,
    ThreatModel,
    User,
    utcnow,
)
from ..permissions import AGENT_TOOL_PERMISSIONS, ROLE_LABELS, ROLE_PERMISSIONS
from ..schemas import AgentToggleIn, ReportIn, UserCreate, UserUpdate
from ..security import hash_password
from ..serializers import asset_out, audit_out, finding_out, out, user_out
from ..services.reports import REPORT_TYPES, generate_report, report_download
from ..services.settings_service import ensure_autonomy_policy
from .deps import get_current_user, get_tenant, owned_or_404, require_perm
from .routes_inventory import paginate

router = APIRouter(prefix="/api/v1", tags=["platform"])

# Environment variables an operator must provide before a live connector can be enabled.
REQUIRED_ENV: dict[str, list[str]] = {
    "ratflea_pentest": ["PENTEST_BASE_URL", "PENTEST_API_TOKEN"],
    "github": ["GITHUB_TOKEN", "GITHUB_REPOSITORY"],
    "gitlab": ["GITLAB_TOKEN", "GITLAB_PROJECT_ID"],
    "azure_devops": ["AZDO_ORG_URL", "AZDO_PAT"],
    "bitbucket": ["BITBUCKET_TOKEN", "BITBUCKET_WORKSPACE"],
    "jenkins": ["JENKINS_URL", "JENKINS_TOKEN"],
    "jira": ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN"],
    "servicenow": ["SERVICENOW_INSTANCE_URL", "SERVICENOW_TOKEN"],
    "slack": ["SLACK_BOT_TOKEN", "SLACK_CHANNEL_ID"],
    "teams": ["TEAMS_WEBHOOK_URL"],
    "aws_security_hub": ["AWS_SECURITY_HUB_REGION", "AWS_READONLY_ROLE_ARN"],
    "azure_defender": ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"],
    "gcp_scc": ["GCP_ORG_ID", "GOOGLE_APPLICATION_CREDENTIALS"],
    "wazuh": list(wazuh_connector.REQUIRED_ENV),
    "splunk": ["SPLUNK_URL", "SPLUNK_TOKEN"],
    "sentinel": ["SENTINEL_WORKSPACE_ID", "SENTINEL_TOKEN"],
    "crowdstrike": ["CROWDSTRIKE_CLIENT_ID", "CROWDSTRIKE_CLIENT_SECRET"],
    "trivy": ["TRIVY_SERVER_URL"],
    "semgrep": ["SEMGREP_APP_TOKEN"],
    "gitleaks": ["GITLEAKS_REPORT_PATH"],
    "owasp_zap": ["ZAP_BASE_URL", "ZAP_API_KEY"],
    "sonarqube": ["SONARQUBE_URL", "SONARQUBE_TOKEN"],
    "kubernetes": ["KUBERNETES_API_URL", "KUBERNETES_TOKEN"],
    "container_registry": ["REGISTRY_URL", "REGISTRY_TOKEN"],
}


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


def _agent_payload(db: Session, agent: Agent, tenant_id: int) -> dict[str, Any]:
    runs = list(db.scalars(select(AgentRun).where(AgentRun.tenant_id == tenant_id, AgentRun.agent_id == agent.id).order_by(AgentRun.id.desc())).all())
    succeeded = sum(1 for r in runs if r.status == "succeeded")
    failed = sum(1 for r in runs if r.status == "failed")
    data = out(agent)
    data.update(
        {
            "permissions": list(agent.permissions or []),
            "can_edit_permissions": False,
            "runs_total": len(runs),
            "runs_succeeded": succeeded,
            "runs_failed": failed,
            "success_rate": round(100.0 * succeeded / len(runs), 1) if runs else None,
            "tokens": sum(r.tokens or 0 for r in runs),
            "cost_usd": round(sum(r.cost_usd or 0.0 for r in runs), 4),
            "last_action": runs[0].action if runs else None,
            "last_summary": runs[0].output_summary if runs else None,
        }
    )
    return data


@router.get("/agents")
def list_agents(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    agents = list(db.scalars(select(Agent).where(Agent.tenant_id == user.tenant_id).order_by(Agent.ordinal)).all())
    policy = ensure_autonomy_policy(db, user.tenant_id)
    items = [_agent_payload(db, a, user.tenant_id) for a in agents]
    return {
        "items": items,
        "summary": {
            "total": len(agents),
            "enabled": sum(1 for a in agents if a.enabled),
            "paused": sum(1 for a in agents if not a.enabled),
            "runs_total": sum(i["runs_total"] for i in items),
            "runs_failed": sum(i["runs_failed"] for i in items),
            "total_cost_usd": round(sum(i["cost_usd"] for i in items), 4),
            "kill_switch": policy.kill_switch,
            "autonomy_mode": policy.mode,
        },
        "permission_catalog": AGENT_TOOL_PERMISSIONS,
        "notice": "Agents run deterministic rules only. No model provider is called, token use and cost are zero. Agents cannot approve work, edit policy or widen their own permissions.",
    }


@router.patch("/agents/{agent_id}")
def toggle_agent(agent_id: int, payload: AgentToggleIn, user: User = Depends(require_perm("agent:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = owned_or_404(db, Agent, agent_id, user, "Agent")
    if agent.enabled == payload.enabled:
        return _agent_payload(db, agent, user.tenant_id)
    agent.enabled = payload.enabled
    agent.status = "active" if payload.enabled else "paused"
    append_event(
        db,
        tenant_id=user.tenant_id,
        actor=user,
        action="agent.resumed" if payload.enabled else "agent.paused",
        resource_type="agent",
        resource_id=agent.id,
        summary=f"{agent.name} {'resumed' if payload.enabled else 'paused'} by {user.name}." + (f" Reason: {payload.reason}" if payload.reason else ""),
        metadata={"enabled": payload.enabled, "reason": payload.reason},
    )
    db.commit()
    return _agent_payload(db, agent, user.tenant_id)


@router.get("/agent-runs")
def list_agent_runs(
    agent_id: int | None = None,
    status: str | None = None,
    workflow_id: int | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    runs = list(db.scalars(select(AgentRun).where(AgentRun.tenant_id == user.tenant_id).order_by(AgentRun.id.desc())).all())
    agents = {a.id: a for a in db.scalars(select(Agent).where(Agent.tenant_id == user.tenant_id)).all()}
    counts: dict[str, int] = {}
    for r in runs:
        counts[r.status] = counts.get(r.status, 0) + 1
    filtered = runs
    if agent_id is not None:
        filtered = [r for r in filtered if r.agent_id == agent_id]
    if status:
        filtered = [r for r in filtered if r.status == status]
    if workflow_id is not None:
        filtered = [r for r in filtered if r.workflow_id == workflow_id]
    page_items, pagination = paginate(filtered, page, page_size)
    items = []
    for r in page_items:
        agent = agents.get(r.agent_id)
        items.append(out(r, agent_name=agent.name if agent else "Unknown agent", agent_key=agent.key if agent else None))
    return {"items": items, "pagination": pagination, "counts": counts}


# ---------------------------------------------------------------------------
# Integrations
# ---------------------------------------------------------------------------


def _integration_payload(integration: Integration) -> dict[str, Any]:
    required = REQUIRED_ENV.get(integration.key, [])
    present = [name for name in required if bool(os.getenv(name))]
    missing = [name for name in required if name not in present]
    data = out(integration)
    data.update(
        {
            "required_env": required,
            "env_present": present,
            "env_missing": missing,
            "live_connector": integration.key in wazuh_connector.LIVE_KEYS,
            "mode": "read_only" if integration.key not in {"github", "gitlab", "azure_devops", "bitbucket", "jira", "servicenow", "slack", "teams", "jenkins"} else "write_gated",
        }
    )
    return data


@router.get("/integrations")
def list_integrations(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    integrations = list(db.scalars(select(Integration).where(Integration.tenant_id == user.tenant_id).order_by(Integration.category, Integration.name)).all())
    items = [_integration_payload(i) for i in integrations]
    categories: dict[str, int] = {}
    for i in integrations:
        categories[i.category] = categories.get(i.category, 0) + 1
    configured_states = {"configured", "configured_env_present"}
    return {
        "items": items,
        "summary": {
            "total": len(integrations),
            "demo_feed": sum(1 for i in integrations if i.status == "demo_feed"),
            "configured": sum(1 for i in integrations if i.status in configured_states),
            "verified": sum(1 for i in integrations if i.status == "configured"),
            "not_configured": sum(1 for i in integrations if i.status not in configured_states and i.status != "demo_feed"),
        },
        "categories": [{"category": k, "count": v} for k, v in sorted(categories.items())],
        "notice": "Connector credentials stay in server environment variables and are never returned by the API. Wazuh has a live read-only alert connector through the Wazuh indexer. Other connectors are readiness checks only; no live connector is implemented for them.",
    }


def _check_integration(integration: Integration, tenant: Tenant | None = None) -> dict[str, Any]:
    required = REQUIRED_ENV.get(integration.key, [])
    present = [name for name in required if bool(os.getenv(name))]
    missing = [name for name in required if name not in present]
    if integration.status == "demo_feed":
        integration.health = {"last_result": "demo_feed", "checked_at": utcnow().isoformat(), "live": False}
    elif integration.key in wazuh_connector.LIVE_KEYS:
        result = wazuh_connector.check(tenant)
        ok = bool(result.get("ok"))
        if ok:
            integration.status = "configured"
        else:
            integration.status = "not_configured" if result.get("last_result") == "not_configured" else "error"
        health: dict[str, Any] = {
            "last_result": result.get("last_result"),
            "checked_at": utcnow().isoformat(),
            "live": ok,
            "detail": result.get("detail", ""),
        }
        if result.get("missing_env"):
            health["missing_env"] = result["missing_env"]
        integration.health = health
    elif required and not missing:
        integration.status = "configured_env_present"
        integration.health = {
            "last_result": "credentials_present_not_verified",
            "checked_at": utcnow().isoformat(),
            "live": False,
            "detail": "All required environment variables are set. A live connector is not implemented for this integration, so the connection was not verified.",
        }
    else:
        integration.health = {
            "last_result": "not_configured",
            "checked_at": utcnow().isoformat(),
            "live": False,
            "missing_env": missing,
            "detail": "Required environment variables are missing." if required else "No setup fields are defined for this connector.",
        }
    integration.last_checked_at = utcnow()
    return integration.health


@router.post("/integrations/{integration_id}/check")
def check_integration(integration_id: int, user: User = Depends(require_perm("integration:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    integration = owned_or_404(db, Integration, integration_id, user, "Integration")
    health = _check_integration(integration, get_tenant(db, user))
    append_event(db, tenant_id=user.tenant_id, actor=user, action="integration.checked", resource_type="integration", resource_id=integration.id, summary=f"{integration.name} readiness checked: {health.get('last_result')}.", metadata={"key": integration.key, "result": health.get("last_result"), "live": bool(health.get("live"))})
    db.commit()
    return {"integration": _integration_payload(integration)}


@router.post("/integrations/{integration_id}/sync")
def sync_integration(integration_id: int, user: User = Depends(require_perm("integration:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    integration = owned_or_404(db, Integration, integration_id, user, "Integration")
    if integration.status == "demo_feed":
        integration.last_sync_at = utcnow()
        integration.health = {"last_result": "demo_feed", "checked_at": utcnow().isoformat(), "live": False}
        append_event(db, tenant_id=user.tenant_id, actor=user, action="integration.synced", resource_type="integration", resource_id=integration.id, summary=f"{integration.name} demo feed refreshed. No external system was contacted.", metadata={"key": integration.key, "live": False})
        db.commit()
        return {"integration": _integration_payload(integration), "synced": True, "live": False, "message": "Bundled demo feed is active. No external system was contacted."}
    if integration.key in wazuh_connector.LIVE_KEYS:
        tenant = get_tenant(db, user)
        try:
            result = wazuh_connector.sync(db, tenant, integration)
        except wazuh_connector.WazuhError as exc:
            now = utcnow()
            integration.status = "not_configured" if exc.result == "not_configured" else "error"
            integration.health = {"last_result": exc.result, "checked_at": now.isoformat(), "live": False, "detail": str(exc)}
            integration.last_checked_at = now
            append_event(db, tenant_id=user.tenant_id, actor=user, action="integration.sync_failed", resource_type="integration", resource_id=integration.id, summary=f"{integration.name} live sync failed: {exc.result}. Nothing was imported.", metadata={"key": integration.key, "live": True, "result": exc.result})
            db.commit()
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        now = utcnow()
        message = f"Synced {result['created']} new and updated {result['updated']} alerts from Wazuh ({result['fetched']} fetched, {result['skipped']} skipped)."
        integration.status = "configured"
        integration.last_checked_at = now
        integration.health = {"last_result": "ok", "checked_at": now.isoformat(), "live": True, "detail": message, "last_sync": result}
        append_event(db, tenant_id=user.tenant_id, actor=user, action="integration.synced", resource_type="integration", resource_id=integration.id, summary=f"{integration.name} live sync: {result['created']} new, {result['updated']} updated, {result['skipped']} skipped alerts.", metadata={"key": integration.key, "live": True, **result})
        db.commit()
        return {"integration": _integration_payload(integration), "synced": True, "live": True, "message": message, "result": result}
    raise HTTPException(status_code=409, detail=f"No live connector is implemented for {integration.name} in this deployment profile. Nothing was imported.")


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def _report_payload(report: Report, detail: bool = False) -> dict[str, Any]:
    data = out(report, exclude=() if detail else ("content", "file_path"))
    if detail:
        data.pop("content", None)
        data.pop("file_path", None)
    data["download_url"] = f"/api/v1/reports/{report.id}/download"
    data["has_file"] = bool(report.file_path)
    return data


@router.get("/reports")
def list_reports(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    reports = list(db.scalars(select(Report).where(Report.tenant_id == user.tenant_id).order_by(Report.id.desc())).all())
    return {
        "items": [_report_payload(r) for r in reports],
        "report_types": REPORT_TYPES,
        "formats": ["pdf", "html", "csv", "json", "sarif"],
        "notice": "Every report is generated from stored tenant records only. Demonstration records are synthetic. SARIF 2.1.0, CSV, JSON, HTML and PDF are produced locally.",
    }


@router.post("/reports", status_code=201)
def create_report(payload: ReportIn, user: User = Depends(require_perm("report:generate")), db: Session = Depends(get_db)) -> dict[str, Any]:
    if payload.report_type not in REPORT_TYPES:
        raise HTTPException(status_code=422, detail=f"Unknown report type. Choose one of: {', '.join(REPORT_TYPES)}.")
    tenant = get_tenant(db, user)
    try:
        report = generate_report(db, tenant=tenant, user=user, report_type=payload.report_type, fmt=payload.format)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    append_event(db, tenant_id=user.tenant_id, actor=user, action="report.generated", resource_type="report", resource_id=report.id, summary=f"Generated '{payload.report_type}' as {payload.format.upper()}.", metadata={"report_type": payload.report_type, "format": payload.format})
    db.commit()
    db.refresh(report)
    return _report_payload(report)


@router.get("/reports/{report_id}")
def get_report(report_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    report = owned_or_404(db, Report, report_id, user, "Report")
    return _report_payload(report)


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    report = owned_or_404(db, Report, report_id, user, "Report")
    try:
        content, media, filename = report_download(report)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(content=content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-Content-Type-Options": "nosniff"})


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


@router.get("/audit")
def list_audit(
    q: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == user.tenant_id).order_by(AuditEvent.id.desc())).all())
    filtered = events
    if q:
        needle = q.strip().lower()
        filtered = [e for e in filtered if needle in " ".join([e.action, e.summary, e.actor_name, e.resource_type, e.resource_id]).lower()]
    if action:
        filtered = [e for e in filtered if e.action == action]
    if resource_type:
        filtered = [e for e in filtered if e.resource_type == resource_type]
    page_items, pagination = paginate(filtered, page, page_size)
    return {
        "items": [audit_out(e) for e in page_items],
        "pagination": pagination,
        "actions": sorted({e.action for e in events}),
        "resource_types": sorted({e.resource_type for e in events}),
        "notice": "Audit events are append-only and hash-chained. Each event stores the previous hash.",
    }


@router.get("/audit/verify")
def audit_verify(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    chain = verify_chain(db, user.tenant_id)
    if not chain.get("valid"):
        append_event(db, tenant_id=user.tenant_id, actor=user, action="audit.chain_invalid", resource_type="audit", resource_id="tenant_chain", summary=f"Audit chain verification failed at event {chain.get('first_invalid_id')}.", metadata={"first_invalid_id": chain.get("first_invalid_id")})
        db.commit()
    return chain


# ---------------------------------------------------------------------------
# Administration
# ---------------------------------------------------------------------------


@router.get("/admin/overview")
def admin_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    tenant = get_tenant(db, user)
    users = list(db.scalars(select(User).where(User.tenant_id == user.tenant_id).order_by(User.id)).all())
    policy = ensure_autonomy_policy(db, user.tenant_id)
    settings = get_settings()
    counts = {
        "users": len(users),
        "active_users": sum(1 for u in users if u.is_active),
        "assets": len(db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id)).all()),
        "findings": len(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id)).all()),
        "agents": len(db.scalars(select(Agent).where(Agent.tenant_id == user.tenant_id)).all()),
        "integrations": len(db.scalars(select(Integration).where(Integration.tenant_id == user.tenant_id)).all()),
        "reports": len(db.scalars(select(Report).where(Report.tenant_id == user.tenant_id)).all()),
        "audit_events": len(db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == user.tenant_id)).all()),
    }
    return {
        "tenant": {"id": tenant.id, "name": tenant.name, "slug": tenant.slug, "plan": tenant.plan, "is_demo": tenant.is_demo, "created_at": out(tenant).get("created_at")},
        "counts": counts,
        "users": [user_out(u, role_label=ROLE_LABELS.get(u.role, u.role)) for u in users],
        "roles": [{"key": k, "label": ROLE_LABELS[k], "permissions": sorted(ROLE_PERMISSIONS[k])} for k in ROLE_LABELS],
        "policy": {"mode": policy.mode, "version": policy.version, "kill_switch": policy.kill_switch, "updated_by": policy.updated_by, "updated_at": out(policy).get("updated_at")},
        "system": {
            "version": __version__,
            "environment": settings.environment,
            "demo_mode": settings.demo_mode,
            "database_backend": settings.database_url.split(":", 1)[0],
            "sso": {"oidc": "not_configured", "saml": "not_configured"},
            "audit_chain_algorithm": "SHA-256 hash chain",
            "jwt_ttl_minutes": settings.jwt_ttl_minutes,
        },
        "notice": "Role definitions and core approval rules are fixed. The API does not allow role or permission editing.",
    }


@router.post("/admin/users", status_code=201)
def create_user(payload: UserCreate, user: User = Depends(require_perm("admin:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    if payload.role not in ROLE_LABELS:
        raise HTTPException(status_code=422, detail=f"Unknown role. Choose one of: {', '.join(ROLE_LABELS)}.")
    email = payload.email.strip().lower()
    existing = db.scalars(select(User).where(User.email == email)).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    try:
        password_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    created = User(tenant_id=user.tenant_id, email=email, name=payload.name.strip(), role=payload.role, password_hash=password_hash, is_active=True)
    db.add(created)
    db.flush()
    append_event(db, tenant_id=user.tenant_id, actor=user, action="user.created", resource_type="user", resource_id=created.id, summary=f"User {created.email} created with role {ROLE_LABELS[created.role]}.", metadata={"role": created.role})
    db.commit()
    db.refresh(created)
    return user_out(created, role_label=ROLE_LABELS.get(created.role, created.role))


@router.patch("/admin/users/{user_id}")
def update_user(user_id: int, payload: UserUpdate, user: User = Depends(require_perm("admin:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    target = owned_or_404(db, User, user_id, user, "User")
    data = payload.model_dump(exclude_unset=True)
    changed: dict[str, Any] = {}
    if "role" in data and data["role"] is not None:
        if data["role"] not in ROLE_LABELS:
            raise HTTPException(status_code=422, detail=f"Unknown role. Choose one of: {', '.join(ROLE_LABELS)}.")
        if target.id == user.id and data["role"] != target.role:
            raise HTTPException(status_code=409, detail="You cannot change your own role. Ask another administrator.")
        if target.role == "platform_admin" and data["role"] != "platform_admin":
            admins = [u for u in db.scalars(select(User).where(User.tenant_id == user.tenant_id, User.role == "platform_admin", User.is_active.is_(True))).all()]
            if len(admins) <= 1:
                raise HTTPException(status_code=409, detail="The tenant must keep at least one active Platform Administrator.")
        if target.role != data["role"]:
            changed["role"] = {"from": target.role, "to": data["role"]}
            target.role = data["role"]
    if "is_active" in data and data["is_active"] is not None:
        if target.id == user.id and data["is_active"] is False:
            raise HTTPException(status_code=409, detail="You cannot deactivate your own account.")
        if target.role == "platform_admin" and data["is_active"] is False and target.is_active:
            admins = [u for u in db.scalars(select(User).where(User.tenant_id == user.tenant_id, User.role == "platform_admin", User.is_active.is_(True))).all()]
            if len(admins) <= 1:
                raise HTTPException(status_code=409, detail="The tenant must keep at least one active Platform Administrator.")
        if target.is_active != data["is_active"]:
            changed["is_active"] = {"from": target.is_active, "to": data["is_active"]}
            target.is_active = data["is_active"]
    if changed:
        append_event(db, tenant_id=user.tenant_id, actor=user, action="user.updated", resource_type="user", resource_id=target.id, summary=f"User {target.email} updated: {', '.join(changed)}.", metadata={"changes": changed})
        db.commit()
    return user_out(target, role_label=ROLE_LABELS.get(target.role, target.role))


# ---------------------------------------------------------------------------
# Global search
# ---------------------------------------------------------------------------



@router.get("/search")
def global_search(q: str = Query(min_length=2, max_length=120), user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    needle = q.strip().lower()
    tid = user.tenant_id

    def match(*values: Any) -> bool:
        return needle in " ".join(str(v) for v in values if v is not None).lower()

    assets = [a for a in db.scalars(select(Asset).where(Asset.tenant_id == tid)).all() if match(a.name, a.owner, a.asset_type, a.cloud_provider, a.environment, a.business_process, a.region)][:6]
    findings = [f for f in db.scalars(select(Finding).where(Finding.tenant_id == tid)).all() if match(f.code, f.title, f.description, f.cve, f.cwe, f.component, f.owner)][:6]
    proposals = [p for p in db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == tid)).all() if match(p.title, p.proposed_change, p.remediation_key, p.created_by)][:6]
    alerts = [a for a in db.scalars(select(Alert).where(Alert.tenant_id == tid)).all() if match(a.title, a.external_id, a.source, a.description)][:6]
    models = [m for m in db.scalars(select(ThreatModel).where(ThreatModel.tenant_id == tid)).all() if match(m.name, m.methodology, m.created_by)][:6]
    total = len(assets) + len(findings) + len(proposals) + len(alerts) + len(models)
    return {
        "query": q,
        "total": total,
        "assets": [{"id": a.id, "name": a.name, "asset_type": a.asset_type, "cloud_provider": a.cloud_provider, "criticality": a.criticality} for a in assets],
        "findings": [{"id": f.id, "code": f.code, "title": f.title, "risk_score": f.risk_score, "risk_category": f.risk_category, "status": f.status} for f in findings],
        "proposals": [{"id": p.id, "title": p.title, "status": p.status, "proposal_type": p.proposal_type} for p in proposals],
        "alerts": [{"id": a.id, "title": a.title, "external_id": a.external_id, "status": a.status, "severity": a.severity} for a in alerts],
        "threat_models": [{"id": m.id, "name": m.name, "status": m.status} for m in models],
    }
