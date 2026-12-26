"""Threat investigation and response, compliance evidence and risk exceptions."""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import policy_engine
from ..audit import append_event, verify_chain
from ..database import get_db
from ..models import (
    Agent,
    AgentRun,
    Alert,
    Approval,
    Asset,
    ComplianceControl,
    ExceptionRecord,
    Finding,
    RemediationProposal,
    Report,
    User,
    utcnow,
)
from ..permissions import ROLE_LABELS
from ..schemas import ContainmentIn, ExceptionDecisionIn, ExceptionIn
from ..serializers import asset_out, finding_out, iso, out
from ..services.settings_service import ensure_autonomy_policy
from .deps import get_current_user, get_tenant, owned_or_404, require_perm
from .routes_inventory import paginate

router = APIRouter(prefix="/api/v1", tags=["governance"])


def _log_agent(db: Session, tenant_id: int, key: str, action: str, input_summary: str, output_summary: str, evidence: dict[str, Any] | None = None) -> None:
    agent = db.scalars(select(Agent).where(Agent.tenant_id == tenant_id, Agent.key == key)).first()
    if agent is None or not agent.enabled:
        return
    now = utcnow()
    db.add(AgentRun(tenant_id=tenant_id, agent_id=agent.id, action=action, status="succeeded", input_summary=input_summary[:400], output_summary=output_summary[:900], evidence=evidence or {}, tokens=0, cost_usd=0.0, duration_ms=8, created_at=now))
    agent.last_run_at = now


# ---------------------------------------------------------------------------
# Alerts and containment
# ---------------------------------------------------------------------------


def _alert_payload(db: Session, alert: Alert, user: User, detail: bool = False) -> dict[str, Any]:
    asset = db.get(Asset, alert.asset_id) if alert.asset_id else None
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == user.tenant_id, RemediationProposal.proposal_type == "containment").order_by(RemediationProposal.id.desc())).all())
    linked = [p for p in proposals if (p.sandbox_test or {}).get("alert_id") == alert.id]
    related_code = (alert.details or {}).get("related_finding")
    related = db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id, Finding.code == related_code)).first() if related_code else None
    data = out(alert, asset_name=asset.name if asset else None, asset_type=asset.asset_type if asset else None)
    latest = linked[0] if linked else None
    if latest is not None:
        approval = db.scalars(select(Approval).where(Approval.tenant_id == user.tenant_id, Approval.proposal_id == latest.id).order_by(Approval.id.desc()).limit(1)).first()
        data["containment"] = {
            "proposal_id": latest.id,
            "status": latest.status,
            "action_key": (latest.sandbox_test or {}).get("action_key"),
            "justification": latest.proposed_change,
            "approval": out(approval) if approval else None,
        }
    else:
        data["containment"] = None
    if detail:
        data["asset"] = asset_out(asset) if asset else None
        data["related_finding"] = finding_out(related, asset) if related else None
        policies = ensure_autonomy_policy(db, user.tenant_id)
        data["response_posture"] = {
            "mode": policies.mode,
            "mode_ready": policies.mode == "controlled_response",
            "kill_switch": policies.kill_switch,
            "max_blast_radius": policies.max_blast_radius,
            "can_request": policies.mode == "controlled_response" and not policies.kill_switch,
            "notice": "Containment requires Controlled Response mode, an action from the pre-authorised alert playbook, and approval from a Remediation Approver.",
        }
    return data


@router.get("/alerts")
def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alerts = list(db.scalars(select(Alert).where(Alert.tenant_id == user.tenant_id).order_by(Alert.created_at.desc())).all())
    counts: dict[str, int] = {}
    for a in alerts:
        counts[a.status] = counts.get(a.status, 0) + 1
    filtered = alerts
    if status:
        filtered = [a for a in filtered if a.status == status]
    if severity:
        filtered = [a for a in filtered if a.severity == severity]
    page_items, pagination = paginate(filtered, page, page_size)
    return {
        "items": [_alert_payload(db, a, user) for a in page_items],
        "pagination": pagination,
        "counts": counts,
        "sources": sorted({a.source for a in alerts}),
        "notice": "CoadBeat enriches and correlates alerts. It does not replace a SIEM or EDR platform.",
    }


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = owned_or_404(db, Alert, alert_id, user, "Alert")
    return _alert_payload(db, alert, user, detail=True)


@router.post("/alerts/{alert_id}/investigate")
def investigate(alert_id: int, user: User = Depends(require_perm("alert:investigate")), db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = owned_or_404(db, Alert, alert_id, user, "Alert")
    if alert.status in {"contained", "closed"}:
        raise HTTPException(status_code=409, detail="The alert is already contained or closed.")
    asset = db.get(Asset, alert.asset_id) if alert.asset_id else None
    related_code = (alert.details or {}).get("related_finding")
    related = db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id, Finding.code == related_code)).first() if related_code else None
    now = utcnow()
    timeline = list(alert.timeline or [])
    new_events = []
    if asset:
        new_events.append({"at": now.isoformat() + "Z", "event": "Asset context resolved", "detail": f"{asset.name} · criticality {asset.criticality or 'unassigned'} · owner {asset.owner}."})
    if related:
        new_events.append({"at": now.isoformat() + "Z", "event": "Risk correlation", "detail": f"{related.code} · contextual risk {related.risk_score}/100 ({related.risk_category}) · validation {related.validation_status.replace('_', ' ')}."})
    new_events.append({"at": now.isoformat() + "Z", "event": "Investigation refreshed", "detail": f"Enrichment run by {user.name}. Timeline kept append-only; no containment was executed."})
    alert.timeline = timeline + new_events
    if alert.status == "open":
        alert.status = "investigating"
    alert.updated_at = now
    _log_agent(db, user.tenant_id, "threat_response", "investigate_alert", f"{alert.source} alert {alert.external_id}", f"Enriched alert with asset, risk and finding context. {len(alert.timeline)} timeline events recorded.", {"alert_id": alert.id})
    append_event(db, tenant_id=user.tenant_id, actor=user, action="alert.investigated", resource_type="alert", resource_id=alert.id, summary=f"Alert {alert.external_id} investigated; context enriched and timeline updated.", metadata={"asset_id": alert.asset_id, "related_finding": related_code, "status": alert.status})
    db.commit()
    return _alert_payload(db, alert, user, detail=True)


@router.post("/alerts/{alert_id}/containment", status_code=201)
def request_containment(alert_id: int, payload: ContainmentIn, user: User = Depends(require_perm("alert:investigate")), db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = owned_or_404(db, Alert, alert_id, user, "Alert")
    if alert.status in {"contained", "closed"}:
        raise HTTPException(status_code=409, detail="The alert is already contained or closed.")
    action = next((a for a in (alert.recommended_actions or []) if a.get("key") == payload.action_key), None)
    if action is None:
        raise HTTPException(status_code=422, detail="The action is not in the pre-authorised playbook for this alert.")
    if action.get("requires_approval") is False:
        raise HTTPException(status_code=422, detail="This recommended action is non-disruptive monitoring. It does not need a containment approval.")
    existing = db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == user.tenant_id, RemediationProposal.proposal_type == "containment", RemediationProposal.status.in_(["pending_approval", "approved"])).order_by(RemediationProposal.id.desc())).all()
    if any((p.sandbox_test or {}).get("alert_id") == alert.id for p in existing):
        raise HTTPException(status_code=409, detail="A containment request for this alert is already pending or approved.")
    asset = db.get(Asset, alert.asset_id) if alert.asset_id else None
    policy = ensure_autonomy_policy(db, user.tenant_id)
    blast_count = int(action.get("blast_radius", 1) or 1)
    gate = policy_engine.evaluate_action(policy, action=payload.action_key, asset_id=asset.id if asset else None, asset_name=asset.name if asset else None, risk_score=90.0, blast_radius=blast_count, has_approval=False)
    if not gate["allowed"] and not gate["requires_approval"]:
        raise HTTPException(status_code=403, detail="Containment policy denied the request: " + " ".join(gate["reasons"]))
    if gate["requires_approval"] and not gate["authorized_asset"]:
        raise HTTPException(status_code=403, detail="The affected asset is outside the authorised containment scope.")
    blast_label = "low" if blast_count <= 1 else "medium" if blast_count <= 3 else "high"
    proposal = RemediationProposal(
        tenant_id=user.tenant_id,
        finding_id=None,
        remediation_key=payload.action_key,
        title=f"Containment: {action.get('title', payload.action_key)}",
        proposal_type="containment",
        status="pending_approval",
        root_cause=f"{alert.source} alert {alert.external_id}: {alert.title}. {alert.description}",
        proposed_change=f"{action.get('rationale', '')} Request justification: {payload.justification}",
        affected_resources=[asset.name if asset else "Unknown asset"],
        expected_improvement="Limits or stops the active threat while the investigation confirms scope and root cause.",
        operational_impact=f"Disruptive action with estimated blast radius of {blast_count} resource(s). {action.get('rationale', '')}",
        blast_radius=blast_label,
        required_approvals=["remediation_approver"],
        verification_plan="Confirm the alert stops, the approved business function recovers, and no additional assets show the same indicator.",
        rollback_plan=action.get("rollback") or "Restore the previous identity or network configuration from the approved change record.",
        edits=[],
        patch_diff="",
        sandbox_test={"alert_id": alert.id, "action_key": payload.action_key, "blast_count": blast_count, "auto_testable": False, "demo_only": True},
        created_by=user.name,
    )
    db.add(proposal)
    db.flush()
    approval = Approval(tenant_id=user.tenant_id, proposal_id=proposal.id, requested_by=user.name, requester_id=user.id, approver_role="remediation_approver", status="pending")
    db.add(approval)
    alert.status = "pending_containment"
    alert.updated_at = utcnow()
    alert.timeline = list(alert.timeline or []) + [{"at": utcnow().isoformat() + "Z", "event": "Containment requested", "detail": f"{user.name} requested '{action.get('title', payload.action_key)}'. Approval from a Remediation Approver is required. Justification: {payload.justification}"}]
    append_event(db, tenant_id=user.tenant_id, actor=user, action="containment.requested", resource_type="proposal", resource_id=proposal.id, summary=f"Containment requested for {alert.source} alert {alert.external_id}. Approval required.", metadata={"alert_id": alert.id, "action_key": payload.action_key, "blast_count": blast_count, "approval_id": approval.id})
    _log_agent(db, user.tenant_id, "threat_response", "request_containment", f"Alert {alert.external_id}", f"Created approval-gated containment proposal #{proposal.id}.", {"proposal_id": proposal.id})
    db.commit()
    return {"proposal": out(proposal, approval=out(approval), alert_id=alert.id), "alert": _alert_payload(db, alert, user, detail=True)}


@router.post("/containment/{proposal_id}/execute")
def execute_containment(proposal_id: int, user: User = Depends(require_perm("remediation:contain")), db: Session = Depends(get_db)) -> dict[str, Any]:
    proposal = owned_or_404(db, RemediationProposal, proposal_id, user, "Containment proposal")
    tenant = get_tenant(db, user)
    if proposal.proposal_type != "containment":
        raise HTTPException(status_code=409, detail="This proposal is not a containment action.")
    if proposal.status != "approved":
        raise HTTPException(status_code=409, detail=f"Containment proposal is '{proposal.status}'. An approved decision is required before execution.")
    alert_id = (proposal.sandbox_test or {}).get("alert_id")
    alert = owned_or_404(db, Alert, alert_id, user, "Alert")
    if not tenant.is_demo:
        raise HTTPException(status_code=409, detail="No write-capable containment connector is configured for this live tenant. Execute the approved playbook in your SOAR or cloud automation tool and record the evidence.")
    policy = ensure_autonomy_policy(db, user.tenant_id)
    gate = policy_engine.evaluate_action(policy, action=str((proposal.sandbox_test or {}).get("action_key", "contain_asset")), asset_id=alert.asset_id, risk_score=90.0, blast_radius=int((proposal.sandbox_test or {}).get("blast_count", 1)), has_approval=True)
    if not gate["allowed"]:
        raise HTTPException(status_code=403, detail="Containment policy denied execution: " + " ".join(gate["reasons"]))
    now = utcnow()
    proposal.status = "implemented"
    proposal.implemented_at = now
    alert.status = "contained"
    alert.updated_at = now
    alert.timeline = list(alert.timeline or []) + [{"at": now.isoformat() + "Z", "event": "Containment executed (demo)", "detail": f"{user.name} executed the approved action in the bundled demonstration environment. No real cloud identity or network resource was changed."}]
    _log_agent(db, user.tenant_id, "threat_response", "execute_containment", f"Containment proposal #{proposal.id}", "Approved containment action recorded against the demonstration alert.", {"proposal_id": proposal.id, "alert_id": alert.id})
    append_event(db, tenant_id=user.tenant_id, actor=user, action="containment.executed", resource_type="alert", resource_id=alert.id, summary=f"Approved containment proposal #{proposal.id} executed in the demo environment only.", metadata={"proposal_id": proposal.id, "demo_only": True, "action_key": (proposal.sandbox_test or {}).get("action_key")})
    db.commit()
    return {"proposal": out(proposal), "alert": _alert_payload(db, alert, user, detail=True)}


# ---------------------------------------------------------------------------
# Compliance and evidence
# ---------------------------------------------------------------------------


def _compliance_payload(db: Session, user: User) -> dict[str, Any]:
    controls = list(db.scalars(select(ComplianceControl).where(ComplianceControl.tenant_id == user.tenant_id).order_by(ComplianceControl.framework, ComplianceControl.control_id)).all())
    grouped: dict[str, list[ComplianceControl]] = defaultdict(list)
    for control in controls:
        grouped[control.framework].append(control)
    frameworks = []
    for name, rows in sorted(grouped.items()):
        implemented = sum(1 for c in rows if c.status == "implemented")
        partial = sum(1 for c in rows if c.status == "partial")
        not_implemented = sum(1 for c in rows if c.status == "not_implemented")
        score = (implemented + 0.5 * partial) / len(rows) * 100 if rows else 0.0
        frameworks.append({"framework": name, "total": len(rows), "implemented": implemented, "partial": partial, "not_implemented": not_implemented, "coverage_percent": round(score, 1)})
    return {
        "controls": [out(c) for c in controls],
        "frameworks": frameworks,
        "summary": {
            "frameworks": len(frameworks),
            "controls": len(controls),
            "implemented": sum(1 for c in controls if c.status == "implemented"),
            "partial": sum(1 for c in controls if c.status == "partial"),
            "not_implemented": sum(1 for c in controls if c.status == "not_implemented"),
            "coverage_percent": round(sum((1.0 if c.status == "implemented" else 0.5 if c.status == "partial" else 0.0) for c in controls) / len(controls) * 100, 1) if controls else 0.0,
        },
        "notice": "CoadBeat maps collected evidence to framework controls. Automated mapping does not claim certification or legal compliance. A qualified auditor must validate the evidence package.",
        "retention": "Demo evidence is stored for the life of the local workspace. Configure retention in the deployment profile for production use.",
    }


@router.get("/compliance")
def compliance(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    return _compliance_payload(db, user)


@router.post("/compliance/evidence", status_code=201)
def compliance_evidence(user: User = Depends(require_perm("compliance:evidence")), db: Session = Depends(get_db)) -> dict[str, Any]:
    tenant = get_tenant(db, user)
    base = _compliance_payload(db, user)
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id)).all())
    chain = verify_chain(db, user.tenant_id)
    package = {
        "package": "Compliance Evidence Package",
        "generated_at": iso(utcnow()),
        "generated_by": user.name,
        "tenant": {"name": tenant.name, "slug": tenant.slug, "is_demo": tenant.is_demo},
        "frameworks": base["frameworks"],
        "controls": base["controls"],
        "findings_summary": {
            "total": len(findings),
            "open": sum(1 for f in findings if f.status in {"open", "in_progress"}),
            "resolved_with_verified_closure": sum(1 for f in findings if f.status == "resolved" and f.verified_at is not None),
            "false_positive": sum(1 for f in findings if f.status == "false_positive"),
            "accepted": sum(1 for f in findings if f.status == "accepted"),
            "exceptions": [out(e) for e in db.scalars(select(ExceptionRecord).where(ExceptionRecord.tenant_id == user.tenant_id)).all()],
        },
        "audit_chain": chain,
        "notice": base["notice"],
    }
    report = Report(tenant_id=user.tenant_id, report_type="Compliance Evidence Report", title=f"Compliance Evidence Package · {utcnow().date().isoformat()}", format="json", status="ready", content=json.dumps(package, indent=2), generated_by=user.name)
    db.add(report)
    db.flush()
    _log_agent(db, user.tenant_id, "compliance", "generate_evidence_package", "Controls, findings, exceptions and audit chain", f"Generated evidence package across {len(base['frameworks'])} frameworks and {len(base['controls'])} controls. Audit chain valid: {chain['valid']}.", {"report_id": report.id})
    append_event(db, tenant_id=user.tenant_id, actor=user, action="compliance.evidence_package", resource_type="report", resource_id=report.id, summary=f"Compliance evidence package generated for {len(base['frameworks'])} frameworks. Mapping is not a certification claim.", metadata={"controls": len(base["controls"]), "audit_chain_valid": chain["valid"]})
    db.commit()
    return {"report_id": report.id, "download_url": f"/api/v1/reports/{report.id}/download", "package": package}


# ---------------------------------------------------------------------------
# Risk exceptions
# ---------------------------------------------------------------------------


def _expire_exceptions(db: Session, tenant_id: int) -> None:
    now = utcnow()
    expired = list(db.scalars(select(ExceptionRecord).where(ExceptionRecord.tenant_id == tenant_id, ExceptionRecord.status == "approved", ExceptionRecord.expires_at < now)).all())
    for record in expired:
        record.status = "expired"
        record.decided_at = now
        finding = db.get(Finding, record.finding_id)
        if finding and finding.status == "accepted":
            finding.status = "open"
            finding.evidence = list(finding.evidence or []) + [{"type": "exception_expired", "exception_id": record.id, "captured_at": now.isoformat()}]
        append_event(db, tenant_id=tenant_id, actor=None, action="exception.expired", resource_type="exception", resource_id=record.id, summary=f"Exception #{record.id} expired automatically; the linked finding reopened.", metadata={"finding_id": record.finding_id})


@router.get("/exceptions")
def list_exceptions(
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _expire_exceptions(db, user.tenant_id)
    db.commit()
    records = list(db.scalars(select(ExceptionRecord).where(ExceptionRecord.tenant_id == user.tenant_id).order_by(ExceptionRecord.id.desc())).all())
    counts: dict[str, int] = {}
    for record in records:
        counts[record.status] = counts.get(record.status, 0) + 1
    filtered = [r for r in records if not status or r.status in set(status.split(","))]
    page_items, pagination = paginate(filtered, page, page_size)
    items = []
    for record in page_items:
        finding = db.get(Finding, record.finding_id)
        asset = db.get(Asset, finding.asset_id) if finding else None
        items.append(out(record, finding_code=finding.code if finding else None, finding_title=finding.title if finding else None, risk_score=finding.risk_score if finding else None, risk_category=finding.risk_category if finding else None, asset_name=asset.name if asset else None, can_decide=(record.status == "pending_approval" and user.role == "remediation_approver" and user.name.strip().lower() != record.requested_by.strip().lower())))
    return {"items": items, "pagination": pagination, "counts": counts, "current_role": user.role, "approver_role_label": ROLE_LABELS.get("remediation_approver")}


@router.post("/exceptions", status_code=201)
def create_exception(payload: ExceptionIn, user: User = Depends(require_perm("exception:create")), db: Session = Depends(get_db)) -> dict[str, Any]:
    finding = owned_or_404(db, Finding, payload.finding_id, user, "Finding")
    if finding.status in {"resolved", "false_positive"}:
        raise HTTPException(status_code=409, detail="Closed findings cannot receive a new risk exception.")
    existing = db.scalars(select(ExceptionRecord).where(ExceptionRecord.tenant_id == user.tenant_id, ExceptionRecord.finding_id == finding.id, ExceptionRecord.status.in_(["pending_approval", "approved"]))).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Finding {finding.code} already has a pending or approved exception.")
    expires = payload.expires_at
    if expires.tzinfo is not None:
        expires = expires.astimezone(timezone.utc).replace(tzinfo=None)
    if expires <= utcnow():
        raise HTTPException(status_code=422, detail="Exception expiry must be in the future.")
    record = ExceptionRecord(tenant_id=user.tenant_id, finding_id=finding.id, reason=payload.reason, status="pending_approval", requested_by=user.name, expires_at=expires)
    db.add(record)
    db.flush()
    append_event(db, tenant_id=user.tenant_id, actor=user, action="exception.requested", resource_type="exception", resource_id=record.id, summary=f"Risk exception requested for {finding.code}; expiry {expires.date().isoformat()}.", metadata={"finding_id": finding.id, "expires_at": expires.isoformat()})
    db.commit()
    return out(record, finding_code=finding.code, finding_title=finding.title)


@router.post("/exceptions/{exception_id}/decision")
def decide_exception(exception_id: int, payload: ExceptionDecisionIn, user: User = Depends(require_perm("approval:decide")), db: Session = Depends(get_db)) -> dict[str, Any]:
    record = owned_or_404(db, ExceptionRecord, exception_id, user, "Exception")
    if record.status != "pending_approval":
        raise HTTPException(status_code=409, detail=f"Exception #{record.id} was already {record.status}.")
    if user.role != "remediation_approver":
        raise HTTPException(status_code=403, detail="Only a Remediation Approver can decide a risk exception.")
    if user.name.strip().lower() == record.requested_by.strip().lower():
        raise HTTPException(status_code=403, detail="Separation of duties: the requester cannot approve their own exception.")
    finding = db.get(Finding, record.finding_id)
    now = utcnow()
    record.status = payload.decision
    record.approved_by = user.name
    record.decided_at = now
    if payload.decision == "approved":
        if finding:
            finding.status = "accepted"
            finding.evidence = list(finding.evidence or []) + [{"type": "risk_exception", "exception_id": record.id, "approved_by": user.name, "expires_at": record.expires_at.isoformat(), "note": payload.note or ""}]
            finding.updated_at = now
    append_event(db, tenant_id=user.tenant_id, actor=user, action=f"exception.{payload.decision}", resource_type="exception", resource_id=record.id, summary=f"{user.name} {payload.decision} the risk exception for {finding.code if finding else 'finding'}." + (f" Note: {payload.note}" if payload.note else ""), metadata={"finding_id": record.finding_id, "note": payload.note, "expires_at": record.expires_at.isoformat()})
    db.commit()
    return {"exception": out(record, finding_code=finding.code if finding else None, finding_title=finding.title if finding else None, finding_status=finding.status if finding else None)}
