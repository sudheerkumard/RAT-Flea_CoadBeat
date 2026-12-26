"""Autonomous workflows, remediation, approvals, PR packages, autonomy policy."""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import policy_engine
from ..audit import append_event
from ..database import get_db
from ..models import (
    Agent,
    AgentRun,
    Alert,
    Approval,
    Asset,
    Finding,
    PullRequest,
    RemediationProposal,
    Tenant,
    User,
    WorkflowRun,
    utcnow,
)
from ..permissions import ROLE_LABELS
from ..schemas import ApprovalDecisionIn, KillSwitchIn, PolicyUpdateIn, WorkflowStartIn
from ..serializers import asset_out, finding_out, out, policy_out
from ..services.settings_service import DEFAULT_ALLOWED_ACTIONS, DEFAULT_PROHIBITED_ACTIONS, ensure_autonomy_policy, ensure_risk_policy
from ..services.workflow import (
    WorkflowError,
    decide_approval,
    implement_proposal,
    rollback_proposal,
    run_workflow,
    verify_proposal,
)
from .deps import get_current_user, get_tenant, owned_or_404, require_perm
from .routes_inventory import paginate

router = APIRouter(prefix="/api/v1", tags=["actions"])

MANDATORY_PROHIBITIONS = [
    "merge_without_approval",
    "disable_audit_logging",
    "delete_evidence",
    "expand_own_permissions",
    "bypass_approval",
    "modify_autonomy_policy",
]
MANDATORY_APPROVALS = ["apply_change", "contain_asset", "isolate_identity", "block_network"]
ALL_KNOWN_ACTIONS = set(DEFAULT_ALLOWED_ACTIONS) | {"read", "discover", "enrich", "score", "merge_without_approval"}

MODE_DEFINITIONS = [
    {"key": "learn", "name": "Learn", "summary": "Read-only discovery, risk analysis and recommendations. No infrastructure or code changes."},
    {"key": "assist", "name": "Assist", "summary": "Generate plans, patches, sandbox evidence and draft PR packages. A human approver must approve before implementation."},
    {"key": "enforce", "name": "Enforce", "summary": "Apply explicitly pre-approved low-risk changes inside the execution window after sandbox verification. Higher-risk changes still need approval."},
    {"key": "controlled_response", "name": "Controlled Response", "summary": "Enable approval-gated containment under pre-authorised playbooks with blast-radius limits, emergency stop and rollback."},
]


def _http_error(exc: WorkflowError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.message)


def _workflow_payload(db: Session, wf: WorkflowRun, user: User) -> dict[str, Any]:
    finding = db.get(Finding, wf.finding_id) if wf.finding_id else None
    asset = db.get(Asset, finding.asset_id) if finding else None
    proposal = db.get(RemediationProposal, wf.proposal_id) if wf.proposal_id else None
    approval = None
    if proposal:
        approval = db.scalars(select(Approval).where(Approval.tenant_id == user.tenant_id, Approval.proposal_id == proposal.id).order_by(Approval.id.desc()).limit(1)).first()
    pr = db.scalars(select(PullRequest).where(PullRequest.tenant_id == user.tenant_id, PullRequest.proposal_id == wf.proposal_id)).first() if wf.proposal_id else None
    agents = {a.id: a for a in db.scalars(select(Agent).where(Agent.tenant_id == user.tenant_id)).all()}
    runs = list(db.scalars(select(AgentRun).where(AgentRun.tenant_id == user.tenant_id, AgentRun.workflow_id == wf.id).order_by(AgentRun.id.asc())).all())
    data = out(wf)
    data.update(
        {
            "finding": {"id": finding.id, "code": finding.code, "title": finding.title, "status": finding.status, "risk_score": finding.risk_score, "risk_category": finding.risk_category, "validation_status": finding.validation_status, "asset_id": finding.asset_id, "asset_name": asset.name if asset else None} if finding else None,
            "proposal": {"id": proposal.id, "title": proposal.title, "status": proposal.status, "proposal_type": proposal.proposal_type, "blast_radius": proposal.blast_radius, "finding_id": proposal.finding_id} if proposal else None,
            "approval": out(approval) if approval else None,
            "pull_request": out(pr) if pr else None,
            "agent_runs": [out(r, agent_name=agents.get(r.agent_id).name if agents.get(r.agent_id) else "Unknown agent", agent_key=agents.get(r.agent_id).key if agents.get(r.agent_id) else None) for r in runs],
        }
    )
    return data


@router.get("/workflows")
def list_workflows(
    status: str | None = None,
    finding_id: int | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    workflows = list(db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == user.tenant_id).order_by(WorkflowRun.id.desc())).all())
    counts: dict[str, int] = {}
    for wf in workflows:
        counts[wf.status] = counts.get(wf.status, 0) + 1
    filtered = workflows
    if status:
        statuses = set(status.split(","))
        filtered = [w for w in filtered if w.status in statuses]
    if finding_id is not None:
        filtered = [w for w in filtered if w.finding_id == finding_id]
    page_items, pagination = paginate(filtered, page, page_size)
    return {"items": [_workflow_payload(db, w, user) for w in page_items], "pagination": pagination, "counts": counts}


@router.post("/workflows", status_code=201)
def start_workflow(
    payload: WorkflowStartIn,
    idempotency_header: str | None = Header(default=None, alias="Idempotency-Key"),
    user: User = Depends(require_perm("workflow:run")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = owned_or_404(db, Finding, payload.finding_id, user, "Finding")
    key = idempotency_header or payload.idempotency_key
    try:
        wf = run_workflow(db, finding=finding, actor=user, idempotency_key=key)
    except WorkflowError as exc:
        raise _http_error(exc) from exc
    db.commit()
    db.refresh(wf)
    return _workflow_payload(db, wf, user)


@router.get("/workflows/{workflow_id}")
def get_workflow(workflow_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    wf = owned_or_404(db, WorkflowRun, workflow_id, user, "Workflow")
    return _workflow_payload(db, wf, user)


def _proposal_payload(db: Session, proposal: RemediationProposal, user: User, detail: bool = False) -> dict[str, Any]:
    finding = db.get(Finding, proposal.finding_id) if proposal.finding_id else None
    asset = db.get(Asset, finding.asset_id) if finding else None
    approvals = list(db.scalars(select(Approval).where(Approval.tenant_id == user.tenant_id, Approval.proposal_id == proposal.id).order_by(Approval.id.desc())).all())
    prs = list(db.scalars(select(PullRequest).where(PullRequest.tenant_id == user.tenant_id, PullRequest.proposal_id == proposal.id).order_by(PullRequest.id.desc())).all())
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == user.tenant_id, WorkflowRun.proposal_id == proposal.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    alert = None
    if proposal.proposal_type == "containment":
        alert_id = (proposal.sandbox_test or {}).get("alert_id")
        alert = db.get(Alert, alert_id) if alert_id else None
    data = out(proposal)
    data.update(
        {
            "finding_code": finding.code if finding else None,
            "finding_title": finding.title if finding else None,
            "finding_status": finding.status if finding else None,
            "asset_name": asset.name if asset else None,
            "asset_id": asset.id if asset else None,
            "approval": out(approvals[0]) if approvals else None,
            "pull_request": out(prs[0]) if prs else None,
            "workflow_id": wf.id if wf else None,
            "workflow_status": wf.status if wf else None,
            "alert_id": alert.id if alert else None,
            "alert_title": alert.title if alert else None,
        }
    )
    if detail:
        data["finding"] = finding_out(finding, asset) if finding else None
        data["asset"] = asset_out(asset) if asset else None
        data["approvals"] = [out(a) for a in approvals]
        data["pull_requests"] = [out(p) for p in prs]
        data["workflow"] = _workflow_payload(db, wf, user) if wf else None
        data["policy"] = policy_out(ensure_autonomy_policy(db, user.tenant_id))
    return data


@router.get("/proposals")
def list_proposals(
    status: str | None = None,
    proposal_type: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == user.tenant_id).order_by(RemediationProposal.id.desc())).all())
    counts: dict[str, int] = {}
    for p in proposals:
        counts[p.status] = counts.get(p.status, 0) + 1
    filtered = proposals
    if status:
        statuses = set(status.split(","))
        filtered = [p for p in filtered if p.status in statuses]
    if proposal_type:
        filtered = [p for p in filtered if p.proposal_type == proposal_type]
    page_items, pagination = paginate(filtered, page, page_size)
    return {"items": [_proposal_payload(db, p, user) for p in page_items], "pagination": pagination, "counts": counts}


@router.get("/proposals/{proposal_id}")
def get_proposal(proposal_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    proposal = owned_or_404(db, RemediationProposal, proposal_id, user, "Proposal")
    return _proposal_payload(db, proposal, user, detail=True)


@router.post("/proposals/{proposal_id}/implement")
def implement(proposal_id: int, user: User = Depends(require_perm("remediation:implement")), db: Session = Depends(get_db)) -> dict[str, Any]:
    proposal = owned_or_404(db, RemediationProposal, proposal_id, user, "Proposal")
    try:
        wf = implement_proposal(db, proposal=proposal, actor=user)
    except WorkflowError as exc:
        db.rollback()
        raise _http_error(exc) from exc
    db.commit()
    db.refresh(wf)
    return _workflow_payload(db, wf, user)


@router.post("/proposals/{proposal_id}/verify")
def verify(proposal_id: int, user: User = Depends(require_perm("remediation:verify")), db: Session = Depends(get_db)) -> dict[str, Any]:
    proposal = owned_or_404(db, RemediationProposal, proposal_id, user, "Proposal")
    try:
        outcome = verify_proposal(db, proposal=proposal, actor=user)
    except WorkflowError as exc:
        db.rollback()
        raise _http_error(exc) from exc
    db.commit()
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == user.tenant_id, WorkflowRun.proposal_id == proposal.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    return {"outcome": outcome, "workflow": _workflow_payload(db, wf, user) if wf else None, "proposal": _proposal_payload(db, proposal, user)}


@router.post("/proposals/{proposal_id}/rollback")
def rollback(proposal_id: int, user: User = Depends(require_perm("remediation:implement")), db: Session = Depends(get_db)) -> dict[str, Any]:
    proposal = owned_or_404(db, RemediationProposal, proposal_id, user, "Proposal")
    try:
        wf = rollback_proposal(db, proposal=proposal, actor=user)
    except WorkflowError as exc:
        db.rollback()
        raise _http_error(exc) from exc
    db.commit()
    db.refresh(wf)
    return _workflow_payload(db, wf, user)


@router.get("/approvals")
def list_approvals(
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    approvals = list(db.scalars(select(Approval).where(Approval.tenant_id == user.tenant_id).order_by(Approval.id.desc())).all())
    counts: dict[str, int] = {}
    for a in approvals:
        counts[a.status] = counts.get(a.status, 0) + 1
    filtered = approvals
    if status:
        filtered = [a for a in filtered if a.status == status]
    page_items, pagination = paginate(filtered, page, page_size)
    items = []
    for approval in page_items:
        proposal = db.get(RemediationProposal, approval.proposal_id)
        finding = db.get(Finding, proposal.finding_id) if proposal and proposal.finding_id else None
        alert_id = (proposal.sandbox_test or {}).get("alert_id") if proposal else None
        items.append(
            out(
                approval,
                proposal=_proposal_payload(db, proposal, user) if proposal else None,
                finding_code=finding.code if finding else None,
                finding_title=finding.title if finding else None,
                alert_id=alert_id,
                can_decide=(approval.status == "pending" and user.role == approval.approver_role and user.name.strip().lower() != approval.requested_by.strip().lower()),
                requested_by_role="",
            )
        )
    return {"items": items, "pagination": pagination, "counts": counts, "current_role": user.role, "approver_role_label": ROLE_LABELS.get("remediation_approver")}


@router.post("/approvals/{approval_id}/decision")
def decision(approval_id: int, payload: ApprovalDecisionIn, user: User = Depends(require_perm("approval:decide")), db: Session = Depends(get_db)) -> dict[str, Any]:
    approval = owned_or_404(db, Approval, approval_id, user, "Approval")
    try:
        result = decide_approval(db, approval=approval, actor=user, decision=payload.decision, note=payload.note)
    except WorkflowError as exc:
        db.rollback()
        raise _http_error(exc) from exc
    db.commit()
    db.refresh(result)
    proposal = db.get(RemediationProposal, result.proposal_id)
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == user.tenant_id, WorkflowRun.proposal_id == result.proposal_id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    return {"approval": out(result), "proposal": _proposal_payload(db, proposal, user) if proposal else None, "workflow": _workflow_payload(db, wf, user) if wf else None}


@router.get("/pull-requests")
def list_pull_requests(
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    prs = list(db.scalars(select(PullRequest).where(PullRequest.tenant_id == user.tenant_id).order_by(PullRequest.id.desc())).all())
    counts: dict[str, int] = {}
    for pr in prs:
        counts[pr.status] = counts.get(pr.status, 0) + 1
    filtered = [p for p in prs if not status or p.status in set(status.split(","))]
    page_items, pagination = paginate(filtered, page, page_size)
    items = []
    for pr in page_items:
        proposal = db.get(RemediationProposal, pr.proposal_id)
        finding = db.get(Finding, proposal.finding_id) if proposal and proposal.finding_id else None
        items.append(
            out(
                pr,
                proposal=out(proposal) if proposal else None,
                finding_code=finding.code if finding else None,
                finding_title=finding.title if finding else None,
                provider_connected=False,
                note="Local PR package. No source-control provider is connected, so nothing was pushed or merged.",
            )
        )
    return {"items": items, "pagination": pagination, "counts": counts, "provider_status": "No source-control provider is connected. PR packages stay local until a connector is configured."}


@router.get("/policy")
def get_policy(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    policy = ensure_autonomy_policy(db, user.tenant_id)
    risk_policy = ensure_risk_policy(db, user.tenant_id)
    return {
        "policy": policy_out(policy),
        "risk_policy": out(risk_policy),
        "modes": MODE_DEFINITIONS,
        "allowed_actions": sorted(DEFAULT_ALLOWED_ACTIONS),
        "mandatory_prohibitions": MANDATORY_PROHIBITIONS,
        "mandatory_approvals": MANDATORY_APPROVALS,
        "immutable_notice": "Agent permissions and core approval/prohibition rules cannot be changed through this API. Agents have no API to edit policy, approve work or widen permissions.",
    }


@router.patch("/policy")
def update_policy(payload: PolicyUpdateIn, user: User = Depends(require_perm("policy:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    policy = ensure_autonomy_policy(db, user.tenant_id)
    data = payload.model_dump(exclude_unset=True)
    before = policy_out(policy)
    changed: dict[str, Any] = {}

    if "mode" in data and data["mode"] is not None:
        if data["mode"] not in {m["key"] for m in MODE_DEFINITIONS}:
            raise HTTPException(status_code=422, detail="Unknown autonomy mode.")
    if "allowed_actions" in data and data["allowed_actions"] is not None:
        unknown = sorted(set(data["allowed_actions"]) - ALL_KNOWN_ACTIONS)
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unknown action(s): {', '.join(unknown)}")
        data["allowed_actions"] = sorted(set(data["allowed_actions"]))
    if "authorized_assets" in data and data["authorized_assets"] is not None:
        if "*" in data["authorized_assets"]:
            data["authorized_assets"] = ["*"]
        else:
            valid_ids = {a.id for a in db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id)).all()}
            normalized = []
            for item in data["authorized_assets"]:
                try:
                    asset_id = int(item)
                except (TypeError, ValueError) as exc:
                    raise HTTPException(status_code=422, detail="authorized_assets accepts '*' or tenant asset IDs.") from exc
                if asset_id not in valid_ids:
                    raise HTTPException(status_code=422, detail=f"Asset {asset_id} does not belong to this tenant.")
                normalized.append(asset_id)
            data["authorized_assets"] = sorted(set(normalized))
    if "execution_window" in data and data["execution_window"] is not None:
        window = data["execution_window"]
        days = [str(d).lower()[:3] for d in window.get("days", [])]
        if any(d not in policy_engine.DAY_NAMES for d in days):
            raise HTTPException(status_code=422, detail="execution_window.days must use mon, tue, wed, thu, fri, sat, sun.")
        for key in ("start", "end"):
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(window.get(key, ""))):
                raise HTTPException(status_code=422, detail=f"execution_window.{key} must use HH:MM (UTC).")
        data["execution_window"] = {"days": sorted(set(days), key=policy_engine.DAY_NAMES.index), "start": window["start"], "end": window["end"], "timezone": "UTC"}
    if "prohibited_actions" in data and data["prohibited_actions"] is not None:
        data["prohibited_actions"] = sorted(set(data["prohibited_actions"]) | set(MANDATORY_PROHIBITIONS))
    if "approval_required" in data and data["approval_required"] is not None:
        data["approval_required"] = sorted(set(data["approval_required"]) | set(MANDATORY_APPROVALS))

    for key, value in data.items():
        if key in {"mode", "authorized_assets", "allowed_actions", "prohibited_actions", "risk_threshold", "approval_required", "execution_window", "max_blast_radius", "rollback_required"} and value is not None:
            if getattr(policy, key) != value:
                changed[key] = {"from": getattr(policy, key), "to": value}
                setattr(policy, key, value)
    if changed:
        policy.version += 1
        policy.updated_by = user.name
        policy.updated_at = utcnow()
        append_event(db, tenant_id=user.tenant_id, actor=user, action="policy.updated", resource_type="autonomy_policy", resource_id=policy.id, summary=f"Autonomy policy advanced to v{policy.version}. Mode: {policy.mode}.", metadata={"changes": changed, "previous_version": policy.version - 1})
        db.commit()
    db.refresh(policy)
    return {"policy": policy_out(policy), "changed": changed, "previous": before}


@router.post("/policy/kill-switch")
def set_kill_switch(payload: KillSwitchIn, user: User = Depends(require_perm("policy:manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    policy = ensure_autonomy_policy(db, user.tenant_id)
    if policy.kill_switch == payload.engaged:
        return {"policy": policy_out(policy), "changed": False}
    policy.kill_switch = payload.engaged
    policy.version += 1
    policy.updated_by = user.name
    policy.updated_at = utcnow()
    append_event(db, tenant_id=user.tenant_id, actor=user, action="policy.kill_switch", resource_type="autonomy_policy", resource_id=policy.id, summary=f"Emergency kill switch {'ENGAGED' if payload.engaged else 'RELEASED'} by {user.name}: {payload.reason}", metadata={"engaged": payload.engaged, "reason": payload.reason, "version": policy.version})
    db.commit()
    db.refresh(policy)
    return {"policy": policy_out(policy), "changed": True}
