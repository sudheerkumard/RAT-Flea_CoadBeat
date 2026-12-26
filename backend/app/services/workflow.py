"""Persistent autonomous remediation workflow.

Execution is synchronous and durable: every stage transition is written to
``WorkflowRun`` before the next stage starts. A failed or interrupted run keeps
its history and can be retried. The worker boundary is deliberately small so a
queue adapter can call the same service functions.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import policy_engine
from ..audit import append_event
from ..intel import enrich_finding_data
from ..models import (
    Agent,
    AgentRun,
    Approval,
    Asset,
    Control,
    Finding,
    PullRequest,
    RemediationProposal,
    RiskSnapshot,
    User,
    ValidationRun,
    WorkflowRun,
    utcnow,
)
from ..risk_engine import evaluate_risk
from .graph import sync_graph
from .settings_service import ensure_autonomy_policy, ensure_risk_policy
from .workspace import (
    RemediationTemplateError,
    apply_edits,
    build_proposal_data,
    render_diff,
    run_readonly_regression,
    run_sandbox_test,
    run_validation_checks,
    validate_finding,
    workspace_from_asset,
)

ACTIVE_STATUSES = {"running", "awaiting_approval", "awaiting_implementation", "awaiting_verification"}

STAGE_DEFINITIONS: list[tuple[str, str, str]] = [
    ("discover_context", "Map asset and owner", "discovery"),
    ("enrich", "Enrich vulnerability intelligence", "intelligence"),
    ("risk", "Calculate contextual risk", "risk"),
    ("validate", "Validate with safe evidence", "validation"),
    ("propose", "Generate remediation proposal", "remediation"),
    ("policy_check", "Evaluate autonomy policy", "remediation"),
    ("sandbox_test", "Test patch in isolated sandbox", "verification"),
    ("draft_pr", "Build draft PR package", "remediation"),
    ("approval", "Request human approval", "remediation"),
    ("implement", "Implement approved change", "remediation"),
    ("verify", "Verify fix and security regression", "verification"),
    ("evidence", "Record audit evidence and close", "compliance"),
]


class WorkflowError(Exception):
    status_code = 409

    def __init__(self, message: str, status_code: int | None = None, details: Any = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code:
            self.status_code = status_code
        self.details = details


class WorkflowPermissionError(WorkflowError):
    status_code = 403


def _initial_stages() -> list[dict[str, Any]]:
    return [
        {"key": key, "label": label, "agent": agent, "status": "pending", "summary": "", "started_at": None, "finished_at": None}
        for key, label, agent in STAGE_DEFINITIONS
    ]


def _update_stage(wf: WorkflowRun, key: str, status: str, summary: str | None = None) -> None:
    stages = [dict(s) for s in (wf.stages or [])]
    now = utcnow().isoformat()
    for stage in stages:
        if stage["key"] == key:
            if status == "running" and not stage.get("started_at"):
                stage["started_at"] = now
            if status in {"succeeded", "failed", "skipped", "waiting"}:
                stage["started_at"] = stage.get("started_at") or now
                if status != "waiting":
                    stage["finished_at"] = now
            stage["status"] = status
            if summary is not None:
                stage["summary"] = summary
            break
    wf.stages = stages
    if status == "running":
        wf.current_stage = key


def _skip_pending(wf: WorkflowRun, summary: str) -> None:
    stages = [dict(s) for s in (wf.stages or [])]
    for stage in stages:
        if stage["status"] == "pending":
            stage["status"] = "skipped"
            stage["summary"] = summary
            stage["finished_at"] = utcnow().isoformat()
    wf.stages = stages


def _run_agent(
    db: Session,
    *,
    tenant_id: int,
    agent_key: str,
    action: str,
    input_summary: str,
    output_summary: str,
    workflow_id: int | None = None,
    evidence: dict[str, Any] | None = None,
    status: str = "succeeded",
) -> AgentRun | None:
    agent = db.scalars(select(Agent).where(Agent.tenant_id == tenant_id, Agent.key == agent_key)).first()
    if agent is None:
        return None
    if not agent.enabled:
        raise WorkflowError(f"Agent '{agent.name}' is paused. Resume it in Agent Management before running this workflow.")
    run = AgentRun(
        tenant_id=tenant_id,
        agent_id=agent.id,
        workflow_id=workflow_id,
        action=action,
        status=status,
        input_summary=input_summary[:400],
        output_summary=output_summary[:900],
        evidence=evidence or {},
        tokens=0,
        cost_usd=0.0,
        duration_ms=0,
    )
    db.add(run)
    agent.last_run_at = utcnow()
    db.flush()
    return run


def _finish(wf: WorkflowRun, status: str, stage_key: str | None, summary: str | None, *, error: str | None = None) -> None:
    if stage_key:
        _update_stage(wf, stage_key, "succeeded" if status in {"completed", "awaiting_implementation", "awaiting_approval"} else status, summary)
    _skip_pending(wf, "Not reached because the workflow stopped earlier.")
    wf.status = status
    wf.error = error
    if status in {"completed", "blocked", "failed", "rejected"}:
        wf.completed_at = utcnow()


def _proposal_to_dict(data: dict[str, Any]) -> dict[str, Any]:
    return data


def _create_draft_pr(db: Session, proposal: RemediationProposal, finding: Finding | None, actor: User) -> PullRequest:
    existing = db.scalars(select(PullRequest).where(PullRequest.proposal_id == proposal.id)).first()
    if existing:
        return existing
    suffix = finding.code.lower() if finding else f"response-{proposal.id}"
    changed = len(proposal.edits or [])
    pr = PullRequest(
        tenant_id=proposal.tenant_id,
        proposal_id=proposal.id,
        provider="local",
        number=f"LOCAL-{proposal.id:04d}",
        title=f"fix(security): {proposal.title}",
        branch=f"coadbeat/remediate-{suffix}",
        status="draft",
        url=None,
        diff_stat=f"{changed} file(s) changed" if changed else "manual change plan",
        created_by=actor.name,
    )
    db.add(pr)
    db.flush()
    return pr


def _approved_policy_proposal(db: Session, proposal: RemediationProposal, approval_note: str) -> None:
    approval = Approval(
        tenant_id=proposal.tenant_id,
        proposal_id=proposal.id,
        requested_by="workflow",
        approver_role="remediation_approver",
        status="approved",
        decided_by="Autonomy policy engine",
        decision_note=approval_note,
        decided_at=utcnow(),
    )
    db.add(approval)
    db.flush()


def run_workflow(
    db: Session,
    *,
    finding: Finding,
    actor: User,
    idempotency_key: str | None = None,
) -> WorkflowRun:
    tenant_id = finding.tenant_id
    policy = ensure_autonomy_policy(db, tenant_id)
    if policy.kill_switch:
        raise WorkflowError("The autonomy kill switch is active. Reset it in Security Policy Management before starting workflows.", 423)
    if finding.status in {"resolved", "false_positive"}:
        raise WorkflowError(f"Finding {finding.code} is already closed as {finding.status}. Reopen the finding before running a new workflow.")
    if finding.status == "accepted":
        raise WorkflowError(f"Finding {finding.code} has an approved risk exception. Revoke the exception before running a workflow.")

    if idempotency_key:
        existing = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == tenant_id, WorkflowRun.idempotency_key == idempotency_key)).first()
        if existing:
            return existing
    active = db.scalars(
        select(WorkflowRun)
        .where(WorkflowRun.tenant_id == tenant_id, WorkflowRun.finding_id == finding.id, WorkflowRun.status.in_(list(ACTIVE_STATUSES)))
        .order_by(WorkflowRun.id.desc())
        .limit(1)
    ).first()
    if active:
        return active

    asset = db.get(Asset, finding.asset_id)
    if asset is None or asset.tenant_id != tenant_id:
        raise WorkflowError("The finding is not linked to a valid asset in this tenant.", 422)

    wf = WorkflowRun(
        tenant_id=tenant_id,
        finding_id=finding.id,
        workflow_type="autonomous_remediation",
        status="running",
        current_stage="discover_context",
        stages=_initial_stages(),
        context={"policy_mode": policy.mode},
        idempotency_key=idempotency_key,
        initiated_by=actor.name,
    )
    db.add(wf)
    db.flush()
    finding.workflow_id = wf.id
    current_stage = "discover_context"

    try:
        # 01 — Asset, owner and business context
        current_stage = "discover_context"
        _update_stage(wf, current_stage, "running")
        owner_note = f"Owner {asset.owner}" + (f" <{asset.owner_email}>" if asset.owner_email else "")
        summary = f"Mapped {finding.code} to {asset.name} ({asset.asset_type}, {asset.environment}). {owner_note}. Criticality tier {asset.criticality or 'unassigned'}."
        _update_stage(wf, current_stage, "succeeded", summary)
        _run_agent(db, tenant_id=tenant_id, agent_key="discovery", action="map_finding_context", input_summary=f"Finding {finding.code}", output_summary=summary, workflow_id=wf.id, evidence={"asset_id": asset.id})

        # 02 — Intelligence enrichment
        current_stage = "enrich"
        _update_stage(wf, current_stage, "running")
        enrichment = enrich_finding_data(finding)
        for field, value in enrichment["applied"].items():
            setattr(finding, field, value)
        details = dict(finding.details or {})
        provenance = list(details.get("intel_provenance", []))
        provenance.extend(enrichment["provenance"])
        details["intel_provenance"] = provenance
        finding.details = details
        summary = f"Enriched {finding.cve or 'finding'} from deterministic intelligence sources. CVSS {finding.cvss if finding.cvss is not None else 'unknown'}, EPSS {finding.epss if finding.epss is not None else 'unknown'}, KEV {finding.kev if finding.kev is not None else 'unknown'}."
        _update_stage(wf, current_stage, "succeeded", summary)
        _run_agent(db, tenant_id=tenant_id, agent_key="intelligence", action="enrich_and_correlate", input_summary=f"{finding.cve or finding.code}", output_summary=summary, workflow_id=wf.id, evidence={"provenance": enrichment["provenance"]})

        # 03 — Contextual risk
        current_stage = "risk"
        _update_stage(wf, current_stage, "running")
        risk_policy = ensure_risk_policy(db, tenant_id)
        controls = list(
            db.scalars(
                select(Control).where(
                    Control.tenant_id == tenant_id,
                    Control.status == "active",
                    or_(Control.asset_id == asset.id, Control.asset_id.is_(None)),
                )
            ).all()
        )
        result = evaluate_risk(finding=finding, asset=asset, controls=controls, policy=risk_policy, validation_status=finding.validation_status)
        from ..models import RiskAssessment

        db.add(
            RiskAssessment(
                tenant_id=tenant_id,
                finding_id=finding.id,
                policy_version=result["policy_version"],
                score=result["score"],
                category=result["category"],
                confidence=result["confidence"],
                uncertainty=result["uncertainty"],
                dimensions=result["dimensions"],
                rationale=result["rationale"],
            )
        )
        finding.risk_score = result["score"]
        finding.risk_category = result["category"]
        finding.risk_confidence = result["confidence"]
        finding.risk_uncertainty = result["uncertainty"]
        summary = f"Contextual risk {result['score']}/100 ({result['category']}) under policy v{result['policy_version']}. Confidence {result['confidence']}%, uncertainty {result['uncertainty']}%."
        _update_stage(wf, current_stage, "succeeded", summary)
        _run_agent(db, tenant_id=tenant_id, agent_key="risk", action="score_contextual_risk", input_summary=f"{finding.code} policy v{risk_policy.version}", output_summary=summary, workflow_id=wf.id, evidence={"dimensions": result["dimensions"], "missing_dimensions": result["missing_dimensions"]})

        # 05 — Safe validation
        current_stage = "validate"
        _update_stage(wf, current_stage, "running")
        validation = validate_finding(db, finding=finding, asset=asset, executed_by=actor.name, workflow_id=wf.id, context="validation")
        summary = f"Validation classified the finding as '{finding.validation_status.replace('_', ' ')}'. {len(validation.checks)} deterministic check(s) recorded."
        _update_stage(wf, current_stage, "succeeded", summary)
        _run_agent(db, tenant_id=tenant_id, agent_key="validation", action="validate_safe_evidence", input_summary=f"{finding.code} on {asset.name}", output_summary=summary, workflow_id=wf.id, evidence={"validation_run_id": validation.id, "classification": validation.classification})
        if validation.classification == "false_positive":
            _skip_pending(wf, "No remediation is needed for a false positive.")
            wf.status = "completed"
            wf.current_stage = "closed_false_positive"
            wf.completed_at = utcnow()
            wf.context = {**(wf.context or {}), "outcome": "false_positive", "validation_run_id": validation.id}
            append_event(db, tenant_id=tenant_id, actor=actor, action="finding.false_positive", resource_type="finding", resource_id=finding.id, summary=f"{finding.code} closed as false positive by validated evidence.", metadata={"workflow_id": wf.id, "validation_run_id": validation.id})
            sync_graph(db, tenant_id)
            return wf

        # 06 — Remediation proposal
        current_stage = "propose"
        _update_stage(wf, current_stage, "running")
        try:
            data = build_proposal_data(finding, asset)
        except RemediationTemplateError as exc:
            _update_stage(wf, current_stage, "skipped", str(exc))
            _skip_pending(wf, "No trusted automated playbook exists. Manual remediation is required.")
            wf.status = "manual_review_required"
            wf.current_stage = "manual_review"
            wf.context = {**(wf.context or {}), "outcome": "manual_review", "reason": str(exc)}
            append_event(db, tenant_id=tenant_id, actor=actor, action="workflow.manual_review", resource_type="workflow", resource_id=wf.id, summary=f"No trusted remediation template for {finding.code}: {exc}", metadata={"finding_id": finding.id})
            return wf

        workspace, workspace_rel = workspace_from_asset(asset)
        edits = list(data.get("edits", []))
        auto_testable = bool(data.get("auto_testable"))
        patch_diff = render_diff(workspace, edits) if workspace and edits else ""
        rollback_edits = [{"path": e["path"], "find": e["replace"], "replace": e["find"]} for e in edits]
        if policy.mode == "learn":
            proposal = RemediationProposal(
                tenant_id=tenant_id,
                finding_id=finding.id,
                workflow_id=wf.id,
                remediation_key=data["key"],
                title=data["title"],
                proposal_type=data["proposal_type"],
                status="recommendation_only",
                root_cause=data["root_cause"],
                proposed_change=data["proposed_change"],
                affected_resources=data["affected_resources"],
                expected_improvement=data["expected_improvement"],
                operational_impact=data["operational_impact"],
                blast_radius=data["blast_radius"],
                required_approvals=data["required_approvals"],
                verification_plan=data["verification_plan"],
                rollback_plan=data["rollback_plan"],
                edits=edits,
                patch_diff=patch_diff,
                sandbox_test={"rollback_edits": rollback_edits, "auto_testable": auto_testable},
                created_by=actor.name,
            )
            db.add(proposal)
            db.flush()
            wf.proposal_id = proposal.id
            _update_stage(wf, current_stage, "succeeded", "Learn mode: recommendation generated. No sandbox test, PR, approval request or change was made.")
            _skip_pending(wf, "Learn mode is read-only for infrastructure and code.")
            wf.status = "completed"
            wf.current_stage = "recommendation_issued"
            wf.completed_at = utcnow()
            wf.context = {**(wf.context or {}), "outcome": "recommendation_only", "proposal_id": proposal.id}
            append_event(db, tenant_id=tenant_id, actor=actor, action="remediation.recommended", resource_type="proposal", resource_id=proposal.id, summary=f"Learn-mode recommendation issued for {finding.code}.", metadata={"finding_id": finding.id, "mode": "learn"})
            sync_graph(db, tenant_id)
            return wf

        proposal = RemediationProposal(
            tenant_id=tenant_id,
            finding_id=finding.id,
            workflow_id=wf.id,
            remediation_key=data["key"],
            title=data["title"],
            proposal_type=data["proposal_type"],
            status="proposed",
            root_cause=data["root_cause"],
            proposed_change=data["proposed_change"],
            affected_resources=data["affected_resources"],
            expected_improvement=data["expected_improvement"],
            operational_impact=data["operational_impact"],
            blast_radius=data["blast_radius"],
            required_approvals=data["required_approvals"],
            verification_plan=data["verification_plan"],
            rollback_plan=data["rollback_plan"],
            edits=edits,
            patch_diff=patch_diff,
            sandbox_test={"rollback_edits": rollback_edits, "auto_testable": auto_testable},
            created_by=actor.name,
        )
        db.add(proposal)
        db.flush()
        wf.proposal_id = proposal.id
        summary = f"Proposal #{proposal.id} created: {proposal.title}. Blast radius: {proposal.blast_radius}. {len(edits)} file edit(s) generated."
        _update_stage(wf, current_stage, "succeeded", summary)
        _run_agent(db, tenant_id=tenant_id, agent_key="remediation", action="generate_remediation_proposal", input_summary=f"{finding.code} risk {finding.risk_score}", output_summary=summary, workflow_id=wf.id, evidence={"proposal_id": proposal.id, "edits": [e["path"] for e in edits]})

        # Policy check (assume approval and sandbox pass to detect hard denials)
        current_stage = "policy_check"
        _update_stage(wf, current_stage, "running")
        check = policy_engine.evaluate_action(policy, action="apply_change", asset_id=asset.id, asset_name=asset.name, risk_score=finding.risk_score or 100.0, blast_radius=int(data.get("blast_count", 1)), sandbox_passed=True, has_approval=True)
        if not check["allowed"]:
            proposal.status = "blocked"
            message = " ".join(check["reasons"])
            _update_stage(wf, current_stage, "failed", message)
            _skip_pending(wf, "Autonomy policy blocked this proposal.")
            wf.status = "blocked"
            wf.error = message
            wf.completed_at = utcnow()
            append_event(db, tenant_id=tenant_id, actor=actor, action="policy.blocked", resource_type="proposal", resource_id=proposal.id, summary=message, metadata={"workflow_id": wf.id, "checks": check})
            sync_graph(db, tenant_id)
            return wf
        scenario_note = "All hard policy gates passed. Pre-change sandbox evidence and human approval are still required before implementation."
        _update_stage(wf, current_stage, "succeeded", scenario_note)

        # Isolated sandbox test
        current_stage = "sandbox_test"
        _update_stage(wf, current_stage, "running")
        if workspace is None:
            sandbox = {"status": "failed", "tests": [{"name": "workspace_lookup", "passed": False, "detail": "The asset is not linked to an authorised workspace."}], "verification": {}, "sandbox": {"workspace_removed": True}}
        elif not auto_testable:
            sandbox = {
                "status": "not_testable",
                "tests": [{"name": "sandbox_precondition", "passed": False, "detail": "No deterministic code or configuration patch exists for this proposal. Use the manual verification plan."}],
                "verification": {},
                "sandbox": {"isolation": "not_started", "production_write_access": False, "notice": "Manual change plan."},
            }
        else:
            sandbox = run_sandbox_test(finding=finding, asset=asset, workspace=workspace, workspace_relative=workspace_rel or "", proposal_data=data)
        sandbox["auto_testable"] = auto_testable
        sandbox["rollback_edits"] = rollback_edits
        proposal.sandbox_test = sandbox
        if sandbox["status"] == "passed":
            proposal.status = "sandbox_verified"
            _update_stage(wf, current_stage, "succeeded", f"Sandbox verification passed: {len(sandbox.get('tests', []))} regression test(s), original condition no longer present, workspace removed.")
            _run_agent(db, tenant_id=tenant_id, agent_key="verification", action="sandbox_pre_change_verification", input_summary=f"Proposal #{proposal.id}", output_summary="Patch passed in disposable workspace.", workflow_id=wf.id, evidence={"sandbox": sandbox})
        elif sandbox["status"] == "not_testable":
            _update_stage(wf, current_stage, "skipped", "No deterministic sandbox test. Manual verification plan is required; approval remains mandatory.")
        else:
            _update_stage(wf, current_stage, "failed", "Sandbox verification failed. The proposal cannot proceed to approval.")
            _skip_pending(wf, "Sandbox verification failed.")
            wf.status = "blocked"
            wf.error = "Sandbox verification failed."
            wf.completed_at = utcnow()
            append_event(db, tenant_id=tenant_id, actor=actor, action="sandbox.failed", resource_type="proposal", resource_id=proposal.id, summary="Pre-change sandbox verification failed.", metadata={"workflow_id": wf.id})
            sync_graph(db, tenant_id)
            return wf

        # Draft PR package (local only; no provider write without a configured connector)
        current_stage = "draft_pr"
        _update_stage(wf, current_stage, "running")
        draft_allowed = policy_engine.evaluate_action(policy, action="create_pr_draft", asset_id=asset.id, asset_name=asset.name, risk_score=finding.risk_score or 100.0, blast_radius=int(data.get("blast_count", 1)), sandbox_passed=sandbox["status"] == "passed")
        if draft_allowed["allowed"]:
            pr = _create_draft_pr(db, proposal, finding, actor)
            _update_stage(wf, current_stage, "succeeded", f"Local draft PR package {pr.number} created on branch {pr.branch}. No Git provider was contacted and nothing was merged.")
        else:
            _update_stage(wf, current_stage, "skipped", " ".join(draft_allowed["reasons"]))

        # Approval gate
        current_stage = "approval"
        _update_stage(wf, current_stage, "running")
        gate = policy_engine.evaluate_action(policy, action="apply_change", asset_id=asset.id, asset_name=asset.name, risk_score=finding.risk_score or 100.0, blast_radius=int(data.get("blast_count", 1)), sandbox_passed=sandbox["status"] == "passed", has_approval=False)
        if gate["allowed"] and not gate["requires_approval"]:
            _approved_policy_proposal(db, proposal, " ".join(gate["reasons"]))
            proposal.status = "approved"
            wf.status = "awaiting_implementation"
            wf.current_stage = "implement"
            _update_stage(wf, current_stage, "succeeded", "Approved automatically by Enforce-mode policy: " + " ".join(gate["reasons"]))
            _update_stage(wf, "implement", "pending", "Waiting for an authorised user or worker to implement the approved change.")
            wf.context = {**(wf.context or {}), "approval": "policy_auto", "policy_mode": policy.mode}
            append_event(db, tenant_id=tenant_id, actor=actor, action="approval.auto_granted", resource_type="proposal", resource_id=proposal.id, summary="Policy engine auto-approved a pre-approved low-risk change.", metadata={"workflow_id": wf.id, "policy_version": policy.version})
            sync_graph(db, tenant_id)
            return wf

        approval = Approval(
            tenant_id=tenant_id,
            proposal_id=proposal.id,
            requested_by=actor.name,
            requester_id=actor.id,
            approver_role="remediation_approver",
            status="pending",
        )
        db.add(approval)
        proposal.status = "pending_approval"
        _update_stage(wf, current_stage, "waiting", f"Awaiting approval from a Remediation Approver. Requester {actor.name} cannot approve this proposal. {gate['reasons'][-1] if gate['reasons'] else ''}")
        _update_stage(wf, "implement", "pending", "Blocked until approval is recorded.")
        wf.status = "awaiting_approval"
        wf.current_stage = "approval"
        wf.context = {**(wf.context or {}), "approval": "pending", "approval_id": approval.id, "policy_mode": policy.mode}
        append_event(db, tenant_id=tenant_id, actor=actor, action="workflow.awaiting_approval", resource_type="workflow", resource_id=wf.id, summary=f"Workflow for {finding.code} is awaiting approval. Proposal #{proposal.id}.", metadata={"proposal_id": proposal.id, "approval_id": approval.id})
        sync_graph(db, tenant_id)
        return wf

    except WorkflowError as exc:
        _update_stage(wf, current_stage, "failed", exc.message)
        wf.status = "blocked"
        wf.error = exc.message
        wf.completed_at = utcnow()
        append_event(db, tenant_id=tenant_id, actor=actor, action="workflow.blocked", resource_type="workflow", resource_id=wf.id, summary=exc.message, metadata={"finding_id": finding.id})
        return wf
    except Exception as exc:  # noqa: BLE001 - preserve partial state and evidence
        _update_stage(wf, current_stage, "failed", f"{type(exc).__name__}: {exc}")
        wf.status = "failed"
        wf.error = f"{type(exc).__name__}: {exc}"
        wf.completed_at = utcnow()
        append_event(db, tenant_id=tenant_id, actor=actor, action="workflow.failed", resource_type="workflow", resource_id=wf.id, summary=wf.error[:500], metadata={"finding_id": finding.id})
        return wf


def decide_approval(db: Session, *, approval: Approval, actor: User, decision: str, note: str | None) -> Approval:
    if decision not in {"approved", "rejected"}:
        raise WorkflowError("Decision must be 'approved' or 'rejected'.", 422)
    if approval.status != "pending":
        raise WorkflowError(f"Approval #{approval.id} was already {approval.status}.", 409)
    if actor.tenant_id != approval.tenant_id:
        raise WorkflowPermissionError("Approval belongs to another tenant.", 403)
    if actor.role != approval.approver_role:
        raise WorkflowPermissionError("Only a Remediation Approver can decide this approval.", 403)
    if (approval.requester_id is not None and actor.id == approval.requester_id) or actor.name.strip().lower() == approval.requested_by.strip().lower():
        raise WorkflowPermissionError("Separation of duties: the requester cannot approve their own proposal.", 403)

    proposal = db.get(RemediationProposal, approval.proposal_id)
    if proposal is None:
        raise WorkflowError("The proposal for this approval no longer exists.", 404)
    approval.status = decision
    approval.decided_by = actor.name
    approval.decided_by_id = actor.id
    approval.decision_note = (note or "")[:1000]
    approval.decided_at = utcnow()
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == approval.tenant_id, WorkflowRun.proposal_id == proposal.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    pr = db.scalars(select(PullRequest).where(PullRequest.proposal_id == proposal.id)).first()
    if decision == "approved":
        if proposal.finding_id is not None:
            if proposal.status not in {"pending_approval"}:
                raise WorkflowError(f"Proposal #{proposal.id} is in status '{proposal.status}' and cannot be approved.", 409)
            proposal.status = "approved"
            if pr and pr.status == "draft":
                pr.status = "approved"
            if wf:
                _update_stage(wf, "approval", "succeeded", f"Approved by {actor.name} ({actor.role}). {approval.decision_note or ''}".strip())
                _update_stage(wf, "implement", "pending", "Approved. Waiting for an authorised implementer to apply the change.")
                wf.status = "awaiting_implementation"
                wf.current_stage = "implement"
                wf.context = {**(wf.context or {}), "approval": "approved", "approved_by": actor.name}
        else:
            proposal.status = "approved"
    else:
        proposal.status = "rejected"
        if pr and pr.status in {"draft", "approved"}:
            pr.status = "closed"
        if wf and wf.status in {"awaiting_approval", "awaiting_implementation"}:
            _update_stage(wf, "approval", "failed", f"Rejected by {actor.name}. {approval.decision_note or ''}".strip())
            _skip_pending(wf, "Proposal was rejected.")
            wf.status = "rejected"
            wf.error = "Rejected by approver."
            wf.completed_at = utcnow()
            wf.context = {**(wf.context or {}), "approval": "rejected", "rejected_by": actor.name}
    append_event(db, tenant_id=approval.tenant_id, actor=actor, action=f"approval.{decision}", resource_type="proposal", resource_id=proposal.id, summary=f"{actor.name} {decision} proposal #{proposal.id}: {proposal.title}.", metadata={"approval_id": approval.id, "note": approval.decision_note, "workflow_id": wf.id if wf else None})
    db.flush()
    return approval


def implement_proposal(db: Session, *, proposal: RemediationProposal, actor: User) -> WorkflowRun:
    if proposal.finding_id is None:
        raise WorkflowError("Containment proposals are executed through the Threat Investigation response workflow.", 409)
    if proposal.status != "approved":
        raise WorkflowError(f"Proposal #{proposal.id} is '{proposal.status}'. Approval must be recorded before implementation.", 409)
    finding = db.get(Finding, proposal.finding_id)
    asset = db.get(Asset, finding.asset_id) if finding else None
    if finding is None or asset is None:
        raise WorkflowError("The finding or asset for this proposal no longer exists.", 404)
    policy = ensure_autonomy_policy(db, proposal.tenant_id)
    workspace, _ = workspace_from_asset(asset)
    edits = list((proposal.sandbox_test or {}).get("rollback_edits") and proposal.edits or proposal.edits or [])
    if workspace is None or not edits:
        raise WorkflowError("This proposal is a manual change plan. Apply it through your normal change process; CoadBeat will not claim automated implementation.", 409)
    sandbox_status = (proposal.sandbox_test or {}).get("status")
    gate = policy_engine.evaluate_action(policy, action="apply_change", asset_id=asset.id, asset_name=asset.name, risk_score=finding.risk_score or 100.0, blast_radius=4, sandbox_passed=sandbox_status == "passed", has_approval=True)
    if not gate["allowed"]:
        raise WorkflowError("Autonomy policy denied implementation: " + " ".join(gate["reasons"]), 403)
    # Guard against target drift before writing anything.
    current = run_validation_checks(finding, asset, workspace, verification=False)
    if current["condition_present"] is not True:
        raise WorkflowError("The target no longer matches the validated vulnerable state. Re-run validation before implementing a change.", 409)
    try:
        applied = apply_edits(workspace, edits)
    except RemediationTemplateError as exc:
        raise WorkflowError(f"Implementation failed and was rolled back: {exc}", 409) from exc
    now = utcnow()
    proposal.status = "implemented"
    proposal.implemented_at = now
    finding.implemented_at = now
    finding.status = "in_progress"
    pr = db.scalars(select(PullRequest).where(PullRequest.proposal_id == proposal.id)).first()
    if pr:
        pr.status = "implemented"
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == proposal.tenant_id, WorkflowRun.proposal_id == proposal.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    if wf:
        _update_stage(wf, "implement", "succeeded", f"Applied {len(applied['changed'])} file edit(s) to the authorised workspace: {', '.join(applied['changed'])}. Not yet resolved; verification is required.")
        _update_stage(wf, "verify", "pending", "Waiting for post-change verification and regression checks.")
        wf.status = "awaiting_verification"
        wf.current_stage = "verify"
    append_event(db, tenant_id=proposal.tenant_id, actor=actor, action="remediation.implemented", resource_type="finding", resource_id=finding.id, summary=f"Applied proposal #{proposal.id} to {asset.name}. Finding remains open pending verification.", metadata={"proposal_id": proposal.id, "files": applied["changed"], "workflow_id": wf.id if wf else None})
    db.flush()
    if wf is None:
        raise WorkflowError("No workflow is linked to this proposal.", 409)
    return wf


def verify_proposal(db: Session, *, proposal: RemediationProposal, actor: User) -> dict[str, Any]:
    if proposal.status != "implemented":
        raise WorkflowError(f"Proposal #{proposal.id} is '{proposal.status}'. Only an implemented change can be verified.", 409)
    finding = db.get(Finding, proposal.finding_id) if proposal.finding_id else None
    asset = db.get(Asset, finding.asset_id) if finding else None
    if finding is None or asset is None:
        raise WorkflowError("The finding or asset for this proposal no longer exists.", 404)
    workspace, workspace_rel = workspace_from_asset(asset)
    if workspace is None:
        raise WorkflowError("The authorised workspace is unavailable; verification cannot proceed.", 409)
    started = utcnow()
    regression = run_readonly_regression(finding, asset, workspace, proposal.remediation_key)
    finished = utcnow()
    verification = regression.get("verification", {})
    classification = verification.get("classification", "not_tested")
    passed = regression.get("status") == "passed" and classification == "mitigated" and verification.get("condition_present") is False
    validation_run = ValidationRun(
        tenant_id=proposal.tenant_id,
        finding_id=finding.id,
        workflow_id=proposal.workflow_id,
        mode="post_change_regression",
        status="completed",
        classification=classification,
        checks=verification.get("checks", []),
        evidence={"workspace": workspace_rel, **(verification.get("evidence", {})), "tests": regression.get("tests", [])},
        limitations=verification.get("limitations", []),
        sandbox={"isolated": True, "production_write": False, "workspace_removed": regression.get("workspace_removed", False), "purpose": "post_change_verification"},
        started_at=started,
        finished_at=finished,
        executed_by=actor.name,
    )
    db.add(validation_run)
    db.flush()
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == proposal.tenant_id, WorkflowRun.proposal_id == proposal.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    finding.validation_status = classification
    finding.validated_at = finished
    now = utcnow()
    outcome: dict[str, Any] = {"passed": passed, "validation_run_id": validation_run.id, "tests": regression.get("tests", []), "verification": verification, "residual_risk": finding.residual_risk}
    if not passed:
        _update_stage(wf, "verify", "failed", "Post-change verification failed. The finding remains open.") if wf else None
        if wf:
            _skip_pending(wf, "Verification failed. Roll back or correct the change.")
            wf.status = "failed"
            wf.error = "Post-change verification failed."
            wf.completed_at = now
        proposal.status = "verification_failed"
        finding.evidence = list(finding.evidence or []) + [{"type": "verification", "validation_run_id": validation_run.id, "passed": False, "captured_at": finished.isoformat()}]
        append_event(db, tenant_id=proposal.tenant_id, actor=actor, action="remediation.verification_failed", resource_type="finding", resource_id=finding.id, summary=f"Verification failed for proposal #{proposal.id}. Finding {finding.code} remains open.", metadata={"validation_run_id": validation_run.id, "workflow_id": wf.id if wf else None})
        db.flush()
        return outcome

    # Verified closure: the original condition is gone and regression checks pass.
    from .settings_service import rescore_finding

    finding.status = "resolved"
    finding.verified_at = now
    finding.resolved_at = now
    rescored = rescore_finding(db, finding, asset, validation_status="mitigated")
    finding.residual_risk = rescored["result"]["score"]
    outcome["residual_risk"] = finding.residual_risk
    outcome["residual_category"] = finding.risk_category
    finding.evidence = list(finding.evidence or []) + [
        {
            "type": "verification",
            "validation_run_id": validation_run.id,
            "passed": True,
            "residual_risk": finding.residual_risk,
            "captured_at": finished.isoformat(),
        }
    ]
    proposal.status = "verified"
    proposal.verified_at = now
    pr = db.scalars(select(PullRequest).where(PullRequest.proposal_id == proposal.id)).first()
    if pr:
        pr.status = "closed_verified"
    if wf:
        _update_stage(wf, "verify", "succeeded", f"Verified in a disposable copy of the implemented workspace. Original condition absent; {len(regression.get('tests', []))} regression test(s) passed. Residual risk {finding.residual_risk}/100 ({finding.risk_category}).")
        _update_stage(wf, "evidence", "succeeded", f"Evidence recorded: validation run #{validation_run.id}, audit event, risk assessment and before/after score history. Finding {finding.code} closed.")
        wf.status = "completed"
        wf.current_stage = "closed"
        wf.completed_at = now
        wf.context = {**(wf.context or {}), "outcome": "verified_closed", "validation_run_id": validation_run.id, "residual_risk": finding.residual_risk}
    append_event(db, tenant_id=proposal.tenant_id, actor=actor, action="finding.verified_closed", resource_type="finding", resource_id=finding.id, summary=f"Verified closure of {finding.code} after proposal #{proposal.id}. Residual risk {finding.residual_risk}/100.", metadata={"validation_run_id": validation_run.id, "proposal_id": proposal.id, "workflow_id": wf.id if wf else None, "residual_risk": finding.residual_risk})
    sync_graph(db, proposal.tenant_id)
    record_snapshot(db, proposal.tenant_id)
    db.flush()
    return outcome


def rollback_proposal(db: Session, *, proposal: RemediationProposal, actor: User) -> WorkflowRun:
    if proposal.status not in {"implemented", "verification_failed"}:
        raise WorkflowError(f"Proposal #{proposal.id} is '{proposal.status}' and cannot be rolled back here. Verified closures require a new finding and change record.", 409)
    finding = db.get(Finding, proposal.finding_id) if proposal.finding_id else None
    asset = db.get(Asset, finding.asset_id) if finding else None
    workspace, _ = workspace_from_asset(asset) if asset else (None, None)
    rollback_edits = (proposal.sandbox_test or {}).get("rollback_edits", [])
    if finding is None or workspace is None or not rollback_edits:
        raise WorkflowError("Automated rollback is not available for this proposal. Use the documented rollback plan.", 409)
    try:
        applied = apply_edits(workspace, rollback_edits)
    except RemediationTemplateError as exc:
        raise WorkflowError(f"Rollback failed: {exc}", 409) from exc
    now = utcnow()
    prior = proposal.status
    proposal.status = "rolled_back"
    finding.status = "open"
    finding.implemented_at = None
    pr = db.scalars(select(PullRequest).where(PullRequest.proposal_id == proposal.id)).first()
    if pr:
        pr.status = "closed_rolled_back"
    wf = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == proposal.tenant_id, WorkflowRun.proposal_id == proposal.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    if wf:
        _update_stage(wf, "verify" if prior == "verification_failed" else "implement", "skipped", f"Rolled back by {actor.name}: {', '.join(applied['changed'])} restored.")
        _skip_pending(wf, "Change was rolled back.")
        wf.status = "rolled_back"
        wf.current_stage = "rolled_back"
        wf.completed_at = now
        wf.context = {**(wf.context or {}), "outcome": "rolled_back"}
    append_event(db, tenant_id=proposal.tenant_id, actor=actor, action="remediation.rolled_back", resource_type="finding", resource_id=finding.id, summary=f"Rolled back proposal #{proposal.id}; workspace files restored and finding reopened.", metadata={"proposal_id": proposal.id, "files": applied["changed"], "workflow_id": wf.id if wf else None})
    sync_graph(db, proposal.tenant_id)
    db.flush()
    if wf is None:
        raise WorkflowError("No workflow is linked to this proposal.", 409)
    return wf


def record_snapshot(db: Session, tenant_id: int, day: datetime | None = None) -> RiskSnapshot:
    stamp = (day or utcnow()).date().isoformat()
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(["open", "in_progress"]))).all())
    scores = [f.risk_score for f in findings if f.risk_score is not None]
    overall = round(sum(scores) / len(scores), 1) if scores else 0.0
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        if finding.risk_category in counts:
            counts[finding.risk_category] += 1
    snapshot = db.scalars(select(RiskSnapshot).where(RiskSnapshot.tenant_id == tenant_id, RiskSnapshot.snapshot_date == stamp)).first()
    if snapshot is None:
        snapshot = RiskSnapshot(tenant_id=tenant_id, snapshot_date=stamp, overall_score=overall, critical=counts["critical"], high=counts["high"], medium=counts["medium"], low=counts["low"])
        db.add(snapshot)
    else:
        snapshot.overall_score = overall
        snapshot.critical = counts["critical"]
        snapshot.high = counts["high"]
        snapshot.medium = counts["medium"]
        snapshot.low = counts["low"]
    db.flush()
    return snapshot
