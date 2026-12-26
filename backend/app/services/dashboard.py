"""Dashboard metrics. Every value is computed from tenant records."""
from __future__ import annotations

from collections import defaultdict
from statistics import mean
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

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
    RiskSnapshot,
    Tenant,
    WorkflowRun,
    utcnow,
)
from ..risk_engine import category_for
from ..serializers import iso
from .settings_service import ensure_autonomy_policy
from .workflow import ACTIVE_STATUSES


def _hours(later, earlier) -> float | None:
    if later is None or earlier is None:
        return None
    delta = (later - earlier).total_seconds() / 3600.0
    return delta if delta >= 0 else None


def _mean_hours(pairs: list[tuple[Any, Any]]) -> float | None:
    values = [v for v in (_hours(a, b) for a, b in pairs) if v is not None]
    return round(mean(values), 2) if values else None


def build_dashboard(db: Session, tenant: Tenant) -> dict[str, Any]:
    tid = tenant.id
    assets = list(db.scalars(select(Asset).where(Asset.tenant_id == tid)).all())
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == tid)).all())
    workflows = list(db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == tid)).all())
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == tid)).all())
    approvals = list(db.scalars(select(Approval).where(Approval.tenant_id == tid)).all())
    exceptions = list(db.scalars(select(ExceptionRecord).where(ExceptionRecord.tenant_id == tid)).all())
    agents = list(db.scalars(select(Agent).where(Agent.tenant_id == tid)).all())
    agent_runs = list(db.scalars(select(AgentRun).where(AgentRun.tenant_id == tid)).all())
    compliance = list(db.scalars(select(ComplianceControl).where(ComplianceControl.tenant_id == tid)).all())
    snapshots = list(db.scalars(select(RiskSnapshot).where(RiskSnapshot.tenant_id == tid).order_by(RiskSnapshot.snapshot_date.asc())).all())
    alerts = list(db.scalars(select(Alert).where(Alert.tenant_id == tid)).all())
    policy = ensure_autonomy_policy(db, tid)

    assets_by_id = {a.id: a for a in assets}
    open_findings = [f for f in findings if f.status in {"open", "in_progress"}]
    scored = [f for f in open_findings if f.risk_score is not None]
    overall = round(mean([f.risk_score for f in scored]), 1) if scored else None
    overall_category = category_for(overall) if overall is not None else "none"

    resolved = [f for f in findings if f.status == "resolved" and f.verified_at is not None]
    pending_proposal_approvals = [a for a in approvals if a.status == "pending"]
    pending_exception_approvals = [e for e in exceptions if e.status == "pending_approval"]

    metrics = {
        "overall_risk": overall,
        "overall_category": overall_category,
        "assets_total": len(assets),
        "assets_internet_exposed": sum(1 for a in assets if a.internet_exposed),
        "open_risks_total": len(open_findings),
        "open_critical_high": sum(1 for f in open_findings if f.risk_category in {"critical", "high"}),
        "open_critical": sum(1 for f in open_findings if f.risk_category == "critical"),
        "open_high": sum(1 for f in open_findings if f.risk_category == "high"),
        "open_medium": sum(1 for f in open_findings if f.risk_category == "medium"),
        "open_low": sum(1 for f in open_findings if f.risk_category == "low"),
        "open_informational": sum(1 for f in open_findings if f.risk_category not in {"critical", "high", "medium", "low"}),
        "confirmed_exploitable": sum(1 for f in open_findings if f.validation_status == "confirmed"),
        "awaiting_validation": sum(1 for f in open_findings if f.validation_status == "not_tested"),
        "false_positives": sum(1 for f in findings if f.status == "false_positive"),
        "active_workflows": sum(1 for w in workflows if w.status in ACTIVE_STATUSES),
        "remediation_proposals": len(proposals),
        "pending_approvals": len(pending_proposal_approvals) + len(pending_exception_approvals),
        "pending_proposal_approvals": len(pending_proposal_approvals),
        "pending_exception_approvals": len(pending_exception_approvals),
        "verified_closures": len(resolved),
        "mttd_hours": _mean_hours([(f.created_at, f.first_seen_at) for f in findings]),
        "mttv_hours": _mean_hours([(f.validated_at, f.created_at) for f in findings if f.validated_at is not None]),
        "mttr_hours": _mean_hours([(f.resolved_at, f.created_at) for f in resolved]),
        "mtt_verify_hours": _mean_hours([(f.verified_at, f.implemented_at) for f in resolved if f.verified_at is not None]),
        "ai_cost_usd": round(sum(r.cost_usd or 0.0 for r in agent_runs), 4),
        "ai_tokens": sum(r.tokens or 0 for r in agent_runs),
        "alerts_open": sum(1 for a in alerts if a.status not in {"closed", "contained"}),
    }

    # Risk reduction over the last 14 snapshots.
    trend = [
        {
            "date": s.snapshot_date,
            "score": s.overall_score,
            "critical": s.critical,
            "high": s.high,
            "medium": s.medium,
            "low": s.low,
        }
        for s in snapshots
    ]
    first_score = trend[0]["score"] if trend else overall
    latest_score = trend[-1]["score"] if trend else overall
    metrics["risk_reduction_points"] = round((first_score - latest_score), 1) if first_score is not None and latest_score is not None and len(trend) > 1 else 0.0

    # Cloud posture from observed configuration checks.
    cloud: dict[str, dict[str, Any]] = {}
    for asset in assets:
        checks = (asset.metadata_json or {}).get("security_checks", [])
        if not checks:
            continue
        bucket = cloud.setdefault(asset.cloud_provider, {"provider": asset.cloud_provider, "assets": 0, "pass": 0, "fail": 0, "checks": 0})
        bucket["assets"] += 1
        for check in checks:
            bucket["checks"] += 1
            if check.get("status") == "pass":
                bucket["pass"] += 1
            elif check.get("status") == "fail":
                bucket["fail"] += 1
    cloud_posture = []
    for item in sorted(cloud.values(), key=lambda x: x["provider"]):
        item["pass_rate"] = round(100.0 * item["pass"] / item["checks"], 1) if item["checks"] else None
        cloud_posture.append(item)

    # Compliance coverage. Partial controls count as half covered, never as full.
    by_framework: dict[str, list[ComplianceControl]] = defaultdict(list)
    for control in compliance:
        by_framework[control.framework].append(control)
    frameworks = []
    for name, rows in sorted(by_framework.items()):
        implemented = sum(1 for c in rows if c.status == "implemented")
        partial = sum(1 for c in rows if c.status == "partial")
        not_implemented = sum(1 for c in rows if c.status == "not_implemented")
        coverage = round(100.0 * (implemented + 0.5 * partial) / len(rows), 1) if rows else 0.0
        frameworks.append({"framework": name, "total": len(rows), "implemented": implemented, "partial": partial, "not_implemented": not_implemented, "coverage_percent": coverage})
    total_controls = len(compliance)
    covered = sum((1.0 if c.status == "implemented" else 0.5 if c.status == "partial" else 0.0) for c in compliance)
    compliance_summary = {
        "total_controls": total_controls,
        "implemented": sum(1 for c in compliance if c.status == "implemented"),
        "partial": sum(1 for c in compliance if c.status == "partial"),
        "not_implemented": sum(1 for c in compliance if c.status == "not_implemented"),
        "coverage_percent": round(100.0 * covered / total_controls, 1) if total_controls else 0.0,
        "frameworks": frameworks,
        "notice": "Automated mapping is evidence support, not a certification or legal opinion.",
    }

    succeeded = sum(1 for r in agent_runs if r.status == "succeeded")
    failed = sum(1 for r in agent_runs if r.status == "failed")
    durations = [r.duration_ms for r in agent_runs if r.duration_ms is not None]
    agent_health = {
        "agents_total": len(agents),
        "agents_enabled": sum(1 for a in agents if a.enabled),
        "kill_switch": policy.kill_switch,
        "runs_total": len(agent_runs),
        "runs_succeeded": succeeded,
        "runs_failed": failed,
        "success_rate": round(100.0 * succeeded / len(agent_runs), 1) if agent_runs else None,
        "avg_duration_ms": round(mean(durations), 1) if durations else None,
        "total_cost_usd": metrics["ai_cost_usd"],
        "last_run_at": iso(max((r.created_at for r in agent_runs), default=None)),
        "deterministic_mode": True,
    }

    top_risks = []
    for finding in sorted(scored, key=lambda f: -(f.risk_score or 0))[:6]:
        asset = assets_by_id.get(finding.asset_id)
        top_risks.append(
            {
                "id": finding.id,
                "code": finding.code,
                "title": finding.title,
                "risk_score": finding.risk_score,
                "risk_category": finding.risk_category,
                "validation_status": finding.validation_status,
                "original_severity": finding.original_severity,
                "asset_name": asset.name if asset else "Unknown asset",
                "asset_type": asset.asset_type if asset else None,
                "cve": finding.cve,
                "status": finding.status,
            }
        )

    workflow_feed = []
    for wf in sorted(workflows, key=lambda w: w.updated_at, reverse=True)[:6]:
        finding = next((f for f in findings if f.id == wf.finding_id), None)
        workflow_feed.append(
            {
                "id": wf.id,
                "status": wf.status,
                "current_stage": wf.current_stage,
                "workflow_type": wf.workflow_type,
                "finding_code": finding.code if finding else None,
                "finding_title": finding.title if finding else None,
                "initiated_by": wf.initiated_by,
                "updated_at": iso(wf.updated_at),
                "created_at": iso(wf.created_at),
            }
        )

    evidence_coverage = {
        "validated_findings": sum(1 for f in findings if f.validation_status not in {"not_tested"}),
        "findings_total": len(findings),
        "with_verified_closure": len(resolved),
        "open_high_without_validation": sum(1 for f in open_findings if f.risk_category in {"critical", "high"} and f.validation_status == "not_tested"),
    }

    return {
        "tenant": {"id": tenant.id, "name": tenant.name, "slug": tenant.slug, "is_demo": tenant.is_demo, "plan": tenant.plan},
        "generated_at": iso(utcnow()),
        "metrics": metrics,
        "risk_trend": trend,
        "cloud_posture": cloud_posture,
        "compliance": compliance_summary,
        "agent_health": agent_health,
        "top_risks": top_risks,
        "workflow_feed": workflow_feed,
        "evidence_coverage": evidence_coverage,
        "autonomy_mode": policy.mode,
        "data_source": "demo_records" if tenant.is_demo else "live_records",
    }
