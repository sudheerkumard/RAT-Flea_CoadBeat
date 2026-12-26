"""Tenant policy defaults and helpers."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AutonomyPolicy, RiskPolicy
from ..permissions import AGENT_TOOL_PERMISSIONS
from ..risk_engine import DEFAULT_BANDS, DEFAULT_WEIGHTS, evaluate_risk

DEFAULT_ALLOWED_ACTIONS = [
    "apply_change",
    "execute_remediation",
    "sandbox_test",
    "create_pr_draft",
    "create_ticket",
    "contain_asset",
    "isolate_identity",
    "block_network",
]
DEFAULT_PROHIBITED_ACTIONS = [
    "merge_without_approval",
    "disable_audit_logging",
    "delete_evidence",
    "expand_own_permissions",
    "bypass_approval",
    "modify_autonomy_policy",
]


def ensure_autonomy_policy(db: Session, tenant_id: int) -> AutonomyPolicy:
    policy = db.scalars(select(AutonomyPolicy).where(AutonomyPolicy.tenant_id == tenant_id).order_by(AutonomyPolicy.id)).first()
    if policy is None:
        policy = AutonomyPolicy(
            tenant_id=tenant_id,
            mode="assist",
            authorized_assets=["*"],
            allowed_actions=list(DEFAULT_ALLOWED_ACTIONS),
            prohibited_actions=list(DEFAULT_PROHIBITED_ACTIONS),
            risk_threshold=55.0,
            approval_required=["apply_change", "contain_asset", "isolate_identity", "block_network"],
            execution_window={"days": ["mon", "tue", "wed", "thu", "fri"], "start": "06:00", "end": "20:00", "timezone": "UTC"},
            max_blast_radius=5,
            rollback_required=True,
            agent_permissions={k: list(v) for k, v in AGENT_TOOL_PERMISSIONS.items()},
            kill_switch=False,
            version=1,
            updated_by="system",
        )
        db.add(policy)
        db.flush()
    return policy


def ensure_risk_policy(db: Session, tenant_id: int) -> RiskPolicy:
    policy = db.scalars(select(RiskPolicy).where(RiskPolicy.tenant_id == tenant_id, RiskPolicy.active.is_(True)).order_by(RiskPolicy.version.desc())).first()
    if policy is None:
        policy = RiskPolicy(
            tenant_id=tenant_id,
            version=1,
            name="CoadBeat Contextual Risk Model",
            weights=dict(DEFAULT_WEIGHTS),
            category_bands={k: list(v) for k, v in DEFAULT_BANDS.items()},
            missing_default=50,
            active=True,
            created_by="system",
        )
        db.add(policy)
        db.flush()
    return policy


def rescore_finding(db: Session, finding, asset, *, validation_status: str | None = None) -> dict:
    """Recompute and persist the deterministic assessment for one finding."""
    from ..models import Control, RiskAssessment
    from sqlalchemy import or_

    risk_policy = ensure_risk_policy(db, finding.tenant_id)
    controls = list(
        db.scalars(
            select(Control).where(
                Control.tenant_id == finding.tenant_id,
                Control.status == "active",
                or_(Control.asset_id == asset.id, Control.asset_id.is_(None)),
            )
        ).all()
    )
    result = evaluate_risk(finding=finding, asset=asset, controls=controls, policy=risk_policy, validation_status=validation_status or finding.validation_status)
    finding.risk_score = result["score"]
    finding.risk_category = result["category"]
    finding.risk_confidence = result["confidence"]
    finding.risk_uncertainty = result["uncertainty"]
    assessment = RiskAssessment(
        tenant_id=finding.tenant_id,
        finding_id=finding.id,
        policy_version=result["policy_version"],
        score=result["score"],
        category=result["category"],
        confidence=result["confidence"],
        uncertainty=result["uncertainty"],
        dimensions=result["dimensions"],
        rationale=result["rationale"],
    )
    db.add(assessment)
    db.flush()
    return {"assessment": assessment, "result": result}
