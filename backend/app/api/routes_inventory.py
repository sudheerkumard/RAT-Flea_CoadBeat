"""Assets, findings, contextual risk and validation endpoints."""
from __future__ import annotations

import math
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..audit import append_event
from ..database import get_db
from ..models import Approval, Asset, Control, ExceptionRecord, Finding, RemediationProposal, RiskAssessment, RiskPolicy, User, ValidationRun, WorkflowRun, utcnow
from ..risk_engine import DIMENSION_LABELS
from ..schemas import AssetCreate, AssetUpdate, FindingCreate, FindingUpdate
from ..serializers import asset_out, finding_out, out
from ..services.graph import sync_graph
from ..services.settings_service import ensure_risk_policy, rescore_finding
from ..services.workspace import validate_finding
from ..services.workflow import record_snapshot
from .deps import get_current_user, owned_or_404, require_perm

router = APIRouter(prefix="/api/v1", tags=["inventory"])


def paginate(items: list[Any], page: int, page_size: int) -> tuple[list[Any], dict[str, int]]:
    total = len(items)
    pages = max(1, math.ceil(total / page_size))
    start = (page - 1) * page_size
    return items[start : start + page_size], {"page": page, "page_size": page_size, "total": total, "pages": pages}


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------


@router.get("/assets")
def list_assets(
    q: str | None = None,
    asset_type: str | None = None,
    environment: str | None = None,
    cloud_provider: str | None = None,
    criticality: int | None = Query(default=None, ge=1, le=5),
    exposed: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assets = list(db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id).order_by(Asset.criticality.desc().nullslast(), Asset.name)).all())
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id)).all())
    counts: dict[int, dict[str, Any]] = {}
    for f in findings:
        bucket = counts.setdefault(f.asset_id, {"findings": 0, "open": 0, "max_risk": None, "risk_category": None})
        bucket["findings"] += 1
        if f.status in {"open", "in_progress"}:
            bucket["open"] += 1
            if f.risk_score is not None and (bucket["max_risk"] is None or f.risk_score > bucket["max_risk"]):
                bucket["max_risk"] = f.risk_score
                bucket["risk_category"] = f.risk_category
    facets = {
        "types": sorted({a.asset_type for a in assets}),
        "environments": sorted({a.environment for a in assets}),
        "clouds": sorted({a.cloud_provider for a in assets}),
    }
    filtered = assets
    if q:
        needle = q.strip().lower()
        filtered = [a for a in filtered if needle in " ".join(filter(None, [a.name, a.owner, a.business_process, a.cloud_provider, a.region, a.asset_type])).lower()]
    if asset_type:
        filtered = [a for a in filtered if a.asset_type == asset_type]
    if environment:
        filtered = [a for a in filtered if a.environment == environment]
    if cloud_provider:
        filtered = [a for a in filtered if a.cloud_provider == cloud_provider]
    if criticality is not None:
        filtered = [a for a in filtered if a.criticality == criticality]
    if exposed is not None:
        filtered = [a for a in filtered if bool(a.internet_exposed) is exposed]
    page_items, pagination = paginate(filtered, page, page_size)
    return {
        "items": [asset_out(a, finding_counts=counts.get(a.id, {"findings": 0, "open": 0, "max_risk": None, "risk_category": None}), security_checks=(a.metadata_json or {}).get("security_checks", [])) for a in page_items],
        "pagination": pagination,
        "facets": facets,
    }


@router.post("/assets", status_code=201)
def create_asset(payload: AssetCreate, user: User = Depends(require_perm("asset:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    existing = db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id, Asset.name == payload.name)).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"An asset named '{payload.name}' already exists in this tenant.")
    asset = Asset(
        tenant_id=user.tenant_id,
        name=payload.name.strip(),
        asset_type=payload.asset_type,
        environment=payload.environment,
        cloud_provider=payload.cloud_provider,
        region=payload.region,
        owner=payload.owner,
        owner_email=payload.owner_email,
        criticality=payload.criticality,
        internet_exposed=payload.internet_exposed,
        data_classification=payload.data_classification,
        business_process=payload.business_process,
        regulatory_scope=payload.regulatory_scope,
        metadata_json=payload.metadata,
        source="manual",
        confidence=1.0,
    )
    db.add(asset)
    db.flush()
    sync_graph(db, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="asset.created", resource_type="asset", resource_id=asset.id, summary=f"Asset '{asset.name}' added to the inventory.", metadata={"asset_type": asset.asset_type, "cloud_provider": asset.cloud_provider})
    db.commit()
    return asset_out(asset)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    asset = owned_or_404(db, Asset, asset_id, user, "Asset")
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id, Finding.asset_id == asset.id).order_by(Finding.risk_score.desc().nullslast())).all())
    controls = list(db.scalars(select(Control).where(Control.tenant_id == user.tenant_id, or_(Control.asset_id == asset.id, Control.asset_id.is_(None))).order_by(Control.effectiveness.desc())).all())
    return {
        "asset": asset_out(asset, security_checks=(asset.metadata_json or {}).get("security_checks", [])),
        "findings": [out(f) for f in findings],
        "controls": [out(c) for c in controls],
    }


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: int, payload: AssetUpdate, user: User = Depends(require_perm("asset:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    asset = owned_or_404(db, Asset, asset_id, user, "Asset")
    data = payload.model_dump(exclude_unset=True)
    if "data_classification" in data and data["data_classification"] is not None:
        classification = str(data["data_classification"]).lower()
        if classification not in {"restricted", "confidential", "internal", "public"}:
            raise HTTPException(status_code=422, detail="data_classification must be restricted, confidential, internal or public.")
        data["data_classification"] = classification
    changed = {}
    for key, value in data.items():
        old = getattr(asset, key)
        if old != value:
            changed[key] = {"from": old, "to": value}
            setattr(asset, key, value)
    if not changed:
        return asset_out(asset)
    for finding in db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id, Finding.asset_id == asset.id, Finding.status.in_(["open", "in_progress"]))).all():
        rescore_finding(db, finding, asset)
    sync_graph(db, user.tenant_id)
    record_snapshot(db, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="asset.updated", resource_type="asset", resource_id=asset.id, summary=f"Asset '{asset.name}' context updated; open findings rescored.", metadata={"changes": changed})
    db.commit()
    return asset_out(asset)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def _finding_summary(findings: list[Finding]) -> dict[str, Any]:
    open_items = [f for f in findings if f.status in {"open", "in_progress"}]
    return {
        "total": len(findings),
        "open": len(open_items),
        "critical": sum(1 for f in findings if f.status in {"open", "in_progress"} and f.risk_category == "critical"),
        "high": sum(1 for f in findings if f.status in {"open", "in_progress"} and f.risk_category == "high"),
        "medium": sum(1 for f in findings if f.status in {"open", "in_progress"} and f.risk_category == "medium"),
        "low": sum(1 for f in findings if f.status in {"open", "in_progress"} and f.risk_category == "low"),
        "resolved": sum(1 for f in findings if f.status == "resolved"),
        "false_positive": sum(1 for f in findings if f.status == "false_positive"),
        "accepted": sum(1 for f in findings if f.status == "accepted"),
        "awaiting_validation": sum(1 for f in open_items if f.validation_status == "not_tested"),
        "confirmed": sum(1 for f in open_items if f.validation_status == "confirmed"),
    }


@router.get("/findings")
def list_findings(
    q: str | None = None,
    status: str | None = None,
    validation_status: str | None = None,
    risk_category: str | None = None,
    category: str | None = None,
    source: str | None = None,
    asset_id: int | None = None,
    cloud: str | None = None,
    severity: str | None = None,
    min_score: float | None = Query(default=None, ge=0, le=100),
    max_score: float | None = Query(default=None, ge=0, le=100),
    sort: str = Query(default="risk"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id)).all())
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id)).all()}
    summary = _finding_summary(findings)
    filtered = findings
    if q:
        needle = q.strip().lower()
        filtered = [f for f in filtered if needle in " ".join(filter(None, [f.code, f.title, f.description, f.component, f.cve, f.cwe, f.source, f.owner, assets.get(f.asset_id).name if assets.get(f.asset_id) else ""])).lower()]
    if status:
        statuses = set(status.split(","))
        filtered = [f for f in filtered if f.status in statuses]
    if validation_status:
        filtered = [f for f in filtered if f.validation_status == validation_status]
    if risk_category:
        filtered = [f for f in filtered if f.risk_category == risk_category]
    if category:
        filtered = [f for f in filtered if f.category == category]
    if source:
        filtered = [f for f in filtered if f.source == source]
    if severity:
        filtered = [f for f in filtered if f.original_severity == severity]
    if asset_id is not None:
        filtered = [f for f in filtered if f.asset_id == asset_id]
    if cloud:
        filtered = [f for f in filtered if assets.get(f.asset_id) and assets[f.asset_id].cloud_provider == cloud]
    if min_score is not None:
        filtered = [f for f in filtered if f.risk_score is not None and f.risk_score >= min_score]
    if max_score is not None:
        filtered = [f for f in filtered if f.risk_score is not None and f.risk_score <= max_score]
    if sort == "newest":
        filtered.sort(key=lambda f: f.created_at, reverse=True)
    elif sort == "cvss":
        filtered.sort(key=lambda f: (f.cvss if f.cvss is not None else -1), reverse=True)
    elif sort == "score_asc":
        filtered.sort(key=lambda f: (f.risk_score if f.risk_score is not None else 101))
    else:
        filtered.sort(key=lambda f: (f.risk_score if f.risk_score is not None else -1), reverse=True)
    page_items, pagination = paginate(filtered, page, page_size)
    return {
        "items": [finding_out(f, assets.get(f.asset_id)) for f in page_items],
        "pagination": pagination,
        "summary": summary,
        "facets": {
            "categories": sorted({f.category for f in findings}),
            "sources": sorted({f.source for f in findings}),
            "statuses": sorted({f.status for f in findings}),
            "validations": sorted({f.validation_status for f in findings}),
        },
    }


@router.post("/findings", status_code=201)
def create_finding(payload: FindingCreate, user: User = Depends(require_perm("finding:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    asset = owned_or_404(db, Asset, payload.asset_id, user, "Asset")
    tenant_findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id)).all())
    existing_codes = {f.code for f in tenant_findings}
    code = payload.code.strip().upper() if payload.code else None
    if code and code in existing_codes:
        raise HTTPException(status_code=409, detail=f"Finding code '{code}' already exists in this tenant.")
    if not code:
        counter = 1101 + len(tenant_findings)
        while f"RF-{counter}" in existing_codes:
            counter += 1
        code = f"RF-{counter}"
    details = dict(payload.details or {})
    if payload.remediation_key:
        details["remediation_key"] = payload.remediation_key
    details["ingest"] = {"source": payload.source, "source_ref": payload.source_ref, "ingested_by": user.name}
    now = utcnow()
    finding = Finding(
        tenant_id=user.tenant_id,
        code=code,
        title=payload.title.strip(),
        description=payload.description,
        category=payload.category,
        source=payload.source,
        source_ref=payload.source_ref,
        asset_id=asset.id,
        cve=payload.cve,
        cwe=payload.cwe,
        cvss=payload.cvss,
        epss=payload.epss,
        kev=payload.kev,
        component=payload.component,
        installed_version=payload.installed_version,
        fixed_version=payload.fixed_version,
        original_severity=payload.original_severity,
        owner=payload.owner or asset.owner,
        remediation_sla_days=payload.remediation_sla_days,
        details=details,
        evidence=[{"type": "ingest", "source": payload.source, "summary": f"Finding ingested through the API by {user.name}.", "captured_at": now.isoformat()}],
        first_seen_at=now,
        created_at=now,
    )
    db.add(finding)
    db.flush()
    assessment = rescore_finding(db, finding, asset, validation_status="not_tested")
    sync_graph(db, user.tenant_id)
    record_snapshot(db, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="finding.ingested", resource_type="finding", resource_id=finding.id, summary=f"{finding.code} ingested for {asset.name}. Initial contextual risk {finding.risk_score}/100 ({finding.risk_category}).", metadata={"asset_id": asset.id, "source": payload.source, "assessment_id": assessment["assessment"].id})
    db.commit()
    return finding_out(finding, asset, risk=out(assessment["assessment"]))


@router.get("/findings/{finding_id}")
def get_finding(finding_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    finding = owned_or_404(db, Finding, finding_id, user, "Finding")
    asset = db.get(Asset, finding.asset_id)
    controls = list(db.scalars(select(Control).where(Control.tenant_id == user.tenant_id, or_(Control.asset_id == asset.id, Control.asset_id.is_(None))).order_by(Control.effectiveness.desc())).all())
    assessments = list(db.scalars(select(RiskAssessment).where(RiskAssessment.tenant_id == user.tenant_id, RiskAssessment.finding_id == finding.id).order_by(RiskAssessment.id.desc())).all())
    validations = list(db.scalars(select(ValidationRun).where(ValidationRun.tenant_id == user.tenant_id, ValidationRun.finding_id == finding.id).order_by(ValidationRun.id.desc())).all())
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == user.tenant_id, RemediationProposal.finding_id == finding.id).order_by(RemediationProposal.id.desc())).all())
    approvals = []
    for proposal in proposals:
        approvals.extend(db.scalars(select(Approval).where(Approval.tenant_id == user.tenant_id, Approval.proposal_id == proposal.id).order_by(Approval.id.desc())).all())
    workflow = db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == user.tenant_id, WorkflowRun.finding_id == finding.id).order_by(WorkflowRun.id.desc()).limit(1)).first()
    exceptions = list(db.scalars(select(ExceptionRecord).where(ExceptionRecord.tenant_id == user.tenant_id, ExceptionRecord.finding_id == finding.id).order_by(ExceptionRecord.id.desc())).all())
    policy = ensure_risk_policy(db, user.tenant_id)
    return {
        "finding": finding_out(finding, asset),
        "asset": asset_out(asset, security_checks=(asset.metadata_json or {}).get("security_checks", [])) if asset else None,
        "controls": [out(c) for c in controls],
        "risk": {"latest": out(assessments[0]) if assessments else None, "history": [out(a) for a in assessments]},
        "validations": [out(v) for v in validations],
        "proposal": out(proposals[0]) if proposals else None,
        "proposals": [out(p) for p in proposals],
        "approvals": [out(a) for a in approvals],
        "workflow": out(workflow) if workflow else None,
        "exceptions": [out(e) for e in exceptions],
        "risk_policy": out(policy),
    }


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: int, payload: FindingUpdate, user: User = Depends(require_perm("finding:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    finding = owned_or_404(db, Finding, finding_id, user, "Finding")
    data = payload.model_dump(exclude_unset=True)
    changed = {}
    for key, value in data.items():
        if value is not None and getattr(finding, key) != value:
            changed[key] = {"from": getattr(finding, key), "to": value}
            setattr(finding, key, value)
    if changed:
        append_event(db, tenant_id=user.tenant_id, actor=user, action="finding.updated", resource_type="finding", resource_id=finding.id, summary=f"{finding.code} ownership or SLA updated.", metadata={"changes": changed})
        db.commit()
    return finding_out(finding, db.get(Asset, finding.asset_id))


@router.post("/findings/{finding_id}/validate")
def validate_now(finding_id: int, user: User = Depends(require_perm("validation:run")), db: Session = Depends(get_db)) -> dict[str, Any]:
    finding = owned_or_404(db, Finding, finding_id, user, "Finding")
    asset = owned_or_404(db, Asset, finding.asset_id, user, "Asset")
    if finding.status == "accepted":
        raise HTTPException(status_code=409, detail="The finding has an accepted risk exception. Revoke the exception before validating.")
    if finding.status == "resolved":
        raise HTTPException(status_code=409, detail="The finding is already verified closed. Create a new finding if the condition returns.")
    run = validate_finding(db, finding=finding, asset=asset, executed_by=user.name, context="validation")
    rescored = rescore_finding(db, finding, asset)
    latest = db.get(RiskAssessment, rescored["assessment"].id)
    sync_graph(db, user.tenant_id)
    record_snapshot(db, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="finding.validated", resource_type="finding", resource_id=finding.id, summary=f"{finding.code} validated as '{run.classification.replace('_', ' ')}'. Contextual risk {finding.risk_score}/100 ({finding.risk_category}).", metadata={"validation_run_id": run.id, "classification": run.classification})
    db.commit()
    return {"validation": out(run), "finding": finding_out(finding, asset), "risk": out(latest) if latest else None}


# ---------------------------------------------------------------------------
# Risk and validation center
# ---------------------------------------------------------------------------


@router.get("/risk/policy")
def risk_policy(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    active = ensure_risk_policy(db, user.tenant_id)
    versions = list(db.scalars(select(RiskPolicy).where(RiskPolicy.tenant_id == user.tenant_id).order_by(RiskPolicy.version.desc())).all())
    return {
        "active": out(active),
        "versions": [out(v) for v in versions],
        "dimension_labels": DIMENSION_LABELS,
        "notes": [
            "Deterministic rules are the authoritative baseline. No LLM adjustment is applied.",
            "A missing dimension uses the conservative default and raises uncertainty. Missing data never means zero risk.",
            "A validated false positive is the only rule that sets the contextual score to zero.",
            "Severity, likelihood, confidence and business impact stay separate attributes.",
        ],
    }


@router.get("/validations")
def list_validations(
    classification: str | None = None,
    finding_id: int | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    runs = list(db.scalars(select(ValidationRun).where(ValidationRun.tenant_id == user.tenant_id).order_by(ValidationRun.id.desc())).all())
    findings = {f.id: f for f in db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id)).all()}
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id)).all()}
    filtered = runs
    if classification:
        filtered = [r for r in filtered if r.classification == classification]
    if finding_id is not None:
        filtered = [r for r in filtered if r.finding_id == finding_id]
    page_items, pagination = paginate(filtered, page, page_size)
    items = []
    for run in page_items:
        finding = findings.get(run.finding_id)
        asset = assets.get(finding.asset_id) if finding else None
        items.append(out(run, finding_code=finding.code if finding else None, finding_title=finding.title if finding else None, asset_name=asset.name if asset else None, risk_score=finding.risk_score if finding else None, risk_category=finding.risk_category if finding else None))
    counts: dict[str, int] = {}
    for run in runs:
        counts[run.classification] = counts.get(run.classification, 0) + 1
    return {
        "items": items,
        "pagination": pagination,
        "counts": counts,
        "classifications": ["confirmed", "likely_exploitable", "potentially_exploitable", "mitigated", "false_positive", "inconclusive", "not_tested"],
        "notice": "Active validation is limited to authorised workspaces. Payloads are never sent to production systems.",
    }
