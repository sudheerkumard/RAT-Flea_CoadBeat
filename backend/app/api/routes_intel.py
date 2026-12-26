"""Knowledge graph, attack paths, cloud posture, AppSec, supply chain, threat modelling and AI security."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import append_event
from ..database import get_db
from ..models import Agent, AgentRun, Asset, Finding, ThreatModel, User, utcnow
from ..schemas import ThreatModelIn
from ..serializers import asset_out, finding_out, iso, out
from ..services.graph import attack_paths, get_graph, sync_graph
from ..services.supply_chain import ALLOWED_LICENSES, build_supply_chain
from ..services.threat_model import analyze_threat_model
from .deps import get_current_user, get_tenant, owned_or_404, require_perm
from .routes_inventory import paginate

router = APIRouter(prefix="/api/v1", tags=["intelligence"])

AI_ASSET_TYPES = {"ai_application", "ai_agent"}
HIGH_IMPACT_TOOLS = {"execute_sql", "send_email", "execute_command", "run_shell", "delete_data", "write_file", "transfer_funds"}


def _log_agent(db: Session, tenant_id: int, key: str, action: str, input_summary: str, output_summary: str, evidence: dict[str, Any] | None = None) -> None:
    agent = db.scalars(select(Agent).where(Agent.tenant_id == tenant_id, Agent.key == key)).first()
    if agent is None or not agent.enabled:
        return
    now = utcnow()
    db.add(AgentRun(tenant_id=tenant_id, agent_id=agent.id, action=action, status="succeeded", input_summary=input_summary[:400], output_summary=output_summary[:900], evidence=evidence or {}, tokens=0, cost_usd=0.0, duration_ms=8, created_at=now))
    agent.last_run_at = now


# ---------------------------------------------------------------------------
# Knowledge graph and attack paths
# ---------------------------------------------------------------------------


@router.get("/graph")
def graph(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    data = get_graph(db, user.tenant_id)
    data["legend"] = {
        "observed": "Directly recorded from an asset, finding, control or policy record.",
        "derived": "Computed by a documented deterministic mapping rule.",
        "inferred": "Suggested relationship that needs confirmation before it is treated as fact.",
    }
    data["notice"] = "Every edge carries its source system, origin, confidence and timestamp. Inferred edges are never presented as confirmed observations."
    return data


@router.post("/graph/rebuild")
def rebuild_graph(user: User = Depends(require_perm("asset:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    count = sync_graph(db, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="graph.rebuilt", resource_type="graph", resource_id="tenant_graph", summary=f"Knowledge graph rebuilt with {count} provenance-tagged edges.")
    db.commit()
    return {"edges": count, "graph": get_graph(db, user.tenant_id)}


@router.get("/attack-paths")
def get_attack_paths(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    paths = attack_paths(db, user.tenant_id)
    return {
        "items": paths,
        "summary": {
            "paths": len(paths),
            "internet_originated": sum(1 for p in paths if p["origin"] == "internet"),
            "identity_originated": sum(1 for p in paths if p["origin"] != "internet"),
            "highest_score": max((p["risk_score"] or 0 for p in paths), default=None),
        },
        "notice": "Paths are defensive hypotheses built from observed exposure, network and permission edges. They are not proof of exploitation.",
    }


# ---------------------------------------------------------------------------
# Multi-cloud posture
# ---------------------------------------------------------------------------


@router.get("/cloud")
def cloud_posture(provider: str | None = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    assets = list(db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id).order_by(Asset.cloud_provider, Asset.name)).all())
    open_findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id, Finding.status.in_(["open", "in_progress"]))).all())
    findings_by_asset: dict[int, list[Finding]] = defaultdict(list)
    for f in open_findings:
        findings_by_asset[f.asset_id].append(f)
    providers: dict[str, dict[str, Any]] = {}
    for asset in assets:
        checks = (asset.metadata_json or {}).get("security_checks", [])
        if not checks and asset.cloud_provider in {"github", "saas"}:
            continue
        key = asset.cloud_provider
        bucket = providers.setdefault(key, {"provider": key, "assets": [], "pass": 0, "fail": 0, "not_assessed": 0, "total_checks": 0})
        related = findings_by_asset.get(asset.id, [])
        for check in checks:
            status = check.get("status", "not_assessed")
            if status == "pass":
                bucket["pass"] += 1
            elif status == "fail":
                bucket["fail"] += 1
            else:
                bucket["not_assessed"] += 1
            bucket["total_checks"] += 1
        bucket["assets"].append(
            {
                "id": asset.id,
                "name": asset.name,
                "asset_type": asset.asset_type,
                "environment": asset.environment,
                "region": asset.region,
                "owner": asset.owner,
                "criticality": asset.criticality,
                "internet_exposed": asset.internet_exposed,
                "checks": checks,
                "open_findings": [{"id": f.id, "code": f.code, "title": f.title, "risk_score": f.risk_score, "risk_category": f.risk_category} for f in related],
            }
        )
    items = []
    for item in providers.values():
        item["pass_rate"] = round(100.0 * item["pass"] / item["total_checks"], 1) if item["total_checks"] else None
        items.append(item)
    items.sort(key=lambda x: x["provider"])
    if provider:
        items = [i for i in items if i["provider"] == provider]
    total_checks = sum(i["total_checks"] for i in items)
    total_pass = sum(i["pass"] for i in items)
    return {
        "providers": items,
        "summary": {
            "providers": len(items),
            "assets": sum(len(i["assets"]) for i in items),
            "total_checks": total_checks,
            "passed": total_pass,
            "failed": sum(i["fail"] for i in items),
            "not_assessed": sum(i["not_assessed"] for i in items),
            "pass_rate": round(100.0 * total_pass / total_checks, 1) if total_checks else None,
        },
        "live_connection": False,
        "notice": "Posture is calculated from imported read-only configuration snapshots. Cloud connectors default to read-only and no live cloud API was contacted for this view.",
    }


# ---------------------------------------------------------------------------
# Application security
# ---------------------------------------------------------------------------


@router.get("/appsec")
def appsec(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id).order_by(Finding.risk_score.desc().nullslast())).all())
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id)).all()}
    app_categories = {"sca", "sast", "dast", "secret"}
    app_findings = [f for f in findings if f.category in app_categories]
    open_app = [f for f in app_findings if f.status in {"open", "in_progress"}]
    repos = []
    for asset in assets.values():
        if asset.asset_type != "repository":
            continue
        linked = [f for f in app_findings if f.asset_id == asset.id]
        repos.append(
            {
                "id": asset.id,
                "name": asset.name,
                "owner": asset.owner,
                "environment": asset.environment,
                "default_branch": (asset.metadata_json or {}).get("default_branch"),
                "branch_protection": (asset.metadata_json or {}).get("branch_protection"),
                "signed_commits": (asset.metadata_json or {}).get("signed_commits"),
                "checks": (asset.metadata_json or {}).get("security_checks", []),
                "findings_total": len(linked),
                "open_findings": sum(1 for f in linked if f.status in {"open", "in_progress"}),
                "finding_codes": [f.code for f in linked],
            }
        )
    by_category: dict[str, dict[str, int]] = {}
    for f in app_findings:
        bucket = by_category.setdefault(f.category, {"total": 0, "open": 0, "validated": 0})
        bucket["total"] += 1
        if f.status in {"open", "in_progress"}:
            bucket["open"] += 1
        if f.validation_status != "not_tested":
            bucket["validated"] += 1
    return {
        "findings": [finding_out(f, assets.get(f.asset_id)) for f in app_findings],
        "repositories": repos,
        "by_category": [{"category": k, **v} for k, v in sorted(by_category.items())],
        "summary": {
            "total": len(app_findings),
            "open": len(open_app),
            "high_or_critical_open": sum(1 for f in open_app if f.risk_category in {"critical", "high"}),
            "validated": sum(1 for f in app_findings if f.validation_status != "not_tested"),
            "false_positives": sum(1 for f in app_findings if f.status == "false_positive"),
        },
        "scanners": ["RAT Flea DevSec (demo feed)", "RAT Flea PenTest", "Semgrep", "Trivy", "Gitleaks", "OWASP ZAP", "SonarQube"],
        "notice": "Findings come from imported scanner records. Scanner connectors other than the bundled demo feed are not configured.",
    }


# ---------------------------------------------------------------------------
# Supply chain
# ---------------------------------------------------------------------------


@router.get("/supply-chain")
def supply_chain(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    tenant = get_tenant(db, user)
    return build_supply_chain(db, tenant)


@router.get("/sbom")
def sbom(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    tenant = get_tenant(db, user)
    return build_supply_chain(db, tenant)["sbom"]


# ---------------------------------------------------------------------------
# Threat modelling
# ---------------------------------------------------------------------------


@router.get("/threat-models")
def list_threat_models(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    models = list(db.scalars(select(ThreatModel).where(ThreatModel.tenant_id == user.tenant_id).order_by(ThreatModel.id.desc())).all())
    items = []
    for model in models:
        data = out(model)
        data.update({"threat_count": len(model.threats), "requirement_count": len(model.requirements)}, )
        data.pop("input_text", None)
        data.pop("threats", None)
        data.pop("requirements", None)
        items.append(data)
    return {
        "items": items,
        "summary": {
            "models": len(models),
            "threats": sum(len(m.threats) for m in models),
            "requirements": sum(len(m.requirements) for m in models),
            "frameworks": ["STRIDE", "MITRE ATT&CK", "OWASP Top 10", "OWASP API Security Top 10", "OWASP Top 10 for LLM Applications"],
        },
    }


@router.post("/threat-models", status_code=201)
def create_threat_model(payload: ThreatModelIn, user: User = Depends(require_perm("threatmodel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    analysis = analyze_threat_model(payload.name.strip(), payload.input_text, payload.methodology)
    model = ThreatModel(tenant_id=user.tenant_id, name=payload.name.strip(), methodology=payload.methodology, input_text=payload.input_text, threats=analysis["threats"], requirements=analysis["requirements"], status="analyzed", created_by=user.name)
    db.add(model)
    db.flush()
    _log_agent(db, user.tenant_id, "threat_modeling", "analyze_architecture", f"{model.name}: {len(payload.input_text)} characters", f"Generated {len(model.threats)} threats and {len(model.requirements)} security requirements using deterministic STRIDE rules.", {"threat_model_id": model.id, "threats": len(model.threats)})
    append_event(db, tenant_id=user.tenant_id, actor=user, action="threat_model.created", resource_type="threat_model", resource_id=model.id, summary=f"Threat model '{model.name}' generated with {len(model.threats)} threats and {len(model.requirements)} requirements.", metadata={"methodology": model.methodology})
    db.commit()
    return out(model, threat_count=len(model.threats), requirement_count=len(model.requirements))


@router.get("/threat-models/{model_id}")
def get_threat_model(model_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    return out(owned_or_404(db, ThreatModel, model_id, user, "Threat model"))


# ---------------------------------------------------------------------------
# AI security and governance
# ---------------------------------------------------------------------------


def _ai_checks(asset: Asset) -> list[dict[str, Any]]:
    meta = asset.metadata_json or {}
    tools = [str(t) for t in meta.get("tools", [])]
    high = sorted({t for t in tools if t in HIGH_IMPACT_TOOLS or t.startswith(("write_", "delete_", "execute_"))})
    approval = bool(meta.get("human_approval_for_high_impact", False))
    existing = {c.get("id"): c for c in meta.get("security_checks", [])}
    checks = [
        {
            "id": "least_privilege_tools",
            "label": "Agent tools follow least privilege",
            "status": "fail" if high else "pass",
            "detail": f"High-impact tools exposed: {', '.join(high)}." if high else f"Tools observed: {', '.join(tools) or 'none'}. No high-impact tool is exposed.",
            "framework": "OWASP LLM06 Excessive Agency",
        },
        {
            "id": "human_oversight",
            "label": "High-impact agent actions require human approval",
            "status": "pass" if (not high or approval) else "fail",
            "detail": "Human approval is required for high-impact tools." if (not high or approval) else "Human approval flag is false while high-impact tools are exposed.",
            "framework": "NIST AI RMF MANAGE 2.2 / ISO 42001 A.6.2.4",
        },
        {
            "id": "prompt_injection_filter",
            "label": "Prompt and output filtering is enabled",
            "status": "pass" if existing.get("ai.3", {}).get("status") == "pass" else "not_assessed",
            "detail": existing.get("ai.3", {}).get("evidence", "No filtering evidence was imported."),
            "framework": "OWASP LLM01 Prompt Injection",
        },
        {
            "id": "retrieval_tenant_isolation",
            "label": "Retrieval is isolated per tenant",
            "status": "pass" if meta.get("retrieval_tenant_scoped") is True else "not_assessed",
            "detail": "Tenant-scoped retrieval is recorded." if meta.get("retrieval_tenant_scoped") is True else "No retrieval isolation evidence was imported. Treat as unknown, not passed.",
            "framework": "OWASP LLM02 Sensitive Information Disclosure",
        },
        {
            "id": "approved_model_provider",
            "label": "Model provider is on the approved list",
            "status": "pass" if meta.get("model_provider_approved") is True else "not_assessed",
            "detail": "Provider approval is recorded." if meta.get("model_provider_approved") is True else "No approved-provider registry is configured for this workspace.",
            "framework": "ISO 42001 A.6.2.4 / NIST AI RMF GOVERN 1.2",
        },
    ]
    return checks


def _build_ai_security(db: Session, user: User) -> dict[str, Any]:
    assets = list(db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id).order_by(Asset.criticality.desc().nullslast(), Asset.name)).all())
    ai_assets = [a for a in assets if a.asset_type in AI_ASSET_TYPES or (a.metadata_json or {}).get("mcp_servers") or (a.metadata_json or {}).get("vector_store")]
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == user.tenant_id, Finding.category == "ai").order_by(Finding.risk_score.desc().nullslast())).all())
    asset_map = {a.id: a for a in assets}
    status_counts = {"pass": 0, "fail": 0, "not_assessed": 0}
    items = []
    mcp_servers: set[str] = set()
    tool_refs: set[str] = set()
    vector_stores: set[str] = set()
    for asset in ai_assets:
        checks = _ai_checks(asset)
        for check in checks:
            status_counts[check["status"]] = status_counts.get(check["status"], 0) + 1
        meta = asset.metadata_json or {}
        mcp_servers.update(meta.get("mcp_servers", []) or [])
        tool_refs.update(meta.get("tools", []) or [])
        if meta.get("vector_store"):
            vector_stores.add(str(meta["vector_store"]))
        open_findings = [f for f in findings if f.asset_id == asset.id and f.status in {"open", "in_progress"}]
        items.append(
            {
                "asset": asset_out(asset),
                "checks": checks,
                "findings": [{"id": f.id, "code": f.code, "title": f.title, "risk_score": f.risk_score, "risk_category": f.risk_category, "status": f.status, "validation_status": f.validation_status} for f in findings if f.asset_id == asset.id],
                "open_findings": len(open_findings),
            }
        )
    return {
        "assets": items,
        "findings": [finding_out(f, asset_map.get(f.asset_id)) for f in findings],
        "inventory": {
            "ai_applications": sum(1 for a in ai_assets if a.asset_type == "ai_application"),
            "ai_agents": sum(1 for a in ai_assets if a.asset_type == "ai_agent"),
            "mcp_servers": sorted(mcp_servers),
            "tools": sorted(tool_refs),
            "vector_stores": sorted(vector_stores),
            "model_endpoints": sorted({str((a.metadata_json or {}).get("model")) for a in ai_assets if (a.metadata_json or {}).get("model")}),
            "providers": sorted({str((a.metadata_json or {}).get("model_provider")) for a in ai_assets if (a.metadata_json or {}).get("model_provider")}),
        },
        "summary": {
            "ai_assets": len(ai_assets),
            "checks_passed": status_counts["pass"],
            "checks_failed": status_counts["fail"],
            "checks_not_assessed": status_counts["not_assessed"],
            "open_ai_findings": sum(1 for f in findings if f.status in {"open", "in_progress"}),
            "high_or_critical_open": sum(1 for f in findings if f.status in {"open", "in_progress"} and f.risk_category in {"critical", "high"}),
        },
        "frameworks": [
            {"name": "NIST AI RMF", "coverage": "GOVERN, MAP, MEASURE and MANAGE functions mapped to AI asset records."},
            {"name": "ISO/IEC 42001", "coverage": "AI system verification and human oversight controls mapped to checks."},
            {"name": "OWASP Top 10 for LLM Applications", "coverage": "Prompt injection, sensitive information disclosure, supply chain, data poisoning and excessive agency mapped."},
        ],
        "governance_notice": "These are configuration observations mapped to framework guidance. They are not an audit opinion or certification.",
        "scanned_at": iso(utcnow()),
    }


@router.get("/ai-security")
def ai_security(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    return _build_ai_security(db, user)


@router.post("/ai-security/scan")
def ai_scan(user: User = Depends(require_perm("ai:scan")), db: Session = Depends(get_db)) -> dict[str, Any]:
    data = _build_ai_security(db, user)
    summary = data["summary"]
    _log_agent(db, user.tenant_id, "ai_governance", "scan_ai_assets", "AI inventory and tool configuration", f"Scanned {summary['ai_assets']} AI assets: {summary['checks_passed']} checks passed, {summary['checks_failed']} failed, {summary['checks_not_assessed']} not assessed.", {"summary": summary})
    append_event(db, tenant_id=user.tenant_id, actor=user, action="ai_governance.scanned", resource_type="ai_inventory", resource_id="tenant_ai", summary=f"AI governance scan completed: {summary['checks_failed']} failed checks and {summary['checks_not_assessed']} unassessed checks.", metadata=summary)
    db.commit()
    data["scan"] = {"ran_at": iso(utcnow()), "by": user.name, **summary}
    return data
