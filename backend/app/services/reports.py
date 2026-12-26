"""Enterprise report generation from tenant records only.

Reports use a small typed section model that renders to JSON, HTML, PDF, CSV and
SARIF. PDF text is generated on the server with ReportLab. No section contains
hardcoded customer metrics.
"""
from __future__ import annotations

import csv
import html
import io
import json
import re
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    Approval,
    Asset,
    AuditEvent,
    ComplianceControl,
    Finding,
    PullRequest,
    RemediationProposal,
    Report,
    RiskAssessment,
    RiskSnapshot,
    Tenant,
    User,
    ValidationRun,
    WorkflowRun,
    utcnow,
)
from ..serializers import iso
from .dashboard import build_dashboard
from .graph import attack_paths
from .supply_chain import build_supply_chain

REPORT_TYPES = [
    "Executive Security Risk Report",
    "Technical Vulnerability Assessment",
    "Exploitability Validation Report",
    "Attack Path and Blast Radius Report",
    "Autonomous Remediation Report",
    "Before-and-After Security Assessment",
    "Cloud Security Assessment",
    "Software Supply Chain Assessment",
    "AI Security Assessment",
    "Compliance Evidence Report",
    "Release Security Decision Report",
]

FINDING_SECTION_TITLE = "Findings"


def _bullets(items: list[str]) -> dict[str, Any]:
    return {"type": "bullets", "title": "", "items": items}


def _finding_records(db: Session, tenant_id: int) -> list[dict[str, Any]]:
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.tenant_id == tenant_id)).all()}
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == tenant_id).order_by(Finding.risk_score.desc().nullslast(), Finding.id)).all())
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == tenant_id).order_by(RemediationProposal.id.desc())).all())
    validations = list(db.scalars(select(ValidationRun).where(ValidationRun.tenant_id == tenant_id).order_by(ValidationRun.id.desc())).all())
    records = []
    for f in findings:
        asset = assets.get(f.asset_id)
        prop = next((p for p in proposals if p.finding_id == f.id), None)
        verifications = [v for v in validations if v.finding_id == f.id and v.mode == "post_change_regression"]
        validation = next((v for v in validations if v.finding_id == f.id), None)
        if verifications:
            v = verifications[0]
            tests = (v.evidence or {}).get("tests", [])
            verification_text = f"{v.classification.replace('_', ' ')}; {len(tests)} regression test(s); condition_present={(v.evidence or {}).get('condition_present')}."
        else:
            verification_text = "No post-change verification recorded."
        compliance = list(asset.regulatory_scope or []) if asset else []
        for mapping in (f.details or {}).get("framework_mapping", []):
            if mapping not in compliance:
                compliance.append(mapping)
        business_impact = (
            f"Business process: {asset.business_process or 'not mapped'}; data classification: {asset.data_classification or 'unassigned'}; "
            f"internet exposed: {'yes' if asset.internet_exposed else 'no' if asset.internet_exposed is False else 'unknown'}; environment: {asset.environment if asset else 'unknown'}."
            if asset
            else "Affected asset is no longer in the inventory."
        )
        records.append(
            {
                "finding_id": f.code,
                "database_id": f.id,
                "title": f.title,
                "affected_asset": asset.name if asset else "Unknown asset",
                "affected_asset_type": asset.asset_type if asset else None,
                "cloud_provider": asset.cloud_provider if asset else None,
                "description": f.description,
                "business_impact": business_impact,
                "original_severity": f.original_severity,
                "contextual_risk_score": f.risk_score,
                "risk_category": f.risk_category,
                "risk_confidence": f.risk_confidence,
                "risk_uncertainty": f.risk_uncertainty,
                "validation_status": f.validation_status,
                "evidence": f.evidence or [],
                "root_cause": prop.root_cause if prop else "Not yet determined. Run validation and generate a remediation proposal.",
                "recommended_remediation": prop.proposed_change if prop else "No remediation plan generated yet.",
                "assigned_owner": f.owner,
                "remediation_sla_days": f.remediation_sla_days,
                "remediation_due_date": iso(f.created_at.replace(microsecond=0) + timedelta(days=f.remediation_sla_days)),
                "component": f.component,
                "verification_results": verification_text,
                "residual_risk": f.residual_risk if f.residual_risk is not None else "Pending verified closure",
                "compliance_mapping": compliance,
                "status": f.status,
                "cve": f.cve,
                "cwe": f.cwe,
                "cvss": f.cvss,
                "epss": f.epss,
                "kev": f.kev,
                "source": f.source,
                "first_seen_at": iso(f.first_seen_at),
                "created_at": iso(f.created_at),
                "validated_at": iso(f.validated_at),
                "verified_at": iso(f.verified_at),
                "_latest_validation": validation,
            }
        )
    return records


def _public(record: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if not k.startswith("_")}


def _findings_section(records: list[dict[str, Any]], title: str = FINDING_SECTION_TITLE) -> dict[str, Any]:
    return {"type": "findings", "title": title, "findings": [_public(r) for r in records]}


def _table(title: str, columns: list[str], rows: list[list[Any]]) -> dict[str, Any]:
    return {"type": "table", "title": title, "columns": columns, "rows": rows}


def _kv(title: str, rows: list[tuple[str, Any]]) -> dict[str, Any]:
    return {"type": "key_values", "title": title, "rows": rows}


def _text(title: str, text: str) -> dict[str, Any]:
    return {"type": "text", "title": title, "text": text}


def _md(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, (list, dict)):
        return json.dumps(value, default=str)
    return str(value)


def _csv_cell(value: Any) -> str:
    text = _md(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_report_content(db: Session, tenant: Tenant, user: User, report_type: str) -> dict[str, Any]:
    if report_type not in REPORT_TYPES:
        raise ValueError(f"Unknown report type '{report_type}'.")
    now = utcnow()
    dashboard = build_dashboard(db, tenant)
    metrics = dashboard["metrics"]
    records = _finding_records(db, tenant.id)
    sections: list[dict[str, Any]] = []
    summary = ""
    scope_note = f"Tenant: {tenant.name}. Data source: {'demonstration records (synthetic)' if tenant.is_demo else 'live tenant records'}. Generated: {iso(now)} by {user.name}."

    if report_type == "Executive Security Risk Report":
        summary = (
            f"Overall contextual security risk is {metrics['overall_risk'] if metrics['overall_risk'] is not None else 'not yet scored'} of 100 "
            f"({metrics['overall_category']}). There are {metrics['open_critical_high']} open critical or high risks, {metrics['confirmed_exploitable']} confirmed exploitable findings, "
            f"{metrics['verified_closures']} verified risk closures and {metrics['pending_approvals']} pending approvals."
        )
        sections.append(_kv("Executive posture", [
            ("Overall contextual risk", f"{metrics['overall_risk']} / 100 ({metrics['overall_category']})" if metrics["overall_risk"] is not None else "Not scored"),
            ("Discovered assets", metrics["assets_total"]),
            ("Internet-exposed assets", metrics["assets_internet_exposed"]),
            ("Open critical and high risks", metrics["open_critical_high"]),
            ("Confirmed exploitable findings", metrics["confirmed_exploitable"]),
            ("Findings awaiting validation", metrics["awaiting_validation"]),
            ("False positives identified", metrics["false_positives"]),
            ("Verified risk closures", metrics["verified_closures"]),
            ("Pending approvals", metrics["pending_approvals"]),
            ("14-day risk reduction (points)", metrics["risk_reduction_points"]),
            ("Compliance control coverage", f"{dashboard['compliance']['coverage_percent']}% (partial controls count as half; not a certification)"),
            ("AI execution cost", f"${metrics['ai_cost_usd']:.4f}"),
        ]))
        sections.append(_findings_section([r for r in records if r["status"] in {"open", "in_progress"}][:6], "Top contextual risks"))
        sections.append(_table("Risk trend", ["Date", "Overall risk", "Critical", "High", "Medium", "Low"], [[t["date"], t["score"], t["critical"], t["high"], t["medium"], t["low"]] for t in dashboard["risk_trend"]]))
        sections.append(_table("Cloud and platform posture", ["Provider", "Assets", "Checks", "Passed", "Failed", "Pass rate"], [[c["provider"], c["assets"], c["checks"], c["pass"], c["fail"], f"{c['pass_rate']}%"] for c in dashboard["cloud_posture"]]))
        sections.append(_kv("Method and limits", [
            ("Risk model", "Deterministic contextual model, policy v1. AI does not change scores without evidence."),
            ("Data handling", "All calculations use stored tenant records. Demonstration data is synthetic."),
            ("Certification", "This report is not an audit opinion or a certification."),
        ]))

    elif report_type == "Technical Vulnerability Assessment":
        summary = f"Detailed assessment of {len(records)} tenant findings across {len({r['affected_asset'] for r in records})} affected assets."
        sections.append(_kv("Scope", [("Findings assessed", len(records)), ("Open findings", sum(1 for r in records if r["status"] in {"open", "in_progress"})), ("Sources", ", ".join(sorted({r["source"] for r in records})) or "None"), ("Tenant", tenant.name)]))
        sections.append(_findings_section(records, "All findings"))
        controls = list(db.scalars(select(ComplianceControl).where(ComplianceControl.tenant_id == tenant.id)).all())
        sections.append(_table("Mapped controls consideration", ["Framework", "Control", "Title", "Status"], [[c.framework, c.control_id, c.title, c.status] for c in controls[:20]]))

    elif report_type == "Exploitability Validation Report":
        validations = list(db.scalars(select(ValidationRun).where(ValidationRun.tenant_id == tenant.id).order_by(ValidationRun.id.desc())).all())
        asset_map = {a.id: a for a in db.scalars(select(Asset).where(Asset.tenant_id == tenant.id)).all()}
        finding_map = {f.id: f for f in db.scalars(select(Finding).where(Finding.tenant_id == tenant.id)).all()}
        counts = Counter(v.classification for v in validations)
        summary = f"{len(validations)} validation runs recorded. Classification counts: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in sorted(counts.items())) + "."
        sections.append(_kv("Validation summary", [("Runs recorded", len(validations)), ("Confirmed", counts.get("confirmed", 0)), ("False positives", counts.get("false_positive", 0)), ("Mitigated", counts.get("mitigated", 0)), ("Not tested findings", sum(1 for f in finding_map.values() if f.validation_status == "not_tested"))]))
        rows = []
        for v in validations:
            f = finding_map.get(v.finding_id)
            a = asset_map.get(f.asset_id) if f else None
            rows.append([v.id, f.code if f else "—", f.title if f else "—", a.name if a else "—", v.classification.replace("_", " "), "; ".join(v.limitations or []), v.executed_by, iso(v.finished_at)])
        sections.append(_table("Validation runs and limitations", ["Run", "Finding", "Title", "Asset", "Classification", "Limitations", "Executed by", "Finished"], rows))
        validated = [r for r in records if r["validation_status"] != "not_tested"]
        sections.append(_findings_section(validated, "Validated findings and evidence"))
        sections.append(_text("Safety boundary", "Active validation was limited to authorised workspaces. The harness uses disposable local copies, synthetic data, no production credentials and deterministic checks. No destructive payload, persistence mechanism, credential theft or production exploitation was attempted."))

    elif report_type == "Attack Path and Blast Radius Report":
        paths = attack_paths(db, tenant.id)
        summary = f"{len(paths)} defensive attack paths were derived from observed exposure, network and permission edges."
        sections.append(_kv("Path summary", [("Paths", len(paths)), ("Internet-originated", sum(1 for p in paths if p["origin"] == "internet")), ("Identity-originated", sum(1 for p in paths if p["origin"] != "internet")), ("Highest contextual score", max((p["risk_score"] or 0 for p in paths), default=None))]))
        sections.append(_table("Attack paths", ["Path", "Finding", "Risk", "Origin", "Hops", "Blast radius assets", "Data classes", "Recommended remediation status"], [[" → ".join(s["label"] for s in p["steps"]), p["finding_code"], p["risk_score"], p["origin"], p["hop_count"], p["blast_radius"]["assets"], ", ".join(p["blast_radius"]["data_classes"]) or "—", p["remediation_status"].replace("_", " ")] for p in paths]))
        referenced = {p["finding_code"] for p in paths}
        sections.append(_findings_section([r for r in records if r["finding_id"] in referenced], "Findings on computed paths"))
        sections.append(_text("Interpretation", "Paths are defensive hypotheses built from observed edges. They are not proof of exploitation. Edge provenance and confidence are stored in the knowledge graph."))

    elif report_type == "Autonomous Remediation Report":
        proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == tenant.id).order_by(RemediationProposal.id.desc())).all())
        approvals = list(db.scalars(select(Approval).where(Approval.tenant_id == tenant.id).order_by(Approval.id.desc())).all())
        workflows = list(db.scalars(select(WorkflowRun).where(WorkflowRun.tenant_id == tenant.id).order_by(WorkflowRun.id.desc())).all())
        prs = list(db.scalars(select(PullRequest).where(PullRequest.tenant_id == tenant.id).order_by(PullRequest.id.desc())).all())
        summary = f"{len(proposals)} remediation proposals, {len(approvals)} approval decisions and {len(workflows)} workflow runs are recorded. Verified closures: {metrics['verified_closures']}."
        sections.append(_kv("Remediation summary", [("Proposals", len(proposals)), ("Pending approvals", sum(1 for a in approvals if a.status == "pending")), ("Approved", sum(1 for p in proposals if p.status == "approved")), ("Implemented", sum(1 for p in proposals if p.status in {"implemented", "verified", "verification_failed"})), ("Verified", sum(1 for p in proposals if p.status == "verified")), ("Local PR packages", len(prs)), ("Autonomy policy version", ensure_policy_version(db, tenant.id))]))
        sections.append(_table("Proposals", ["ID", "Finding", "Title", "Type", "Status", "Blast radius", "Created by", "Implemented", "Verified"], [[p.id, next((r["finding_id"] for r in records if r["database_id"] == p.finding_id), "—"), p.title, p.proposal_type, p.status.replace("_", " "), p.blast_radius, p.created_by, iso(p.implemented_at) or "—", iso(p.verified_at) or "—"] for p in proposals]))
        sections.append(_table("Approval decisions", ["Proposal", "Status", "Requested by", "Approver role", "Decided by", "Note", "Decided at"], [[a.proposal_id, a.status, a.requested_by, a.approver_role, a.decided_by or "—", a.decision_note or "—", iso(a.decided_at) or "—"] for a in approvals]))
        covered = {p.finding_id for p in proposals if p.finding_id is not None}
        sections.append(_findings_section([r for r in records if r["database_id"] in covered], "Findings with remediation proposals"))
        sections.append(_text("Control statement", "No code was merged automatically. No production resource was modified without approval. Verified closure requires post-change checks and regression tests; a patch or PR existing is not sufficient."))

    elif report_type == "Before-and-After Security Assessment":
        resolved = [r for r in records if r["status"] == "resolved" and r["verified_at"]]
        assessments = list(db.scalars(select(RiskAssessment).where(RiskAssessment.tenant_id == tenant.id).order_by(RiskAssessment.id.asc())).all())
        first_score: dict[int, float] = {}
        for a in assessments:
            first_score.setdefault(a.finding_id, a.score)
        rows = []
        for r in resolved:
            rows.append([r["finding_id"], r["title"], r["original_severity"], first_score.get(r["database_id"], "—"), r["contextual_risk_score"], r["residual_risk"], r["risk_category"], r["verified_at"]])
        summary = f"{len(resolved)} findings have verified closure evidence. This report compares the initial deterministic assessment with the post-verification residual assessment."
        sections.append(_kv("Closure summary", [("Verified closures", len(resolved)), ("False positives", sum(1 for r in records if r["status"] == "false_positive")), ("Still open critical/high", metrics["open_critical_high"]), ("Open risk score", metrics["overall_risk"])]))
        sections.append(_table("Before-and-after comparison", ["Finding", "Title", "Original severity", "Initial score", "Post-change score", "Residual risk", "Residual category", "Verified at"], rows))
        sections.append(_findings_section(resolved, "Verified-closed findings with evidence"))
        sections.append(_text("Closure rule", "A finding is marked resolved only after an approved change is implemented and post-change verification confirms the original condition is absent with passing regression tests."))

    elif report_type == "Cloud Security Assessment":
        cloud_assets = [a for a in db.scalars(select(Asset).where(Asset.tenant_id == tenant.id).order_by(Asset.cloud_provider, Asset.name)).all() if (a.metadata_json or {}).get("security_checks")]
        failed = []
        for a in cloud_assets:
            for c in (a.metadata_json or {}).get("security_checks", []):
                if c.get("status") != "pass":
                    failed.append([a.cloud_provider, a.name, c.get("id", "—"), c.get("framework", "—"), c.get("title", "—"), c.get("status", "not_assessed"), c.get("evidence", "—")])
        summary = f"Configuration posture is based on imported read-only snapshots for {len(cloud_assets)} assets. No live cloud API was contacted."
        sections.append(_table("Provider posture", ["Provider", "Assets", "Checks", "Passed", "Failed", "Pass rate"], [[c["provider"], c["assets"], c["checks"], c["pass"], c["fail"], f"{c['pass_rate']}%"] for c in dashboard["cloud_posture"]]))
        sections.append(_table("Checks that did not pass", ["Provider", "Asset", "Check", "Framework", "Title", "Status", "Evidence"], failed))
        cloud_findings = [r for r in records if r["status"] in {"open", "in_progress", "resolved"} and any(k in r["description"].lower() + r["title"].lower() for k in ["bucket", "tls", "ssh", "role", "iam", "gcp", "aws", "azure", "s3", "policy"])]
        sections.append(_findings_section(cloud_findings, "Cloud and identity findings"))
        sections.append(_text("Connector boundary", "Cloud connectors are read-only by default. Approved remediation uses a separate, narrowly scoped identity and the approval-gated workflow."))

    elif report_type == "Software Supply Chain Assessment":
        sc = build_supply_chain(db, tenant)
        decision = sc["release_decision"]
        summary = f"SBOM contains {sc['summary']['components']} direct component(s). Release decision: {decision['decision'].upper()}."
        sections.append(_kv("SBOM and release decision", [("Workspace", sc["workspace"] or "Not linked"), ("Components", sc["summary"]["components"]), ("Vulnerable components", sc["summary"]["vulnerable_components"]), ("Checks passed", sc["summary"]["checks_passed"]), ("Checks failed", sc["summary"]["checks_failed"]), ("Checks not assessed", sc["summary"]["checks_not_assessed"]), ("Release decision", decision["decision"].upper()), ("Decision reasons", "; ".join(decision["reasons"]))]))
        sections.append(_table("Supply-chain checks", ["Check", "Status", "Detail"], [[c["label"], c["status"].replace("_", " "), c["detail"]] for c in sc["checks"]]))
        sections.append(_table("SBOM components", ["Component", "Version", "Relationship", "License", "License status", "Provenance", "Correlated findings"], [[c["name"], c["version"], c["relationship"], c["license"] or "unknown", c["license_status"], c["provenance"], ", ".join(f["code"] for f in c["findings"]) or "—"] for c in sc["components"]]))
        correlated = {f["code"] for c in sc["components"] for f in c["findings"]}
        sections.append(_findings_section([r for r in records if r["finding_id"] in correlated], "Correlated dependency findings"))
        sections.append(_text("Evidence limits", "Unassessed controls are unknown, not passed. No provenance attestation, package signature or image signature claim is made without supporting evidence."))

    elif report_type == "AI Security Assessment":
        from ..api.routes_intel import _build_ai_security

        ai = _build_ai_security(db, user)
        summary = f"{ai['summary']['ai_assets']} AI assets are inventoried: {ai['summary']['checks_passed']} governance checks passed, {ai['summary']['checks_failed']} failed and {ai['summary']['checks_not_assessed']} are not assessed."
        sections.append(_kv("AI inventory", [("AI applications", ai["inventory"]["ai_applications"]), ("AI agents", ai["inventory"]["ai_agents"]), ("MCP servers", ", ".join(ai["inventory"]["mcp_servers"]) or "none"), ("Tools", ", ".join(ai["inventory"]["tools"]) or "none"), ("Vector stores", ", ".join(ai["inventory"]["vector_stores"]) or "none"), ("Model providers", ", ".join(ai["inventory"]["providers"]) or "none"), ("Open AI findings", ai["summary"]["open_ai_findings"])]))
        ai_rows = []
        for item in ai["assets"]:
            for check in item["checks"]:
                ai_rows.append([item["asset"]["name"], check["label"], check["status"].replace("_", " "), check["detail"], check["framework"]])
        sections.append(_table("AI governance checks", ["Asset", "Check", "Status", "Detail", "Framework"], ai_rows))
        sections.append(_findings_section([r for r in records if r["finding_id"] in {f["code"] for f in ai["findings"]}], "AI security findings"))
        sections.append(_text("Governance notice", ai["governance_notice"]))

    elif report_type == "Compliance Evidence Report":
        from ..audit import verify_chain
        from ..api.routes_governance import _compliance_payload

        comp = _compliance_payload(db, user)
        chain = verify_chain(db, tenant.id)
        summary = f"{comp['summary']['controls']} controls mapped across {comp['summary']['frameworks']} frameworks. Weighted coverage is {comp['summary']['coverage_percent']}% (partial controls count as half)."
        sections.append(_kv("Coverage summary", [("Frameworks", comp["summary"]["frameworks"]), ("Controls", comp["summary"]["controls"]), ("Implemented", comp["summary"]["implemented"]), ("Partial", comp["summary"]["partial"]), ("Not implemented", comp["summary"]["not_implemented"]), ("Weighted coverage", f"{comp['summary']['coverage_percent']}%"), ("Audit chain valid", str(chain["valid"])), ("Audit events checked", chain["checked"])]))
        sections.append(_table("Controls and evidence", ["Framework", "Control", "Title", "Status", "Evidence", "Owner", "Last checked"], [[c["framework"], c["control_id"], c["title"], c["status"].replace("_", " "), "; ".join(e.get("evidence", str(e)) for e in c["evidence"]), c["owner"], c["last_checked_at"] or "—"] for c in comp["controls"]]))
        sections.append(_table("Framework coverage", ["Framework", "Controls", "Implemented", "Partial", "Not implemented", "Coverage"], [[f["framework"], f["total"], f["implemented"], f["partial"], f["not_implemented"], f"{f['coverage_percent']}%"] for f in comp["frameworks"]]))
        sections.append(_text("Certification disclaimer", comp["notice"] + " The audit chain is tamper-evident through SHA-256 hash linking, but no external attestation or auditor sign-off is included in this file."))

    elif report_type == "Release Security Decision Report":
        sc = build_supply_chain(db, tenant)
        decision = sc["release_decision"]
        summary = f"Release gate decision: {decision['decision'].upper()}. Policy: {decision['policy']}"
        sections.append(_kv("Gate decision", [("Decision", decision["decision"].upper()), ("Reasons", "; ".join(decision["reasons"])), ("Checks passed", sc["summary"]["checks_passed"]), ("Checks failed", sc["summary"]["checks_failed"]), ("Checks not assessed", sc["summary"]["checks_not_assessed"]), ("Open critical/high findings", metrics["open_critical_high"]), ("Open confirmed exploitable", metrics["confirmed_exploitable"])]))
        sections.append(_table("Release checks", ["Check", "Status", "Detail"], [[c["label"], c["status"].replace("_", " "), c["detail"]] for c in sc["checks"]]))
        pinned = {f"{c['name'].lower()}=={c['version']}" for c in sc["components"]}
        related = [r for r in records if r["component"] and f"{r['component'].lower()}=={_component_version(sc, r['component'])}" in pinned]
        sections.append(_findings_section(related, "Dependency findings affecting the release gate"))
        sections.append(_text("Gate rule", "A release is blocked when a declared dependency has an open confirmed critical or high risk. Unknown provenance, signature and attestation checks are reported as not assessed and never as passed."))

    content = {
        "report_type": report_type,
        "title": f"{report_type} · {tenant.name}",
        "tenant": {"name": tenant.name, "slug": tenant.slug, "is_demo": tenant.is_demo},
        "generated_at": iso(now),
        "generated_by": user.name,
        "data_source": "demo_records" if tenant.is_demo else "live_records",
        "summary": summary,
        "scope_note": scope_note,
        "sections": sections,
        "_findings": records,
    }
    return content


def ensure_policy_version(db: Session, tenant_id: int) -> int:
    from .settings_service import ensure_autonomy_policy

    return ensure_autonomy_policy(db, tenant_id).version


def _component_version(sc: dict[str, Any], component: str) -> str:
    for c in sc["components"]:
        if c["name"].lower() == component.lower():
            return c["version"]
    return ""


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------


def _public_content(content: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in content.items() if not k.startswith("_")}


def _render_json(content: dict[str, Any]) -> str:
    return json.dumps(_public_content(content), indent=2, default=str)


def _render_csv(content: dict[str, Any]) -> str:
    findings = content.get("_findings", [])
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    sections = content["sections"]
    finding_section = next((s for s in sections if s["type"] == "findings"), None)
    if finding_section:
        columns = ["finding_id", "title", "affected_asset", "description", "business_impact", "original_severity", "contextual_risk_score", "risk_category", "validation_status", "evidence", "root_cause", "recommended_remediation", "assigned_owner", "remediation_sla_days", "verification_results", "residual_risk", "compliance_mapping", "status", "cve", "cwe", "cvss", "epss", "kev"]
        writer.writerow(columns)
        for row in finding_section["findings"]:
            writer.writerow([_csv_cell(row.get(c)) for c in columns])
    else:
        table = max((s for s in sections if s["type"] == "table"), key=lambda s: len(s["rows"]), default=None)
        if table:
            writer.writerow(table["columns"])
            for row in table["rows"]:
                writer.writerow([_csv_cell(v) for v in row])
        else:
            writer.writerow(["field", "value"])
            for section in sections:
                if section["type"] == "key_values":
                    for k, v in section["rows"]:
                        writer.writerow([k, _csv_cell(v)])
    return buffer.getvalue()


def _render_sarif(content: dict[str, Any]) -> str:
    records = [r for r in content.get("_findings", []) if r["status"] != "false_positive"]
    rules: dict[str, dict[str, Any]] = {}
    results = []
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
    for r in records:
        rule_id = r["cve"] or r["cwe"] or f"COADBEAT-{r['finding_id']}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": r["title"][:120],
                "shortDescription": {"text": r["title"]},
                "fullDescription": {"text": r["description"] or r["title"]},
                "help": {"text": f"Contextual risk {r['contextual_risk_score']}/100. {r['recommended_remediation']}"},
                "properties": {"tags": [t for t in ["security", r["risk_category"] or "", r["original_severity"]] if t], "security-severity": str(r["contextual_risk_score"] if r["contextual_risk_score"] is not None else 0)},
            }
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level_map.get(r["original_severity"], "warning"),
            "message": {"text": f"{r['finding_id']}: {r['title']} (contextual risk {r['contextual_risk_score']}/100, validation: {r['validation_status'].replace('_', ' ')})."},
            "locations": [{"logicalLocations": [{"fullyQualifiedName": r["affected_asset"], "kind": "resource"}], "physicalLocation": {"artifactLocation": {"uri": f"asset/{r['affected_asset']}"}}}],
            "properties": {
                "findingId": r["finding_id"],
                "contextualRiskScore": r["contextual_risk_score"],
                "riskCategory": r["risk_category"],
                "originalSeverity": r["original_severity"],
                "validationStatus": r["validation_status"],
                "status": r["status"],
                "owner": r["assigned_owner"],
                "remediationSlaDays": r["remediation_sla_days"],
                "residualRisk": r["residual_risk"] if isinstance(r["residual_risk"], (int, float)) else None,
            },
        }
        if r["status"] == "resolved":
            result["suppressions"] = [{"kind": "external", "justification": f"Verified closure recorded at {r['verified_at']}; residual risk {r['residual_risk']}."}]
        results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "RAT Flea CoadBeat", "version": "0.1.0", "informationUri": "https://ratfleacyber.com", "rules": list(rules.values())}},
                "automationDetails": {"id": f"coadbeat/{content['tenant']['slug']}/{content['report_type'].lower().replace(' ', '-')}"},
                "properties": {"tenant": content["tenant"]["slug"], "dataSource": content["data_source"], "generatedAt": content["generated_at"], "generatedBy": content["generated_by"]},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _render_html(content: dict[str, Any]) -> str:
    esc = lambda v: html.escape(_md(v))  # noqa: E731
    parts: list[str] = []
    for section in content["sections"]:
        stype = section["type"]
        title = f"<h2>{esc(section['title'])}</h2>" if section.get("title") else ""
        if stype == "text":
            parts.append(f'<section>{title}<p>{esc(section["text"])}</p></section>')
        elif stype == "key_values":
            rows = "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k, v in section["rows"])
            parts.append(f'<section>{title}<table class="kv">{rows}</table></section>')
        elif stype == "bullets":
            items = "".join(f"<li>{esc(i)}</li>" for i in section["items"])
            parts.append(f'<section>{title}<ul>{items}</ul></section>')
        elif stype == "table":
            head = "".join(f"<th>{esc(c)}</th>" for c in section["columns"])
            body = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in row) + "</tr>" for row in section["rows"]) or f'<tr><td colspan="{len(section["columns"])}">No records.</td></tr>'
            parts.append(f'<section>{title}<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div></section>')
        elif stype == "findings":
            summary_rows = "".join(
                f'<tr><td class="mono">{esc(f["finding_id"])}</td><td>{esc(f["title"])}</td><td>{esc(f["affected_asset"])}</td><td><span class="pill sev-{esc(f["original_severity"])}">{esc(f["original_severity"])}</span></td><td><strong>{esc(f["contextual_risk_score"])}</strong> {esc(f["risk_category"])}</td><td>{esc(f["validation_status"].replace("_", " "))}</td><td>{esc(f["status"].replace("_", " "))}</td></tr>'
                for f in section["findings"]
            ) or '<tr><td colspan="7">No findings in this section.</td></tr>'
            parts.append(f'<section>{title}<div class="scroll"><table><thead><tr><th>Finding</th><th>Title</th><th>Affected asset</th><th>Original severity</th><th>Contextual risk</th><th>Validation</th><th>Status</th></tr></thead><tbody>{summary_rows}</tbody></table></div></section>')
            for f in section["findings"]:
                evidence = "".join(f"<li>{esc(e.get('summary', e.get('type', 'evidence')))} — {esc(e.get('source', ''))}</li>" for e in f["evidence"]) or "<li>No evidence records.</li>"
                parts.append(
                    f'<article class="finding"><div class="finding-head"><div><div class="eyebrow mono">{esc(f["finding_id"])}</div><h3>{esc(f["title"])}</h3></div><div class="score"><span>{esc(f["contextual_risk_score"])}</span><small>contextual risk</small></div></div>'
                    f'<dl><dt>Affected asset</dt><dd>{esc(f["affected_asset"])} ({esc(f["affected_asset_type"])}, {esc(f["cloud_provider"])})</dd>'
                    f'<dt>Technical description</dt><dd>{esc(f["description"])}</dd><dt>Business impact</dt><dd>{esc(f["business_impact"])}</dd>'
                    f'<dt>Original severity</dt><dd>{esc(f["original_severity"])} (CVSS {esc(f["cvss"])}, EPSS {esc(f["epss"])}, KEV {esc(f["kev"])})</dd>'
                    f'<dt>Contextual risk score</dt><dd>{esc(f["contextual_risk_score"])}/100 ({esc(f["risk_category"])}); confidence {esc(f["risk_confidence"])}%, uncertainty {esc(f["risk_uncertainty"])}%</dd>'
                    f'<dt>Validation status</dt><dd>{esc(f["validation_status"].replace("_", " "))}</dd><dt>Evidence</dt><dd><ul>{evidence}</ul></dd>'
                    f'<dt>Root cause</dt><dd>{esc(f["root_cause"])}</dd><dt>Recommended remediation</dt><dd>{esc(f["recommended_remediation"])}</dd>'
                    f'<dt>Assigned owner</dt><dd>{esc(f["assigned_owner"])} · SLA {esc(f["remediation_sla_days"])} days (due {esc(f["remediation_due_date"])})</dd>'
                    f'<dt>Verification results</dt><dd>{esc(f["verification_results"])}</dd><dt>Residual risk</dt><dd>{esc(f["residual_risk"])}</dd>'
                    f'<dt>Compliance mapping</dt><dd>{esc(", ".join(f["compliance_mapping"]) or "No framework mapping recorded.")}</dd></dl></article>'
                )
    generated = esc(content["generated_at"])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(content['title'])}</title>
<style>
:root {{ color-scheme: light; }} * {{ box-sizing: border-box; }}
body {{ margin: 0; background: #eef2f0; color: #10181f; font: 14px/1.55 "Segoe UI", Arial, sans-serif; }}
.page {{ max-width: 1080px; margin: 0 auto; padding: 36px 28px 64px; }}
header {{ background: #0c1217; color: #f2f7f3; border-radius: 18px; padding: 34px 36px; border-bottom: 4px solid #bdf34f; }}
.brand {{ font: 700 12px/1.2 Consolas, monospace; letter-spacing: .16em; text-transform: uppercase; color: #bdf34f; }}
h1 {{ font-size: 30px; line-height: 1.15; margin: 12px 0 10px; }} header p {{ color: #b8c7c2; margin: 4px 0; }}
.meta {{ font: 12px/1.5 Consolas, monospace; color: #93a6a0; margin-top: 16px; }}
.summary {{ margin: 24px 0 8px; padding: 22px 24px; background: #fff; border-left: 5px solid #55dde0; border-radius: 10px; font-size: 16px; }}
section {{ margin-top: 26px; }} h2 {{ font-size: 19px; margin: 0 0 12px; color: #0c1217; }}
table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 10px; overflow: hidden; font-size: 12.5px; }}
th {{ text-align: left; background: #142029; color: #e6f0eb; padding: 9px 10px; font-weight: 600; }} td {{ padding: 9px 10px; border-top: 1px solid #e2e8e5; vertical-align: top; }}
.kv th {{ width: 32%; background: #f6f9f7; color: #33454e; border-top: 1px solid #e2e8e5; }}
.scroll {{ overflow-x: auto; border: 1px solid #d9e2de; border-radius: 10px; }}
.mono {{ font-family: Consolas, monospace; font-size: 11.5px; }}
.pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; background: #e6ece9; }}
.sev-critical, .sev-high {{ background: #ffe1df; color: #9b1c1c; }} .sev-medium {{ background: #fff0d1; color: #8a5a00; }} .sev-low {{ background: #dff5e8; color: #1c6b3a; }}
.finding {{ margin-top: 18px; background: #fff; border: 1px solid #d9e2de; border-radius: 14px; padding: 22px 24px; page-break-inside: avoid; }}
.finding-head {{ display: flex; justify-content: space-between; gap: 24px; align-items: flex-start; border-bottom: 1px solid #e2e8e5; padding-bottom: 14px; margin-bottom: 12px; }}
.finding h3 {{ margin: 5px 0 0; font-size: 18px; }} .eyebrow {{ color: #56706a; font-weight: 700; letter-spacing: .06em; }}
.score {{ min-width: 88px; text-align: center; background: #0c1217; color: #bdf34f; border-radius: 10px; padding: 8px 10px; }} .score span {{ display: block; font-size: 24px; font-weight: 800; line-height: 1.1; }} .score small {{ font-size: 9px; text-transform: uppercase; letter-spacing: .08em; color: #a9b8b4; }}
dl {{ display: grid; grid-template-columns: 190px 1fr; gap: 8px 18px; margin: 0; }} dt {{ color: #58706a; font-weight: 600; font-size: 12px; }} dd {{ margin: 0; }} dd ul {{ margin: 0; padding-left: 18px; }}
footer {{ margin-top: 36px; color: #5f746e; font-size: 11.5px; border-top: 1px solid #cfdad5; padding-top: 14px; }}
@media print {{ body {{ background: #fff; }} .page {{ padding: 0; max-width: none; }} header {{ border-radius: 0; }} }}
@media (max-width: 720px) {{ dl {{ grid-template-columns: 1fr; }} .finding-head {{ flex-direction: column; }} }}
</style></head><body><div class="page">
<header><div class="brand">RAT Flea Cyber · CoadBeat</div><h1>{esc(content['title'])}</h1><p>{esc(content['scope_note'])}</p><div class="meta">Generated by {esc(content['generated_by'])} · {generated} · Source: {esc(content['data_source'])}</div></header>
<div class="summary"><strong>Summary.</strong> {esc(content['summary'])}</div>
{''.join(parts)}
<footer>RAT Flea CoadBeat · Discover. Reason. Validate. Remediate. Verify. · https://ratfleacyber.com<br>This report is generated from stored tenant records. Demonstration records are synthetic. Automated control mapping is not a certification or legal opinion.</footer>
</div></body></html>"""


def _render_pdf(content: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm, bottomMargin=14 * mm, title=content["title"], author=content["generated_by"], subject=content["report_type"])
    styles = getSampleStyleSheet()
    ink = colors.HexColor("#0C1217")
    acid = colors.HexColor("#7CB51C")
    muted = colors.HexColor("#58706A")
    line = colors.HexColor("#D9E2DE")
    styles.add(ParagraphStyle(name="CBTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=21, leading=25, textColor=ink, alignment=0, spaceAfter=4 * mm))
    styles.add(ParagraphStyle(name="CBKicker", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=acid, spaceAfter=2 * mm))
    styles.add(ParagraphStyle(name="CBMeta", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=11, textColor=muted))
    styles.add(ParagraphStyle(name="CBH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=ink, spaceBefore=5 * mm, spaceAfter=2.5 * mm))
    styles.add(ParagraphStyle(name="CBBody", parent=styles["BodyText"], fontName="Helvetica", fontSize=9, leading=13, textColor=ink))
    styles.add(ParagraphStyle(name="CBSmall", parent=styles["BodyText"], fontName="Helvetica", fontSize=7.2, leading=9.6, textColor=ink))
    styles.add(ParagraphStyle(name="CBSmallMuted", parent=styles["BodyText"], fontName="Helvetica", fontSize=7.2, leading=9.6, textColor=muted))
    styles.add(ParagraphStyle(name="CBCell", parent=styles["BodyText"], fontName="Helvetica", fontSize=7.2, leading=9.4, textColor=ink))
    styles.add(ParagraphStyle(name="CBCellBold", parent=styles["BodyText"], fontName="Helvetica-Bold", fontSize=7.2, leading=9.4, textColor=ink))
    esc = lambda v: html.escape(_md(v))  # noqa: E731

    def para(text: Any, style: str = "CBCell") -> Paragraph:
        return Paragraph(esc(text).replace("\n", "<br/>"), styles[style])

    def table(columns: list[str], rows: list[list[Any]], widths: list[float] | None = None) -> Table:
        data = [[para(c, "CBCellBold") for c in columns]] + [[para(v) for v in row] for row in rows]
        col_count = len(columns)
        available = doc.width
        if widths:
            total = sum(widths)
            col_widths = [available * w / total for w in widths]
        else:
            col_widths = [available / col_count] * col_count
        tbl = Table(data, colWidths=col_widths, repeatRows=1, hAlign="LEFT")
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), ink),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.35, line),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F8F6")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return tbl

    story: list[Any] = []
    story.append(Paragraph("RAT FLEA CYBER · COADBEAT", styles["CBKicker"]))
    story.append(Paragraph(esc(content["title"]), styles["CBTitle"]))
    story.append(Paragraph(esc(content["scope_note"]), styles["CBMeta"]))
    story.append(Spacer(1, 3 * mm))
    story.append(Paragraph(esc(content["summary"]), styles["CBBody"]))
    story.append(Spacer(1, 2 * mm))

    for section in content["sections"]:
        if section.get("title"):
            story.append(Paragraph(esc(section["title"]), styles["CBH2"]))
        stype = section["type"]
        if stype == "text":
            story.append(Paragraph(esc(section["text"]), styles["CBBody"]))
        elif stype == "bullets":
            for item in section["items"]:
                story.append(Paragraph("• " + esc(item), styles["CBBody"]))
        elif stype == "key_values":
            story.append(table(["Field", "Value"], section["rows"], [1, 2.6]))
        elif stype == "table":
            story.append(table(section["columns"], section["rows"] or [["No records."] + [""] * (len(section["columns"]) - 1)]))
        elif stype == "findings":
            if not section["findings"]:
                story.append(Paragraph("No findings in this section.", styles["CBSmallMuted"]))
                continue
            rows = [[f["finding_id"], f["title"], f["affected_asset"], f["original_severity"], f["contextual_risk_score"], (f["risk_category"] or ""), f["validation_status"].replace("_", " "), f["status"].replace("_", " ")] for f in section["findings"]]
            story.append(table(["Finding", "Title", "Affected asset", "Original severity", "Contextual risk", "Category", "Validation", "Status"], rows, [0.7, 2.4, 1.4, 0.8, 0.7, 0.75, 1.05, 0.8]))
            story.append(Spacer(1, 3 * mm))
            for f in section["findings"]:
                story.append(Paragraph(f"{esc(f['finding_id'])} · {esc(f['title'])}", styles["CBCellBold"]))
                evidence = "; ".join(e.get("summary", e.get("type", "evidence")) for e in f["evidence"]) or "No evidence records."
                detail_rows = [
                    ["Affected asset", f"{f['affected_asset']} ({f['affected_asset_type']}, {f['cloud_provider']})"],
                    ["Technical description", f["description"]],
                    ["Business impact", f["business_impact"]],
                    ["Original severity", f"{f['original_severity']} (CVSS {f['cvss']}, EPSS {f['epss']}, KEV {f['kev']})"],
                    ["Contextual risk score", f"{f['contextual_risk_score']}/100 ({f['risk_category']}); confidence {f['risk_confidence']}%, uncertainty {f['risk_uncertainty']}%"],
                    ["Validation status", f["validation_status"].replace("_", " ")],
                    ["Evidence", evidence],
                    ["Root cause", f["root_cause"]],
                    ["Recommended remediation", f["recommended_remediation"]],
                    ["Assigned owner", f"{f['assigned_owner']} · SLA {f['remediation_sla_days']} days (due {f['remediation_due_date']})"],
                    ["Verification results", f["verification_results"]],
                    ["Residual risk", f["residual_risk"]],
                    ["Compliance mapping", ", ".join(f["compliance_mapping"]) or "No framework mapping recorded."],
                ]
                detail = table(["Field", "Detail"], detail_rows, [1, 5.2])
                story.append(detail)
                story.append(Spacer(1, 3 * mm))

    story.append(Spacer(1, 3 * mm))
    story.append(Paragraph("RAT Flea CoadBeat · Discover. Reason. Validate. Remediate. Verify. · https://ratfleacyber.com", styles["CBSmallMuted"]))
    story.append(Paragraph("Generated from stored tenant records. Demonstration records are synthetic. Automated control mapping is not a certification or legal opinion.", styles["CBSmallMuted"]))

    def footer(canvas, doc_obj):  # type: ignore[no-untyped-def]
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(muted)
        canvas.drawString(14 * mm, 8 * mm, f"RAT Flea CoadBeat · {content['report_type']} · {content['tenant']['name']}")
        canvas.drawRightString(landscape(A4)[0] - 14 * mm, 8 * mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


def generate_report(db: Session, *, tenant: Tenant, user: User, report_type: str, fmt: str) -> Report:
    content = build_report_content(db, tenant, user, report_type)
    settings = get_settings()
    report = Report(tenant_id=tenant.id, report_type=report_type, title=f"{report_type} · {tenant.name}", format=fmt, status="ready", generated_by=user.name)
    if fmt == "pdf":
        pdf_bytes = _render_pdf(content)
        filename = f"coadbeat-{report_type.lower().replace(' ', '-')}-{utcnow().strftime('%Y%m%d-%H%M%S')}-{abs(hash(content['generated_at'])) % 100000}.pdf"
        key = f"{tenant.slug}/{filename}"
        from .storage import save_bytes

        report.file_path = save_bytes(key, pdf_bytes, "application/pdf")
    elif fmt == "html":
        report.content = _render_html(content)
    elif fmt == "csv":
        report.content = _render_csv(content)
    elif fmt == "sarif":
        report.content = _render_sarif(content)
    else:
        report.content = _render_json(content)
    db.add(report)
    db.flush()
    return report


def report_download(report: Report) -> tuple[bytes, str, str]:
    media = {"pdf": "application/pdf", "html": "text/html; charset=utf-8", "csv": "text/csv; charset=utf-8", "json": "application/json", "sarif": "application/sarif+json"}.get(report.format, "application/octet-stream")
    ext = report.format
    slug = re.sub(r"[^a-z0-9]+", "-", report.title.lower()).strip("-")[:80] or "coadbeat-report"
    filename = f"{slug}.{ext}"
    if report.format == "pdf":
        if not report.file_path:
            raise FileNotFoundError("The report artifact is missing from authorised storage.")
        from .storage import read_bytes

        try:
            data = read_bytes(report.file_path)
        except Exception as exc:
            raise FileNotFoundError("The report artifact is missing from authorised storage.") from exc
        return data, media, filename
    if report.content is None:
        raise FileNotFoundError("The report content is missing.")
    return report.content.encode("utf-8"), media, filename
