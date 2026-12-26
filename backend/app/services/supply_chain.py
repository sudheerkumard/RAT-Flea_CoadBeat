"""Software supply chain assessment for the authorised workspace."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Finding, Tenant, utcnow
from ..serializers import iso
from .workspace import parse_requirements, resolve_workspace

LICENSES = {
    "requests": "Apache-2.0",
    "pyyaml": "MIT",
}
ALLOWED_LICENSES = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
DIRECT_COMPONENTS = {"requests", "pyyaml"}


def build_supply_chain(db: Session, tenant: Tenant) -> dict[str, Any]:
    workspace = resolve_workspace(f"{tenant.slug}/sample-app")
    pins = parse_requirements(workspace) if workspace else {}
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == tenant.id, Finding.status.in_(["open", "in_progress"])).order_by(Finding.risk_score.desc().nullslast())).all())
    now = utcnow()
    components: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    dependencies: list[str] = []
    for name, version in sorted(pins.items()):
        normalized = name.lower()
        purl = f"pkg:pypi/{normalized}@{version}"
        dependencies.append(purl)
        license_id = LICENSES.get(normalized)
        related = [f for f in findings if (f.component or "").lower() == normalized]
        components.append(
            {
                "name": name,
                "normalized_name": normalized,
                "version": version,
                "purl": purl,
                "direct": normalized in DIRECT_COMPONENTS,
                "relationship": "direct" if normalized in DIRECT_COMPONENTS else "transitive",
                "license": license_id,
                "license_status": "allowed" if license_id in ALLOWED_LICENSES else "review_required" if license_id else "unknown",
                "provenance": "declared_in_requirements_txt",
                "signature_verified": False,
                "attestation_present": False,
                "findings": [
                    {"id": f.id, "code": f.code, "title": f.title, "risk_score": f.risk_score, "risk_category": f.risk_category, "validation_status": f.validation_status, "status": f.status}
                    for f in related
                ],
            }
        )

    licenses_ok = all(c["license_status"] == "allowed" for c in components) if components else None
    checks = [
        {"id": "pinned_versions", "label": "All declared dependencies use exact version pins", "status": "pass" if components else "not_assessed", "detail": f"{len(components)} direct component(s) pinned with == in requirements.txt." if components else "No authorised workspace is linked."},
        {"id": "license_policy", "label": "Declared dependency licenses are on the allowlist", "status": ("pass" if licenses_ok else "fail") if licenses_ok is not None else "not_assessed", "detail": "Allowed: Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC." if components else "No components to evaluate."},
        {"id": "lockfile_hashes", "label": "Dependency hashes are pinned in a lockfile", "status": "not_assessed", "detail": "The workspace has requirements.txt only. No hash-pinned lockfile was found, so artifact integrity cannot be verified."},
        {"id": "package_provenance", "label": "SLSA or in-toto provenance attestation is present", "status": "not_assessed", "detail": "No attestation storage is configured for this workspace. No provenance claim is made."},
        {"id": "image_signatures", "label": "Container image signature is verified", "status": "not_assessed", "detail": "No container image verification connector is configured. The evidence is marked unknown, not passed."},
    ]

    blocking = []
    for f in findings:
        if (f.component or "").lower() not in pins:
            continue
        if f.risk_category in {"critical", "high"} and f.validation_status in {"confirmed", "likely_exploitable", "potentially_exploitable"}:
            blocking.append({"finding_id": f.id, "code": f.code, "reason": f"{f.code} is {f.risk_category} and validated as {f.validation_status.replace('_', ' ')}."})
    if not pins:
        decision = {"decision": "review", "reasons": ["No authorised SBOM evidence is available for this tenant."], "policy": "Block release when a declared dependency has an open confirmed critical or high risk."}
    elif blocking:
        decision = {"decision": "block", "reasons": [b["reason"] for b in blocking], "blocking_findings": blocking, "policy": "Block release when a declared dependency has an open confirmed critical or high risk."}
    else:
        untested = [f.code for f in findings if (f.component or "").lower() in pins and f.validation_status == "not_tested" and f.risk_category in {"critical", "high"}]
        decision = {"decision": "review" if untested else "pass", "reasons": ([f"{c} is high or critical but not yet validated." for c in untested] or ["No blocking dependency risk was found."]), "policy": "Block release when a declared dependency has an open confirmed critical or high risk."}

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": iso(now),
            "tools": [{"vendor": "RAT Flea Cyber", "name": "CoadBeat Supply Chain Agent", "version": "0.1.0"}],
            "component": {"type": "application", "name": "payments-service", "version": "0.1.0-demo", "bom-ref": "pkg:pypi/payments-service@0.1.0-demo"},
            "properties": [{"name": "coadbeat:tenant", "value": tenant.slug}, {"name": "coadbeat:source", "value": "authorised_local_workspace"}],
        },
        "components": [
            {
                "type": "library",
                "bom-ref": c["purl"],
                "name": c["name"],
                "version": c["version"],
                "purl": c["purl"],
                "licenses": [{"license": {"id": c["license"]}}] if c["license"] else [],
                "properties": [
                    {"name": "coadbeat:relationship", "value": c["relationship"]},
                    {"name": "coadbeat:provenance", "value": c["provenance"]},
                ],
            }
            for c in components
        ],
        "dependencies": [{"ref": "pkg:pypi/payments-service@0.1.0-demo", "dependsOn": dependencies}] if components else [],
    }

    return {
        "workspace": f"{tenant.slug}/sample-app" if workspace else None,
        "generated_at": iso(now),
        "components": components,
        "sbom": sbom,
        "checks": checks,
        "release_decision": decision,
        "summary": {
            "components": len(components),
            "direct": sum(1 for c in components if c["direct"]),
            "transitive": sum(1 for c in components if not c["direct"]),
            "vulnerable_components": sum(1 for c in components if c["findings"]),
            "checks_passed": sum(1 for c in checks if c["status"] == "pass"),
            "checks_failed": sum(1 for c in checks if c["status"] == "fail"),
            "checks_not_assessed": sum(1 for c in checks if c["status"] == "not_assessed"),
        },
        "standards": ["CycloneDX 1.5", "SPDX identifiers for licenses", "SARIF import for scanner findings"],
        "notice": "Unassessed supply-chain controls are reported as unknown. No provenance, signature or attestation claim is made without evidence.",
    }
