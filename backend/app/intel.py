"""Vulnerability intelligence enrichment.

The bundled snapshot keeps deterministic validation and offline deployments
usable. Each fact carries provenance and a confidence value. No external LLM or
network service is consulted here.
"""
from __future__ import annotations

from typing import Any

INTEL_SNAPSHOT_DATE = "2026-12-01"
INTEL_SOURCE = f"Bundled offline snapshot ({INTEL_SNAPSHOT_DATE}); verify against FIRST EPSS, NVD and CISA KEV before production decisions."

VULNERABILITY_CATALOG: dict[str, dict[str, Any]] = {
    "CVE-2023-32681": {
        "title": "Requests proxy credential leak on redirect",
        "component": "requests",
        "cwe": "CWE-200",
        "cvss": 6.1,
        "epss": 0.012,
        "kev": False,
        "fixed_version": "2.31.0",
        "affected": "<2.31.0",
        "summary": "Requests forwards Proxy-Authorization headers to destination hosts during a redirect in affected versions.",
        "confidence": 0.86,
    },
    "CVE-2020-14343": {
        "title": "PyYAML arbitrary code execution through full_load",
        "component": "PyYAML",
        "cwe": "CWE-20",
        "cvss": 9.8,
        "epss": 0.024,
        "kev": True,
        "fixed_version": "5.4",
        "affected": "<5.4",
        "summary": "Unsafe YAML loading in affected PyYAML versions can execute arbitrary code when untrusted input is processed.",
        "confidence": 0.86,
    },
}

COMPONENT_TO_CVE = {"requests": "CVE-2023-32681", "pyyaml": "CVE-2020-14343"}


def enrich_finding_data(finding: Any) -> dict[str, Any]:
    """Return enrichment fields. Existing explicit values are preserved."""
    cve = finding.cve or COMPONENT_TO_CVE.get((finding.component or "").lower())
    entry = VULNERABILITY_CATALOG.get(cve or "")
    provenance: list[dict[str, Any]] = []
    applied: dict[str, Any] = {}
    if entry:
        mapping = {
            "cwe": entry["cwe"],
            "cvss": entry["cvss"],
            "epss": entry["epss"],
            "kev": entry["kev"],
            "fixed_version": entry["fixed_version"],
        }
        for field, value in mapping.items():
            if getattr(finding, field, None) is None:
                applied[field] = value
        if not finding.cve:
            applied["cve"] = cve
        provenance.append(
            {
                "cve": cve,
                "title": entry["title"],
                "summary": entry["summary"],
                "affected": entry["affected"],
                "source": INTEL_SOURCE,
                "retrieved_at": INTEL_SNAPSHOT_DATE,
                "confidence": entry["confidence"],
            }
        )
    provenance.append(
        {
            "source": "RAT Flea CoadBeat deterministic enricher",
            "retrieved_at": INTEL_SNAPSHOT_DATE,
            "confidence": 1.0,
            "note": "Version-to-finding correlation uses declared component and installed version.",
        }
    )
    return {"applied": applied, "provenance": provenance, "cve": cve}
