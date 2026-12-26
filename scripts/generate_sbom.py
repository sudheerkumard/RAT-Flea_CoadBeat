"""Generate a CycloneDX 1.5 SBOM for the CoadBeat backend and frontend dependencies.

Usage:  .venv/Scripts/python.exe scripts/generate_sbom.py
Output: docs/sbom/coadbeat-sbom.json
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _req_names(path: Path) -> list[str]:
    names = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        name = re.split(r"[<>=!~\[; ]", line, maxsplit=1)[0].strip()
        if name:
            names.append(name)
    return names


def _python_components() -> list[dict]:
    comps = []
    for name in _req_names(ROOT / "backend" / "requirements.txt"):
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            version = "unknown"
        comps.append({"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name.lower()}@{version}"})
    return comps


def _node_components() -> list[dict]:
    pkg = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    comps = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (pkg.get(section) or {}).items():
            entry = packages.get(f"node_modules/{name}", {})
            version = entry.get("version") or str(spec).lstrip("^~")
            comps.append({"type": "library", "name": name, "version": version, "scope": "required" if section == "dependencies" else "optional", "purl": f"pkg:npm/{name.replace('@', '%40')}@{version}"})
    return sorted(comps, key=lambda c: c["name"])


def main() -> None:
    components = _python_components() + _node_components()
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "RAT Flea Cyber", "name": "coadbeat-sbom-generator", "version": "0.1.0"}],
            "component": {
                "type": "application",
                "bom-ref": "rat-flea-coadbeat",
                "name": "RAT Flea CoadBeat",
                "version": "0.1.0",
                "supplier": {"name": "RAT Flea Cyber"},
                "externalReferences": [{"type": "website", "url": "https://ratfleacyber.com"}],
            },
        },
        "components": components,
    }
    out = ROOT / "docs" / "sbom" / "coadbeat-sbom.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out.relative_to(ROOT)} with {len(components)} components.")


if __name__ == "__main__":
    main()
