"""Deterministic contextual risk model.

The model is the authoritative baseline. It never calls an LLM. Missing inputs
are valued conservatively (default 50) and raise uncertainty; they are never
treated as zero risk. A false-positive validation result is the only rule that
sets the residual contextual score to zero.
"""
from __future__ import annotations

from typing import Any

DIMENSION_LABELS = {
    "technical_severity": "Technical severity",
    "exploit_likelihood": "Exploit likelihood",
    "exposure_reachability": "Exposure and reachability",
    "asset_criticality": "Asset criticality",
    "business_data_impact": "Business and data impact",
    "validation_evidence": "Validation evidence",
    "residual_control_weakness": "Residual control weakness",
}

DEFAULT_WEIGHTS = {
    "technical_severity": 0.15,
    "exploit_likelihood": 0.15,
    "exposure_reachability": 0.15,
    "asset_criticality": 0.15,
    "business_data_impact": 0.15,
    "validation_evidence": 0.15,
    "residual_control_weakness": 0.10,
}

DEFAULT_BANDS = {
    "critical": [85, 100],
    "high": [70, 84],
    "medium": [40, 69],
    "low": [15, 39],
    "informational": [0, 14],
}

SEVERITY_SCORES = {"critical": 95, "high": 80, "medium": 55, "low": 30, "informational": 10, "info": 10}
DATA_CLASS_SCORES = {"restricted": 95, "confidential": 72, "internal": 45, "public": 20}
VALIDATION_SCORES = {
    "confirmed": 100,
    "likely_exploitable": 85,
    "potentially_exploitable": 65,
    "mitigated": 25,
    "false_positive": 0,
    "inconclusive": 55,
    "not_tested": None,
}


def category_for(score: float, bands: dict[str, list[int]] | None = None) -> str:
    """Map a 0-100 score to a band using lower bounds so fractional scores work.

    A score of 69.4 belongs to medium [40, 69] because it is above the high
    boundary of 70 and the medium lower bound of 40. Comparing on the lower
    bound avoids gaps between integer band ranges.
    """
    active = bands or DEFAULT_BANDS
    for name in ("critical", "high", "medium", "low"):
        low = active.get(name, [0, 0])[0]
        if score >= low:
            return name
    return "informational"


def evaluate_risk(
    *,
    finding: Any,
    asset: Any,
    controls: list[Any],
    policy: Any,
    validation_status: str | None = None,
) -> dict[str, Any]:
    weights = dict(policy.weights) if policy else dict(DEFAULT_WEIGHTS)
    bands = dict(policy.category_bands) if policy else dict(DEFAULT_BANDS)
    missing_default = float(getattr(policy, "missing_default", 50) or 50)
    validation_status = validation_status or getattr(finding, "validation_status", "not_tested") or "not_tested"

    dims: dict[str, dict[str, Any]] = {}

    def put(key: str, value: float | None, reason: str, *, missing: bool = False) -> None:
        if value is None:
            value = missing_default
            missing = True
        value = max(0.0, min(100.0, float(value)))
        dims[key] = {"score": round(value, 1), "missing": missing, "reason": reason, "weight": weights.get(key, 0.0)}

    # 1. Technical severity
    if finding.cvss is not None:
        put("technical_severity", finding.cvss * 10, f"CVSS base score {finding.cvss} mapped to 0-100.")
    elif finding.original_severity:
        put("technical_severity", SEVERITY_SCORES.get(finding.original_severity, None), f"Original severity '{finding.original_severity}' mapped to a deterministic band.")
    else:
        put("technical_severity", None, "No CVSS score or severity was provided.")

    # 2. Exploit likelihood
    if finding.kev is True:
        put("exploit_likelihood", 95, "Listed in the CISA Known Exploited Vulnerabilities catalog.")
    elif finding.epss is not None:
        put("exploit_likelihood", finding.epss * 100, f"EPSS probability {finding.epss:.4f} mapped to 0-100.")
    else:
        put("exploit_likelihood", None, "No KEV status or EPSS probability is available.")

    # 3. Exposure and reachability
    meta = asset.metadata_json or {}
    reach = str(meta.get("reachability", "unknown")).lower()
    if asset.internet_exposed is None:
        put("exposure_reachability", None, "Internet exposure is unknown.")
    elif asset.internet_exposed is False:
        put("exposure_reachability", 20, "Asset is reported as not internet-exposed.")
    elif reach == "confirmed":
        put("exposure_reachability", 100, "Asset is internet-exposed and reachability is confirmed by an asset observation.")
    elif reach == "none":
        put("exposure_reachability", 35, "Asset has a public address but reachability is blocked by observed network controls.")
    else:
        put("exposure_reachability", 78, "Asset is internet-exposed; path reachability is not yet confirmed.")

    # 4. Asset criticality
    if asset.criticality is None:
        put("asset_criticality", None, "Asset criticality is not assigned.")
    else:
        put("asset_criticality", max(1, min(5, int(asset.criticality))) * 20, f"Asset criticality tier {asset.criticality} of 5.")

    # 5. Business and data impact
    if not asset.data_classification:
        put("business_data_impact", None, "Data classification is not assigned.")
    else:
        base = DATA_CLASS_SCORES.get(asset.data_classification.lower(), None)
        if base is None:
            put("business_data_impact", None, "Data classification has no mapped impact value.")
        else:
            bonus = 5 if asset.regulatory_scope else 0
            reason = f"Data classification '{asset.data_classification}'."
            if bonus:
                reason += " Regulatory scope adds 5 points."
            put("business_data_impact", base + bonus, reason)

    # 6. Validation evidence
    val_score = VALIDATION_SCORES.get(validation_status, None)
    put(
        "validation_evidence",
        val_score,
        f"Validation classification is '{validation_status.replace('_', ' ')}'."
        if val_score is not None
        else "The finding has not been validated; missing evidence uses the conservative default.",
        missing=val_score is None,
    )

    # 7. Residual control weakness
    active_controls = [c for c in controls if getattr(c, "status", "active") == "active"]
    if active_controls:
        strongest = max(int(c.effectiveness) for c in active_controls)
        put("residual_control_weakness", 100 - max(0, min(100, strongest)), f"Strongest mapped control is {strongest}% effective, leaving {100 - strongest}% residual weakness.")
    else:
        put("residual_control_weakness", 80, "No mapped compensating control was found; deterministic baseline weakness is 80.")

    weighted_total = 0.0
    weight_sum = 0.0
    rationale: list[dict[str, Any]] = []
    for key, item in dims.items():
        weight = float(item["weight"])
        contribution = item["score"] * weight
        weighted_total += contribution
        weight_sum += weight
        rationale.append(
            {
                "key": key,
                "label": DIMENSION_LABELS[key],
                "score": item["score"],
                "weight": weight,
                "contribution": round(contribution, 4),
                "missing": item["missing"],
                "reason": item["reason"],
            }
        )

    if weight_sum <= 0:
        weight_sum = 1.0
    for entry in rationale:
        entry["contribution"] = round(entry["score"] * entry["weight"] / weight_sum, 2)
    score = weighted_total / weight_sum
    missing_keys = [k for k, v in dims.items() if v["missing"]]
    uncertainty = min(80.0, len(missing_keys) * 9.0 + (8.0 if validation_status == "not_tested" else 0.0))
    confidence = round(100.0 - uncertainty, 1)

    override_reason = None
    if validation_status == "false_positive":
        score = 0.0
        override_reason = "Deterministic override: validation classified the reported condition as a false positive."
        confidence = max(confidence, 80.0)
        uncertainty = round(100.0 - confidence, 1)

    score = round(score, 1)
    category = category_for(score, bands)
    return {
        "score": score,
        "category": category,
        "confidence": confidence,
        "uncertainty": uncertainty,
        "dimensions": dims,
        "rationale": rationale,
        "missing_dimensions": missing_keys,
        "override_reason": override_reason,
        "policy_version": getattr(policy, "version", 1),
    }
