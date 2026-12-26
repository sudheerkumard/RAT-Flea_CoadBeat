"""Central autonomy policy engine.

All actions that change an asset, open a PR, or contain a resource pass through
``evaluate_action``. AI agents receive no API that can edit this policy, approve
a proposal, or widen their own permissions.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

READ_ACTIONS = {"read", "discover", "enrich", "score", "validate_static", "generate_recommendation", "sandbox_test", "create_pr_draft", "create_ticket"}
APPLY_ACTIONS = {"apply_change", "execute_remediation"}
CONTAIN_ACTIONS = {"contain_asset", "isolate_identity", "block_network"}
EXECUTE_ACTIONS = APPLY_ACTIONS | CONTAIN_ACTIONS

DAY_NAMES = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def _asset_authorized(policy: Any, asset_id: int | None, asset_name: str | None = None) -> bool:
    allowed = list(policy.authorized_assets or [])
    if "*" in allowed or not allowed:
        return "*" in allowed
    if asset_id is not None and (asset_id in allowed or str(asset_id) in allowed):
        return True
    return asset_name is not None and asset_name in allowed


def _in_window(window: dict[str, Any] | None, now_utc: datetime) -> bool:
    if not window:
        return True
    days = [str(d).lower()[:3] for d in window.get("days", [])]
    if days and DAY_NAMES[now_utc.weekday()] not in days:
        return False
    try:
        start_h, start_m = [int(x) for x in str(window.get("start", "00:00")).split(":")]
        end_h, end_m = [int(x) for x in str(window.get("end", "23:59")).split(":")]
    except (ValueError, TypeError):
        return False
    minutes = now_utc.hour * 60 + now_utc.minute
    start = start_h * 60 + start_m
    end = end_h * 60 + end_m
    if start <= end:
        return start <= minutes <= end
    return minutes >= start or minutes <= end  # window crosses midnight


def evaluate_action(
    policy: Any,
    *,
    action: str,
    asset_id: int | None = None,
    asset_name: str | None = None,
    risk_score: float = 100.0,
    blast_radius: int = 1,
    sandbox_passed: bool = False,
    has_approval: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_utc = now or datetime.now(timezone.utc)
    mode = policy.mode
    reasons: list[str] = []
    authorized = _asset_authorized(policy, asset_id, asset_name)
    prohibited = action in set(policy.prohibited_actions or [])
    allowed_action = action in set(policy.allowed_actions or [])
    within_window = _in_window(policy.execution_window, now_utc)

    result: dict[str, Any] = {
        "action": action,
        "mode": mode,
        "allowed": False,
        "requires_approval": False,
        "policy_version": policy.version,
        "authorized_asset": authorized,
        "checks": {},
    }

    if policy.kill_switch:
        reasons.append("The autonomy kill switch is active. All agent and policy-driven execution is blocked.")
        result["reasons"] = reasons
        return result
    if prohibited:
        reasons.append(f"Action '{action}' is explicitly prohibited by policy.")
        result["reasons"] = reasons
        return result
    if not authorized:
        reasons.append("The target asset is not in the authorized asset scope.")
        result["reasons"] = reasons
        return result
    if action not in READ_ACTIONS and not allowed_action:
        reasons.append(f"Action '{action}' is not in the allowed action list.")
        result["reasons"] = reasons
        return result
    if mode == "learn" and action not in READ_ACTIONS:
        reasons.append("Learn mode permits discovery, analysis and recommendations only. No changes are allowed.")
        result["reasons"] = reasons
        return result
    if action in EXECUTE_ACTIONS and blast_radius > int(policy.max_blast_radius or 0):
        reasons.append(f"Blast radius {blast_radius} exceeds the policy limit of {policy.max_blast_radius}.")
        result["reasons"] = reasons
        return result

    if action in READ_ACTIONS:
        result["allowed"] = True
        reasons.append("Read, analysis, sandbox or draft action permitted in the current mode.")
        if action == "sandbox_test" and not sandbox_passed:
            reasons.append("Sandbox actions run only in a disposable workspace with no production write access.")
        result["reasons"] = reasons
        return result

    if action in CONTAIN_ACTIONS:
        if mode != "controlled_response":
            reasons.append("Containment requires Controlled Response mode.")
            result["reasons"] = reasons
            return result
        result["requires_approval"] = True
        result["allowed"] = bool(has_approval)
        reasons.append("Containment always requires a recorded approval from a Remediation Approver." if not has_approval else "Approval is recorded. Containment is allowed within the blast-radius limit.")
        result["reasons"] = reasons
        return result

    # Remediation apply / execute
    if action in APPLY_ACTIONS:
        result["requires_approval"] = True
        if not sandbox_passed:
            reasons.append("Pre-change sandbox verification has not passed.")
        if mode == "enforce" and allowed_action and risk_score <= float(policy.risk_threshold) and sandbox_passed and within_window:
            result["requires_approval"] = False
            result["allowed"] = True
            reasons.append(f"Enforce mode: pre-approved low-risk change (risk {risk_score:.1f} <= threshold {policy.risk_threshold:.1f}) inside the execution window.")
            return result
        if has_approval:
            result["allowed"] = True
            reasons.append("A recorded human approval exists for this proposal.")
        else:
            reasons.append("A human approval from a Remediation Approver is required before this change.")
        if not within_window:
            reasons.append("The current time is outside the configured execution window.")
        result["reasons"] = reasons
        return result

    reasons.append(f"Unknown action '{action}'. Denied by default.")
    result["reasons"] = reasons
    return result
