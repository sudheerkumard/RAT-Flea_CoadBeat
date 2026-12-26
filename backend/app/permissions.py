"""Role-based access control. Roles are fixed; agents cannot change their own permissions."""
from __future__ import annotations

READ_ONLY = {
    "dashboard:read",
    "asset:read",
    "finding:read",
    "risk:read",
    "workflow:read",
    "validation:read",
    "remediation:read",
    "pr:read",
    "graph:read",
    "attackpath:read",
    "cloud:read",
    "appsec:read",
    "supplychain:read",
    "threatmodel:read",
    "ai:read",
    "alert:read",
    "compliance:read",
    "exception:read",
    "policy:read",
    "agent:read",
    "integration:read",
    "report:read",
    "audit:read",
    "admin:read",
}

ANALYST = READ_ONLY | {
    "asset:write",
    "finding:write",
    "workflow:run",
    "validation:run",
    "remediation:propose",
    "remediation:verify",
    "threatmodel:write",
    "ai:scan",
    "alert:investigate",
    "exception:create",
    "report:generate",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "platform_admin": {"*"},
    "security_architect": ANALYST
    | {
        "remediation:implement",
        "pr:create",
        "policy:manage",
        "integration:manage",
        "agent:manage",
        "admin:manage",
    },
    "security_analyst": ANALYST,
    "developer": READ_ONLY
    | {
        "remediation:propose",
        "remediation:verify",
        "pr:create",
        "validation:run",
        "threatmodel:write",
    },
    "cloud_engineer": READ_ONLY
    | {
        "remediation:propose",
        "remediation:verify",
        "validation:run",
        "asset:write",
    },
    "remediation_approver": READ_ONLY
    | {
        "approval:decide",
        "remediation:implement",
        "remediation:verify",
        "remediation:contain",
        "workflow:run",
    },
    "compliance_auditor": READ_ONLY | {"report:generate", "compliance:evidence"},
    "executive_readonly": READ_ONLY,
}

ROLE_LABELS = {
    "platform_admin": "Platform Administrator",
    "security_architect": "Security Architect",
    "security_analyst": "Security Analyst",
    "developer": "Developer",
    "cloud_engineer": "Cloud Engineer",
    "remediation_approver": "Remediation Approver",
    "compliance_auditor": "Compliance Auditor",
    "executive_readonly": "Read-Only Executive",
}

# Agent permissions are a subset of the acting user's permissions and can never include policy or approval grants.
AGENT_TOOL_PERMISSIONS: dict[str, list[str]] = {
    "discovery": ["asset:read", "asset:write"],
    "intelligence": ["finding:read", "finding:write"],
    "risk": ["finding:read", "risk:read", "finding:write"],
    "threat_modeling": ["threatmodel:read", "threatmodel:write"],
    "validation": ["validation:read", "validation:run", "finding:write"],
    "remediation": ["remediation:propose", "remediation:read"],
    "verification": ["validation:run", "remediation:verify", "remediation:read"],
    "supply_chain": ["supplychain:read"],
    "cloud": ["cloud:read", "asset:read"],
    "threat_response": ["alert:read", "alert:investigate"],
    "ai_governance": ["ai:read", "ai:scan"],
    "compliance": ["compliance:read", "compliance:evidence"],
}


def has_permission(role: str, permission: str) -> bool:
    perms = ROLE_PERMISSIONS.get(role, set())
    return "*" in perms or permission in perms
