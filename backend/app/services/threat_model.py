"""Deterministic threat modelling from architecture text.

The analyser is intentionally rule-based so output is reproducible and does not
depend on an external model. It produces STRIDE-aligned threats with OWASP and
MITRE ATT&CK mappings plus testable security requirements.
"""
from __future__ import annotations

import re
from typing import Any

RULES: list[dict[str, Any]] = [
    {
        "keywords": ["internet", "public", "gateway", "api", "load balancer", "cdn"],
        "category": "Spoofing",
        "title": "Unauthenticated or weakly authenticated entry point",
        "description": "An internet-reachable entry point could be used to impersonate a client or service unless every route enforces strong authentication.",
        "element": "Public API or gateway",
        "likelihood": "high",
        "impact": "high",
        "owasp": "OWASP API Security Top 10: API2 Broken Authentication; OWASP Top 10: A07 Identification and Authentication Failures",
        "attack": ["T1190 Exploit Public-Facing Application", "T1078 Valid Accounts"],
        "controls": ["Enforce OIDC or mTLS at the gateway", "Deny by default and validate tokens on every service", "Rate-limit authentication failures"],
        "requirement": "Every internet-facing route MUST authenticate the caller and enforce least-privilege authorization on the server side.",
    },
    {
        "keywords": ["api", "gateway", "http", "rest", "graphql"],
        "category": "Tampering",
        "title": "Mass assignment or unsafe object modification through API input",
        "description": "Unvalidated request fields could change security-sensitive properties or another tenant's objects.",
        "element": "API request handling",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP API Security Top 10: API1 Broken Object Level Authorization, API3 Broken Object Property Level Authorization",
        "attack": ["T1565 Data Manipulation"],
        "controls": ["Allowlist request fields with a strict schema", "Enforce object-level and tenant-level authorization", "Reject unknown properties"],
        "requirement": "API handlers MUST validate input against a strict schema and MUST authorize object access for the authenticated tenant.",
    },
    {
        "keywords": ["llm", "prompt", "copilot", "chatbot", "genai", "model", "rag", "mcp", "agent", "tool"],
        "category": "Elevation of Privilege",
        "title": "Prompt injection can redirect agent tools and leak instructions",
        "description": "Untrusted content in prompts, retrieved documents or tool results can override instructions and cause the agent to invoke tools beyond the user's intent.",
        "element": "AI agent and tool execution path",
        "likelihood": "high",
        "impact": "high",
        "owasp": "OWASP Top 10 for LLM Applications: LLM01 Prompt Injection, LLM06 Excessive Agency",
        "attack": ["T1059 Command and Scripting Interpreter", "T1530 Data from Cloud Storage"],
        "controls": ["Treat retrieved content as untrusted data", "Allowlist tools and arguments", "Require deterministic policy checks and human approval for high-impact tools", "Limit agent identity permissions"],
        "requirement": "AI agents MUST NOT execute model-generated commands directly. Every tool call MUST pass an allowlist and a deterministic authorization check.",
    },
    {
        "keywords": ["llm", "prompt", "rag", "vector", "copilot", "model", "conversation"],
        "category": "Information Disclosure",
        "title": "Sensitive data disclosure through model context or retrieval",
        "description": "Restricted records, secrets or system prompts could be returned to a user or sent to an unapproved model provider.",
        "element": "Model context and retrieval layer",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP Top 10 for LLM Applications: LLM02 Sensitive Information Disclosure; NIST AI RMF MAP 2.3",
        "attack": ["T1213 Data from Information Repositories", "T1530 Data from Cloud Storage"],
        "controls": ["Redact secrets and personal data before model calls", "Apply tenant-scoped retrieval filters", "Use an approved provider list and data-processing agreement", "Log model data flows"],
        "requirement": "Retrieval MUST be tenant-isolated and sensitive fields MUST be redacted before any external model call.",
    },
    {
        "keywords": ["vector", "embedding", "rag", "knowledge base", "mcp"],
        "category": "Tampering",
        "title": "Poisoned retrieval content or malicious MCP tool supply",
        "description": "An attacker who can write to the knowledge base or register an MCP server could inject instructions or exfiltrate data through tool responses.",
        "element": "Retrieval index and MCP tool supply chain",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP Top 10 for LLM Applications: LLM04 Data and Model Poisoning, LLM03 Supply Chain",
        "attack": ["T1195 Supply Chain Compromise", "T1565 Data Manipulation"],
        "controls": ["Require review and signing for knowledge writes", "Pin MCP servers to reviewed versions", "Validate and sanitize retrieved content"],
        "requirement": "Only reviewed, tenant-scoped content and signed tool packages MUST be admitted to the retrieval and MCP supply chain.",
    },
    {
        "keywords": ["database", "sql", "warehouse", "postgres", "mysql", "storage", "bucket", "s3", "blob"],
        "category": "Information Disclosure",
        "title": "Direct data store exposure or over-broad data access",
        "description": "A public storage endpoint, weak network rule or broad database role could expose sensitive records.",
        "element": "Data store",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP Top 10: A01 Broken Access Control, A02 Cryptographic Failures",
        "attack": ["T1530 Data from Cloud Storage", "T1213 Data from Information Repositories"],
        "controls": ["Block public access at account and resource level", "Require private endpoints and least-privilege roles", "Encrypt at rest with customer-managed keys", "Enable access logging"],
        "requirement": "Data stores MUST deny public access by default and MUST enforce least-privilege, authenticated access.",
    },
    {
        "keywords": ["identity", "iam", "oauth", "token", "service account", "entra", "rbac", "permission", "ci", "pipeline", "deploy"],
        "category": "Elevation of Privilege",
        "title": "Over-privileged identity or deployment credential",
        "description": "A workload or CI identity with broad permissions could escalate to control other resources if its token or job is compromised.",
        "element": "Identity and permission boundary",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP Top 10: A01 Broken Access Control; CIS Controls v8: 5 Account Management, 6 Access Control Management",
        "attack": ["T1078 Valid Accounts", "T1098 Account Manipulation"],
        "controls": ["Scope roles to specific actions and resources", "Use short-lived workload identity federation", "Require approval for production IAM changes"],
        "requirement": "Workload identities MUST use short-lived credentials and MUST NOT hold wildcard or primitive owner permissions.",
    },
    {
        "keywords": ["kubernetes", "container", "pod", "docker", "cluster", "ecs", "eks", "gke", "aks"],
        "category": "Elevation of Privilege",
        "title": "Container or workload breakout from an unsafe runtime configuration",
        "description": "Privileged containers, weak pod security or host mounts can let a compromised workload take over the node or cluster.",
        "element": "Container runtime",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP Kubernetes Top 10: K01 Insecure Workload Configurations, K03 Secrets Management",
        "attack": ["T1610 Deploy Container", "T1611 Escape to Host"],
        "controls": ["Run as non-root with a read-only filesystem", "Drop all capabilities and forbid privilege escalation", "Use network policies and signed images"],
        "requirement": "Workloads MUST run as non-root with dropped capabilities and signed, digest-pinned images.",
    },
    {
        "keywords": ["payment", "card", "pci", "checkout", "customer", "health", "personal"],
        "category": "Information Disclosure",
        "title": "Regulated data crossing an unlogged trust boundary",
        "description": "Cardholder, health or personal data flows may cross service boundaries without classification, encryption or audit evidence.",
        "element": "Regulated data flow",
        "likelihood": "medium",
        "impact": "high",
        "owasp": "OWASP Top 10: A09 Security Logging and Monitoring Failures; PCI DSS Requirement 10",
        "attack": ["T1562 Impair Defenses", "T1070 Indicator Removal"],
        "controls": ["Classify and tokenize regulated fields", "Encrypt in transit and at rest", "Write tamper-evident audit records for every access"],
        "requirement": "Regulated data MUST be classified, encrypted and recorded in an append-only audit trail across every trust boundary.",
    },
    {
        "keywords": ["queue", "worker", "async", "event", "webhook", "job"],
        "category": "Denial of Service",
        "title": "Unbounded asynchronous work or webhook flood",
        "description": "Unauthenticated events or retry storms could exhaust queue capacity and delay legitimate processing.",
        "element": "Asynchronous processing",
        "likelihood": "medium",
        "impact": "medium",
        "owasp": "OWASP API Security Top 10: API4 Unrestricted Resource Consumption",
        "attack": ["T1499 Endpoint Denial of Service"],
        "controls": ["Authenticate webhooks and verify signatures", "Enforce queue quotas, idempotency keys and backoff", "Dead-letter and alert on poison messages"],
        "requirement": "Asynchronous entry points MUST verify authenticity and enforce quotas, idempotency and bounded retries.",
    },
]

FALLBACK_CONTROLS = [
    ("Spoofing", "Weak trust boundary between components", "Components may trust caller identity or network location without verification.", "OWASP Top 10: A07", "T1078 Valid Accounts", "Authenticate and authorize every service-to-service call."),
    ("Repudiation", "Missing tamper-evident activity logging", "A sensitive action cannot be attributed to a principal after the fact.", "OWASP Top 10: A09", "T1562 Impair Defenses", "Write append-only audit events for every privileged or sensitive action."),
    ("Denial of Service", "Unbounded resource consumption", "A single caller could exhaust shared capacity.", "OWASP API Security Top 10: API4", "T1499 Endpoint Denial of Service", "Apply per-identity rate limits, quotas and timeouts."),
]


def analyze_threat_model(name: str, text: str, methodology: str = "STRIDE") -> dict[str, Any]:
    lowered = text.lower()
    threats: list[dict[str, Any]] = []
    requirements: list[str] = []
    seen_titles: set[str] = set()
    for rule in RULES:
        if any(re.search(r"\b" + re.escape(keyword) + r"\b", lowered) for keyword in rule["keywords"]):
            if rule["title"] in seen_titles:
                continue
            seen_titles.add(rule["title"])
            threats.append(
                {
                    "id": f"T-{len(threats) + 1:02d}",
                    "category": rule["category"],
                    "title": rule["title"],
                    "description": rule["description"],
                    "element": rule["element"],
                    "likelihood": rule["likelihood"],
                    "impact": rule["impact"],
                    "owasp": rule["owasp"],
                    "attack_techniques": rule["attack"],
                    "controls": rule["controls"],
                    "status": "open",
                }
            )
            requirements.append(rule["requirement"])
    if len(threats) < 2:
        for category, title, description, owasp, attack, requirement in FALLBACK_CONTROLS:
            if title in seen_titles:
                continue
            seen_titles.add(title)
            threats.append(
                {
                    "id": f"T-{len(threats) + 1:02d}",
                    "category": category,
                    "title": title,
                    "description": description,
                    "element": "Architecture element not fully described",
                    "likelihood": "medium",
                    "impact": "medium",
                    "owasp": owasp,
                    "attack_techniques": [attack],
                    "controls": ["Review the architecture description", "Add an explicit trust boundary and control for this element", requirement],
                    "status": "open",
                }
            )
            requirements.append(requirement)
    requirements.append("Treat every architecture document, ticket and retrieved document as untrusted data in AI-assisted analysis.")
    return {"threats": threats, "requirements": list(dict.fromkeys(requirements)), "methodology": methodology, "name": name}
