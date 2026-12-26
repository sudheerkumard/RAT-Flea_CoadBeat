"""Demonstration tenant bootstrap.

Runs only when explicitly enabled (``COADBEAT_DEMO_MODE=true`` in development or
via the seed command). All records are marked as belonging to a demo tenant so
the console can distinguish demonstration data from live customer data.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import append_event
from ..models import (
    Agent,
    AgentRun,
    Alert,
    Approval,
    Asset,
    AuditEvent,
    AutonomyPolicy,
    ComplianceControl,
    Control,
    ExceptionRecord,
    Finding,
    Integration,
    PullRequest,
    RemediationProposal,
    RiskAssessment,
    RiskSnapshot,
    Tenant,
    ThreatModel,
    User,
    ValidationRun,
    WorkflowRun,
    utcnow,
)
from ..permissions import AGENT_TOOL_PERMISSIONS, ROLE_LABELS
from ..risk_engine import evaluate_risk
from ..security import unusable_password
from .graph import sync_graph
from .settings_service import ensure_autonomy_policy, ensure_risk_policy, rescore_finding
from .threat_model import analyze_threat_model
from .workspace import provision_workspace

DEMO_SLUG = "rat-flea-demo"

AGENT_CATALOG = [
    ("discovery", "Security Discovery Agent", "Discover cloud accounts, applications, repositories, exposures and ownership changes."),
    ("intelligence", "Security Intelligence Agent", "Normalize findings and correlate CVE, CWE, CVSS, EPSS and CISA KEV intelligence with provenance."),
    ("risk", "Contextual Risk Reasoning Agent", "Produce an explainable 0-100 contextual risk score from deterministic rules and validated evidence."),
    ("threat_modeling", "Threat Modeling Agent", "Analyze architecture text and produce STRIDE threats, requirements and control recommendations."),
    ("validation", "Controlled Security Validation Agent", "Run safe, evidence-driven checks against authorised assets only."),
    ("remediation", "Autonomous Remediation Agent", "Generate reviewed remediation proposals from trusted templates. It cannot approve or merge its own work."),
    ("verification", "Remediation Verification Agent", "Re-run security checks and regression tests in a disposable workspace before closure."),
    ("supply_chain", "Software Supply Chain Agent", "Generate SBOMs, correlate dependencies and evaluate release risk."),
    ("cloud", "Cloud Security Agent", "Assess read-only cloud configuration snapshots for AWS, Azure and GCP."),
    ("threat_response", "Threat Investigation and Response Agent", "Enrich alerts, build timelines and recommend approval-gated containment."),
    ("ai_governance", "AI Security and Governance Agent", "Inventory AI applications, agents, tools and MCP servers and map AI risks to NIST AI RMF and ISO 42001."),
    ("compliance", "Compliance and Evidence Agent", "Map collected evidence to control frameworks without claiming certification."),
]

DEMO_USERS = [
    ("platform_admin", "Alex Morgan", "admin@demo.ratflea.local"),
    ("security_architect", "Maya Chen", "architect@demo.ratflea.local"),
    ("security_analyst", "Jon Bell", "analyst@demo.ratflea.local"),
    ("developer", "Priya Nair", "developer@demo.ratflea.local"),
    ("cloud_engineer", "Lucas Meyer", "cloud@demo.ratflea.local"),
    ("remediation_approver", "Elena Rossi", "approver@demo.ratflea.local"),
    ("compliance_auditor", "Sam Okafor", "auditor@demo.ratflea.local"),
    ("executive_readonly", "Dana Kim", "executive@demo.ratflea.local"),
]


def _mk_assets(db: Session, tenant_id: int, workspace_rel: str) -> dict[str, Asset]:
    def meta(extra: dict[str, Any] | None = None) -> dict[str, Any]:
        base: dict[str, Any] = {"workspace": workspace_rel, "demo_snapshot": True}
        if extra:
            base.update(extra)
        return base

    rows: list[dict[str, Any]] = [
        dict(name="payments-api", asset_type="service", environment="production", cloud_provider="aws", region="us-east-1", owner="Payments Platform", owner_email="payments-platform@demo.ratflea.local", criticality=5, internet_exposed=True, data_classification="restricted", business_process="Card payments processing", regulatory_scope=["PCI DSS", "SOC 2", "GDPR"], source="RAT Flea DevSec + Cortex", metadata_json=meta({"reachability": "confirmed", "image": "rf/payments-api@sha256:8c1f…demo", "security_checks": [{"id": "aws.ecs.1", "framework": "CIS AWS", "title": "ECS task definitions use immutable image digests", "status": "pass", "evidence": "Task definition revision 42 uses an image digest."}, {"id": "aws.ecs.2", "framework": "CIS AWS", "title": "ECS task role is least privilege", "status": "pass", "evidence": "Task role grants only s3:GetObject on the config bucket."}, {"id": "pci.1", "framework": "PCI DSS", "title": "Cardholder data is tokenized before persistence", "status": "pass", "evidence": "Application design review and code path check."}]})),
        dict(name="customer-data-bucket", asset_type="storage", environment="production", cloud_provider="aws", region="us-east-1", owner="Customer Data Platform", owner_email="customer-data@demo.ratflea.local", criticality=5, internet_exposed=True, data_classification="restricted", business_process="Customer profile and KYC storage", regulatory_scope=["PCI DSS", "GDPR", "India DPDP"], source="RAT Flea Cortex", metadata_json=meta({"reachability": "confirmed", "data_name": "Customer profiles and KYC records", "record_estimate": 48200, "security_checks": [{"id": "aws.s3.1", "framework": "CIS AWS", "title": "S3 Block Public Access is enabled", "status": "fail", "evidence": "Bucket ACL is public-read in the exported Terraform snapshot."}, {"id": "aws.s3.2", "framework": "CIS AWS", "title": "S3 default encryption uses KMS", "status": "pass", "evidence": "SSE-KMS with a customer-managed key is configured."}, {"id": "aws.s3.3", "framework": "CIS AWS", "title": "S3 versioning is enabled", "status": "pass", "evidence": "Versioning is enabled on the bucket."}]})),
        dict(name="edge-gateway", asset_type="network", environment="production", cloud_provider="aws", region="us-east-1", owner="Edge Platform", owner_email="edge-platform@demo.ratflea.local", criticality=4, internet_exposed=True, data_classification="confidential", business_process="Public API ingress", regulatory_scope=["PCI DSS"], source="RAT Flea Cortex", metadata_json=meta({"reachability": "confirmed", "routes_to": ["payments-api"], "security_checks": [{"id": "aws.ec2.1", "framework": "CIS AWS", "title": "Security groups do not allow SSH from the internet", "status": "fail", "evidence": "edge_ssh ingress permits 0.0.0.0/0 on TCP 22."}, {"id": "aws.waf.1", "framework": "CIS AWS", "title": "WAF managed rule set is attached", "status": "pass", "evidence": "AWSManagedRulesCommonRuleSet is attached to the web ACL."}, {"id": "aws.vpc.1", "framework": "CIS AWS", "title": "VPC flow logs are enabled", "status": "pass", "evidence": "Flow logs are delivered to the security log archive."}]})),
        dict(name="payments-service-repo", asset_type="repository", environment="production", cloud_provider="github", region=None, owner="Payments Engineering", owner_email="payments-eng@demo.ratflea.local", criticality=4, internet_exposed=False, data_classification="confidential", business_process="Source code for payments API", regulatory_scope=["SOC 2"], source="RAT Flea DevSec", metadata_json=meta({"default_branch": "main", "branch_protection": True, "signed_commits": True, "security_checks": [{"id": "scm.1", "framework": "CIS Software Supply Chain", "title": "Default branch requires pull request review", "status": "pass", "evidence": "Branch protection requires one independent approval."}, {"id": "scm.2", "framework": "CIS Software Supply Chain", "title": "Commits must be signed", "status": "pass", "evidence": "Signed commit enforcement is enabled."}]})),
        dict(name="ci-deployer", asset_type="identity", environment="production", cloud_provider="aws", region="global", owner="DevOps Platform", owner_email="devops-platform@demo.ratflea.local", criticality=5, internet_exposed=False, data_classification="confidential", business_process="Production deployment pipeline", regulatory_scope=["SOC 2"], source="RAT Flea Cortex", metadata_json=meta({"role_arn": "arn:aws:iam::123456789012:role/ci-deployer", "can_access": ["customer-data-bucket"], "security_checks": [{"id": "aws.iam.1", "framework": "CIS AWS", "title": "IAM policies do not allow wildcard actions", "status": "fail", "evidence": "ci-deployer policy allows Action '*' on Resource '*'."}, {"id": "aws.iam.2", "framework": "CIS AWS", "title": "Workload identity uses short-lived credentials", "status": "pass", "evidence": "CI jobs use OIDC federation to assume the role."}, {"id": "aws.iam.3", "framework": "CIS AWS", "title": "CloudTrail management events are enabled", "status": "pass", "evidence": "Organisation trail is enabled in all regions."}]})),
        dict(name="analytics-warehouse", asset_type="database", environment="production", cloud_provider="azure", region="westeurope", owner="Data Platform", owner_email="data-platform@demo.ratflea.local", criticality=4, internet_exposed=False, data_classification="restricted", business_process="Business analytics and reporting", regulatory_scope=["GDPR", "SOC 2"], source="RAT Flea Cortex", metadata_json=meta({"reachability": "none", "engine": "Azure SQL", "security_checks": [{"id": "az.sql.1", "framework": "CIS Azure", "title": "Azure SQL uses private endpoints only", "status": "pass", "evidence": "Public network access is disabled."}, {"id": "az.sql.2", "framework": "CIS Azure", "title": "Transparent data encryption is enabled", "status": "pass", "evidence": "TDE is enabled with a customer-managed key."}]})),
        dict(name="analytics-storage", asset_type="storage", environment="production", cloud_provider="azure", region="westeurope", owner="Data Platform", owner_email="data-platform@demo.ratflea.local", criticality=4, internet_exposed=False, data_classification="confidential", business_process="Analytics export staging", regulatory_scope=["GDPR"], source="RAT Flea Cortex", metadata_json=meta({"reachability": "none", "tls_minimum": "1.0", "security_checks": [{"id": "az.storage.1", "framework": "CIS Azure", "title": "Storage accounts require TLS 1.2 or higher", "status": "fail", "evidence": "minimumTlsVersion is TLS1_0 in the imported configuration snapshot."}, {"id": "az.storage.2", "framework": "CIS Azure", "title": "Soft delete is enabled for blobs", "status": "pass", "evidence": "Blob soft delete retention is 14 days."}]})),
        dict(name="support-llm-copilot", asset_type="ai_application", environment="production", cloud_provider="azure", region="westeurope", owner="Customer Support Technology", owner_email="support-tech@demo.ratflea.local", criticality=5, internet_exposed=False, data_classification="restricted", business_process="Customer support automation", regulatory_scope=["GDPR", "ISO 42001", "NIST AI RMF"], source="RAT Flea AI Shield", metadata_json=meta({"reachability": "none", "model_provider": "Azure OpenAI (configured)", "model": "support-copilot-v2", "tools": ["search_kb", "execute_sql", "send_email"], "human_approval_for_high_impact": False, "mcp_servers": ["support-tools-mcp"], "vector_store": "support-kb-index", "data_name": "Customer support conversations and ticket history", "security_checks": [{"id": "ai.1", "framework": "OWASP LLM Top 10", "title": "Agent tools follow least privilege", "status": "fail", "evidence": "Agent can call execute_sql and send_email."}, {"id": "ai.2", "framework": "NIST AI RMF", "title": "High-impact agent actions require human approval", "status": "fail", "evidence": "Human approval flag is false for all tools."}, {"id": "ai.3", "framework": "OWASP LLM Top 10", "title": "Prompt and output filtering is enabled", "status": "pass", "evidence": "Input classifier and output redaction are configured."}]})),
        dict(name="support-triage-agent", asset_type="ai_agent", environment="production", cloud_provider="azure", region="westeurope", owner="Customer Support Technology", owner_email="support-tech@demo.ratflea.local", criticality=3, internet_exposed=False, data_classification="confidential", business_process="Automated support ticket triage", regulatory_scope=["ISO 42001"], source="RAT Flea AI Shield", metadata_json=meta({"framework": "LangGraph", "parent_application": "support-llm-copilot", "tools": ["search_kb"], "human_approval_for_high_impact": True, "security_checks": [{"id": "ai.4", "framework": "ISO 42001", "title": "Agent tool permissions are scoped", "status": "pass", "evidence": "Triage agent has read-only knowledge search only."}]})),
        dict(name="dev-gcp-runner", asset_type="compute", environment="development", cloud_provider="gcp", region="europe-west1", owner="Developer Experience", owner_email="devex@demo.ratflea.local", criticality=2, internet_exposed=False, data_classification="internal", business_process="CI sandbox workloads", regulatory_scope=[], source="RAT Flea Cortex", metadata_json=meta({"reachability": "none", "service_account": "dev-runner@demo.iam.gserviceaccount.com", "role": "roles/owner", "security_checks": [{"id": "gcp.iam.1", "framework": "CIS GCP", "title": "Service accounts do not hold primitive Owner roles", "status": "fail", "evidence": "dev-runner holds roles/owner at project level."}, {"id": "gcp.vm.1", "framework": "CIS GCP", "title": "OS patch management is current", "status": "pass", "evidence": "VM manager reports no missing critical patches."}]})),
        dict(name="audit-log-archive", asset_type="storage", environment="production", cloud_provider="aws", region="us-east-1", owner="Security Operations", owner_email="secops@demo.ratflea.local", criticality=4, internet_exposed=False, data_classification="confidential", business_process="Security log retention", regulatory_scope=["SOC 2", "ISO 27001"], source="RAT Flea Cortex", metadata_json=meta({"reachability": "none", "data_name": "Security audit and access logs", "security_checks": [{"id": "aws.s3.4", "framework": "CIS AWS", "title": "Log archive uses S3 Object Lock", "status": "pass", "evidence": "Object Lock is enabled in compliance mode."}, {"id": "aws.s3.5", "framework": "CIS AWS", "title": "Log archive is encrypted with KMS", "status": "pass", "evidence": "SSE-KMS encryption is enabled."}]})),
        dict(name="corporate-sso", asset_type="identity", environment="production", cloud_provider="saas", region="global", owner="Identity Team", owner_email="identity@demo.ratflea.local", criticality=5, internet_exposed=False, data_classification="confidential", business_process="Workforce authentication", regulatory_scope=["SOC 2", "ISO 27001"], source="Manual inventory", metadata_json=meta({"reachability": "none", "mfa_enforced": True, "security_checks": [{"id": "iam.1", "framework": "SOC 2", "title": "Phishing-resistant MFA is enforced for administrators", "status": "pass", "evidence": "FIDO2 security keys are required for privileged roles."}, {"id": "iam.2", "framework": "SOC 2", "title": "Conditional access blocks legacy authentication", "status": "pass", "evidence": "Legacy auth protocol is blocked for all users."}]})),
    ]
    assets: dict[str, Asset] = {}
    for row in rows:
        asset = Asset(tenant_id=tenant_id, **row)
        db.add(asset)
        db.flush()
        assets[asset.name] = asset
    return assets


def _mk_controls(db: Session, tenant_id: int, assets: dict[str, Asset]) -> None:
    rows = [
        ("payments-api", "WAF managed rules on public ingress", "preventive", "AWS WAF common rule set blocks known exploit patterns on the public API.", 65),
        ("payments-api", "Edge rate limiting", "preventive", "Per-IP request limits reduce brute-force and scraper activity.", 55),
        ("edge-gateway", "Network ACL restricts management ports", "preventive", "A stateless NACL allows SSH only from the bastion subnet; the security group rule is still too broad.", 25),
        ("ci-deployer", "CloudTrail organisation trail", "detective", "Management events are logged to a protected archive. This detects misuse but does not prevent it.", 45),
        ("payments-service-repo", "Required independent code review", "preventive", "Branch protection requires one independent approval before merge.", 50),
        ("analytics-warehouse", "Private endpoint and SQL firewall", "preventive", "Public network access is disabled and only the analytics subnet can connect.", 85),
        ("analytics-warehouse", "Transparent data encryption", "preventive", "Data at rest is encrypted with a customer-managed key.", 70),
        ("support-llm-copilot", "Prompt filter and output redaction", "preventive", "Input classifier and output redaction reduce, but do not eliminate, prompt injection and data disclosure.", 40),
        ("dev-gcp-runner", "Workload Identity Federation", "preventive", "Workloads use short-lived federated credentials instead of static keys.", 40),
        ("audit-log-archive", "S3 Object Lock in compliance mode", "preventive", "Log objects cannot be altered or deleted during the retention period.", 90),
        ("corporate-sso", "Phishing-resistant MFA", "preventive", "FIDO2 is enforced for all privileged roles.", 90),
    ]
    for asset_name, name, ctype, description, effectiveness in rows:
        db.add(Control(tenant_id=tenant_id, asset_id=assets[asset_name].id, name=name, control_type=ctype, description=description, effectiveness=effectiveness, status="active", source="Continuous control monitoring", last_verified_at=utcnow() - timedelta(hours=6)))
    db.flush()


def _mk_findings(db: Session, tenant_id: int, assets: dict[str, Asset]) -> dict[str, Finding]:
    now = utcnow()

    def mk(code: str, title: str, description: str, category: str, source: str, asset_name: str, **extra: Any) -> Finding:
        defaults: dict[str, Any] = {
            "tenant_id": tenant_id,
            "code": code,
            "title": title,
            "description": description,
            "category": category,
            "source": source,
            "asset_id": assets[asset_name].id,
            "owner": assets[asset_name].owner,
            "source_ref": f"demo-{code.lower()}",
            "first_seen_at": now - timedelta(hours=2),
            "created_at": now - timedelta(hours=1),
        }
        defaults.update(extra)
        finding = Finding(**defaults)
        db.add(finding)
        db.flush()
        return finding

    findings: dict[str, Finding] = {}
    findings["RF-1001"] = mk(
        "RF-1001",
        "Reachable requests 2.19.0 is exposed to proxy credential leakage",
        "The payments API pins requests==2.19.0 and imports it in fetch_status. The affected version can forward Proxy-Authorization headers to a destination host during a redirect.",
        "sca", "RAT Flea DevSec", "payments-api",
        cve="CVE-2023-32681", cwe="CWE-200", cvss=6.1, epss=0.012, kev=False,
        component="requests", installed_version="2.19.0", fixed_version="2.31.0", original_severity="medium",
        owner="Payments Platform", remediation_sla_days=7, first_seen_at=now - timedelta(hours=5), created_at=now - timedelta(hours=4),
        details={"remediation_key": "dependency_upgrade", "reachability_claim": "fetch_status in app.py imports requests.", "intel_provenance": [{"source": "RAT Flea DevSec demo import", "confidence": 0.9, "note": "Dependency manifest scan pinned requests==2.19.0."}]},
        evidence=[{"type": "scanner", "source": "RAT Flea DevSec", "summary": "SCA match: requests 2.19.0 is inside the affected range of CVE-2023-32681.", "captured_at": (now - timedelta(hours=4)).isoformat()}],
    )
    findings["RF-1002"] = mk(
        "RF-1002",
        "Customer data bucket allows public-read ACL",
        "The aws_s3_bucket.customer_data resource sets acl = public-read. The bucket stores customer profiles and KYC records and is reachable from the internet.",
        "cspm", "RAT Flea Cortex", "customer-data-bucket",
        cwe="CWE-284", cvss=8.1, epss=None, kev=None, component="aws_s3_bucket.customer_data", original_severity="high",
        owner="Customer Data Platform", remediation_sla_days=3, first_seen_at=now - timedelta(days=1, hours=2), created_at=now - timedelta(days=1),
        details={"remediation_key": "s3_public_acl", "resource": "aws_s3_bucket.customer_data", "intel_provenance": [{"source": "RAT Flea Cortex configuration snapshot", "confidence": 0.95, "note": "CSPM policy S3-008 flagged the bucket ACL."}]},
        evidence=[{"type": "config_snapshot", "source": "RAT Flea Cortex", "summary": "Exported Terraform snapshot shows acl = public-read on customer_data.", "captured_at": (now - timedelta(days=1)).isoformat()}],
    )
    findings["RF-1003"] = mk(
        "RF-1003",
        "Edge gateway exposes SSH to the entire internet",
        "The edge_ssh ingress rule allows TCP 22 from 0.0.0.0/0 on the internet-facing edge gateway. The gateway routes to payments-api.",
        "network", "RAT Flea Cortex", "edge-gateway",
        cwe="CWE-284", cvss=7.5, epss=None, kev=None, component="aws_security_group_rule.edge_ssh", original_severity="high",
        owner="Edge Platform", remediation_sla_days=7, first_seen_at=now - timedelta(days=2, hours=1), created_at=now - timedelta(days=2),
        details={"remediation_key": "sg_open_ssh", "resource": "aws_security_group_rule.edge_ssh"},
        evidence=[{"type": "config_snapshot", "source": "RAT Flea Cortex", "summary": "Network exposure path Internet -> edge-gateway -> payments-api was observed.", "captured_at": (now - timedelta(days=2)).isoformat()}],
    )
    findings["RF-1004"] = mk(
        "RF-1004",
        "CI deployer role can perform any action on any resource",
        "The ci_deployer IAM policy grants Action '*' on Resource '*'. The role can read the customer data bucket and administer the account if a pipeline job is compromised.",
        "ciem", "RAT Flea Cortex", "ci-deployer",
        cwe="CWE-269", cvss=8.8, epss=None, kev=None, component="aws_iam_policy.ci_deployer", original_severity="high",
        owner="DevOps Platform", remediation_sla_days=7, first_seen_at=now - timedelta(days=3, hours=3), created_at=now - timedelta(days=3),
        details={"remediation_key": "iam_wildcard", "principal": "arn:aws:iam::123456789012:role/ci-deployer"},
        evidence=[{"type": "config_snapshot", "source": "RAT Flea Cortex", "summary": "IAM policy document contains wildcard action and resource.", "captured_at": (now - timedelta(days=3)).isoformat()}],
    )
    findings["RF-1005"] = mk(
        "RF-1005",
        "Hardcoded staging token reported in a legacy test fixture",
        "A static scanner reported a token-like string in tests/legacy_fixture.py. Deterministic validation found that the fixture is absent from the authorised repository snapshot and no secret material is present.",
        "sast", "RAT Flea DevSec", "payments-service-repo",
        cwe="CWE-798", cvss=7.5, epss=None, kev=None, component="tests/legacy_fixture.py", original_severity="high",
        owner="Payments Engineering", remediation_sla_days=14, status="false_positive", validation_status="false_positive",
        first_seen_at=now - timedelta(days=6, hours=2), created_at=now - timedelta(days=6), validated_at=now - timedelta(days=5), resolved_at=now - timedelta(days=5),
        details={"reported_claim": "Token-like literal in tests/legacy_fixture.py.", "disposition_note": "Validated false positive. Record retained for scanner tuning."},
        evidence=[{"type": "scanner", "source": "RAT Flea DevSec", "summary": "Regex match for a token-like literal.", "captured_at": (now - timedelta(days=6)).isoformat()}],
    )
    findings["RF-1006"] = mk(
        "RF-1006",
        "PyYAML 5.1 reported as reachable from an API request handler",
        "The scanner reported that unsafe YAML loading is reachable from a request handler. PyYAML==5.1 is pinned in the manifest; import reachability has not yet been validated.",
        "sca", "RAT Flea DevSec", "payments-api",
        cve="CVE-2020-14343", cwe="CWE-20", cvss=9.8, epss=0.024, kev=True,
        component="PyYAML", installed_version="5.1", fixed_version="5.4", original_severity="critical",
        owner="Payments Platform", remediation_sla_days=3, first_seen_at=now - timedelta(hours=7), created_at=now - timedelta(hours=5),
        details={"remediation_key": "unused_dependency", "reachability_claim": "Scanner reported an unsafe load call in a request handler path.", "intel_provenance": [{"source": "RAT Flea DevSec demo import", "confidence": 0.82, "note": "Scanner reported reachable unsafe deserialization. Reachability is unverified."}]},
        evidence=[{"type": "scanner", "source": "RAT Flea DevSec", "summary": "SCA match: PyYAML 5.1 is in the affected range of CVE-2020-14343. Reachability claim requires validation.", "captured_at": (now - timedelta(hours=5)).isoformat()}],
    )
    findings["RF-1007"] = mk(
        "RF-1007",
        "TLS certificate verification is disabled in fetch_status",
        "The fetch_status function calls requests.get with verify=False. This disables certificate validation for outbound status calls and enables man-in-the-middle interception.",
        "sast", "RAT Flea DevSec", "payments-service-repo",
        cwe="CWE-295", cvss=7.5, epss=None, kev=None, component="app.py:fetch_status", original_severity="high",
        owner="Payments Engineering", remediation_sla_days=14, first_seen_at=now - timedelta(days=1, hours=8), created_at=now - timedelta(days=1, hours=6),
        details={"remediation_key": "tls_verify", "file": "app.py", "line": 10},
        evidence=[{"type": "scanner", "source": "RAT Flea DevSec", "summary": "SAST taint rule flagged verify=False in an outbound HTTP client call.", "captured_at": (now - timedelta(days=1, hours=6)).isoformat()}],
    )
    findings["RF-1008"] = mk(
        "RF-1008",
        "Support copilot can run SQL and send email without human approval",
        "The support copilot agent exposes execute_sql and send_email to the model with no human approval gate. A successful indirect prompt injection in a support ticket could read restricted data or send external email.",
        "ai", "RAT Flea AI Shield", "support-llm-copilot",
        cwe="CWE-269", cvss=9.8, epss=None, kev=None, component="support-copilot-v2", original_severity="critical",
        owner="Customer Support Technology", remediation_sla_days=7, first_seen_at=now - timedelta(days=1, hours=3), created_at=now - timedelta(days=1, hours=1),
        details={"remediation_key": "ai_tool_scope", "framework_mapping": ["NIST AI RMF MANAGE 2.2", "ISO/IEC 42001 A.6.2.4", "OWASP LLM06 Excessive Agency"], "tools": ["search_kb", "execute_sql", "send_email"], "human_approval_for_high_impact": False},
        evidence=[{"type": "ai_posture_scan", "source": "RAT Flea AI Shield", "summary": "Tool configuration includes execute_sql and send_email; human approval flag is false.", "captured_at": (now - timedelta(days=1, hours=1)).isoformat()}],
    )
    findings["RF-1009"] = mk(
        "RF-1009",
        "Analytics storage account accepts TLS 1.0",
        "The analytics staging storage account sets minimumTlsVersion to TLS1_0. Deprecated TLS versions are outside the transport security policy for confidential data.",
        "cspm", "RAT Flea Cortex", "analytics-storage",
        cwe="CWE-326", cvss=5.9, epss=None, kev=None, component="Microsoft.Storage/storageAccounts/analyticsprod", original_severity="medium",
        owner="Data Platform", remediation_sla_days=30, first_seen_at=now - timedelta(days=2, hours=2), created_at=now - timedelta(days=2),
        details={"remediation_key": "azure_tls", "framework_mapping": ["CIS Azure 8.2", "SOC 2 CC6.7"]},
        evidence=[{"type": "config_snapshot", "source": "RAT Flea Cortex", "summary": "Imported Azure configuration snapshot shows minimumTlsVersion = TLS1_0.", "captured_at": (now - timedelta(days=2)).isoformat()}],
    )
    findings["RF-1010"] = mk(
        "RF-1010",
        "Dev runner service account holds the project Owner role",
        "The dev-gcp-runner service account is bound to roles/owner at project level. A compromised development workload could change IAM, billing and all project resources.",
        "ciem", "RAT Flea Cortex", "dev-gcp-runner",
        cwe="CWE-269", cvss=8.8, epss=None, kev=None, component="dev-runner@demo.iam.gserviceaccount.com", original_severity="high",
        owner="Developer Experience", remediation_sla_days=30, first_seen_at=now - timedelta(days=5, hours=4), created_at=now - timedelta(days=5),
        details={"remediation_key": "gcp_iam_owner", "principal": "dev-runner@demo.iam.gserviceaccount.com", "role": "roles/owner"},
        evidence=[{"type": "config_snapshot", "source": "RAT Flea Cortex", "summary": "Imported GCP IAM snapshot shows roles/owner binding.", "captured_at": (now - timedelta(days=5)).isoformat()}],
    )
    findings["RF-0998"] = mk(
        "RF-0998",
        "Analytics gateway accepted deprecated TLS 1.0 sessions",
        "The analytics gateway previously accepted TLS 1.0 handshakes. The minimum protocol version was raised to TLS 1.2 and verified with a client handshake check.",
        "cspm", "RAT Flea Cortex", "analytics-warehouse",
        cwe="CWE-326", cvss=5.3, epss=None, kev=None, component="analytics-gateway", original_severity="medium",
        owner="Data Platform", remediation_sla_days=30, status="resolved", validation_status="mitigated", first_seen_at=now - timedelta(days=16, hours=2), created_at=now - timedelta(days=16),
        validated_at=now - timedelta(days=15), implemented_at=now - timedelta(days=13), verified_at=now - timedelta(days=12), resolved_at=now - timedelta(days=12),
        details={"remediation_key": "azure_tls", "historical_demo_closure": True},
        evidence=[{"type": "scanner", "source": "RAT Flea Cortex", "summary": "TLS 1.0 handshake succeeded.", "captured_at": (now - timedelta(days=16)).isoformat()}, {"type": "verification", "source": "CoadBeat lightweight profile", "summary": "TLS 1.2 minimum confirmed after approved change. Residual risk recorded.", "captured_at": (now - timedelta(days=12)).isoformat()}],
    )
    return findings


def _seed_validated_history(db: Session, tenant_id: int, users: dict[str, User], finding: Finding) -> None:
    """Seed one fully evidenced historical closure and one false-positive disposition."""
    from .workflow import STAGE_DEFINITIONS

    now = utcnow()
    asset_owner = users["developer"]
    approver = users["remediation_approver"]
    analyst = users["security_analyst"]

    def at(days: int, hours: int = 0):
        return now - timedelta(days=days, hours=hours)

    initial_validation = ValidationRun(
        tenant_id=tenant_id, finding_id=finding.id, mode="deterministic_evidence", status="completed", classification="confirmed",
        checks=[{"id": "tls_minimum", "label": "Gateway rejects TLS 1.0", "passed": False, "detail": "TLS 1.0 handshake succeeded before the change."}],
        evidence={"files_checked": ["analytics-gateway configuration snapshot"], "condition_present": True, "captured_at": at(15).isoformat()},
        limitations=["Validation used the imported configuration snapshot; no production exploit was attempted."], sandbox={}, started_at=at(15), finished_at=at(15), executed_by=asset_owner.name,
    )
    db.add(initial_validation)
    db.flush()
    post_validation = ValidationRun(
        tenant_id=tenant_id, finding_id=finding.id, mode="post_change_regression", status="completed", classification="mitigated",
        checks=[{"id": "tls_minimum", "label": "Gateway requires TLS 1.2 or higher", "passed": True, "detail": "TLS 1.0 handshake was rejected and TLS 1.2 succeeded after the approved change."}],
        evidence={"files_checked": ["analytics-gateway configuration snapshot"], "condition_present": False, "tests": [{"name": "tls_handshake_regression", "passed": True, "detail": "TLS 1.0 rejected; TLS 1.2 accepted."}], "captured_at": at(12).isoformat()},
        limitations=["Post-change verification used the implemented configuration snapshot."],
        sandbox={"isolated": True, "production_write": False, "workspace_removed": True, "purpose": "post_change_verification"},
        started_at=at(12), finished_at=at(12), executed_by=asset_owner.name,
    )
    db.add(post_validation)
    db.flush()

    proposal = RemediationProposal(
        tenant_id=tenant_id, finding_id=finding.id, remediation_key="azure_tls", title="Require TLS 1.2 on the analytics gateway", proposal_type="cloud_config",
        status="verified", root_cause="The analytics gateway TLS policy permitted deprecated TLS 1.0 sessions for confidential data.",
        proposed_change="Set the minimum protocol version to TLS 1.2 in the approved gateway configuration and deploy through the normal change window.",
        affected_resources=["analytics-warehouse", "analytics-gateway TLS policy"], expected_improvement="Rejects deprecated TLS handshakes and brings analytics traffic in line with the transport security policy.",
        operational_impact="Low. Legacy clients must negotiate TLS 1.2.", blast_radius="low", required_approvals=["remediation_approver"],
        verification_plan="Confirm TLS 1.0 is rejected and a TLS 1.2 client succeeds after deployment.", rollback_plan="Restore the previous gateway TLS policy from change record CHG-2041 if an approved legacy consumer is identified.",
        edits=[], patch_diff="Manual configuration change applied through the approved cloud pipeline (demo evidence).",
        sandbox_test={"status": "not_testable", "tests": [], "verification": {}, "rollback_edits": [], "auto_testable": False},
        created_by=asset_owner.name, created_at=at(15), updated_at=at(12), implemented_at=at(13), verified_at=at(12),
    )
    db.add(proposal)
    db.flush()
    approval = Approval(
        tenant_id=tenant_id, proposal_id=proposal.id, requested_by=asset_owner.name, approver_role="remediation_approver", status="approved",
        decided_by=approver.name, decision_note="Approved for the Tuesday change window after peer review of the TLS policy diff.", created_at=at(15), decided_at=at(14),
    )
    db.add(approval)
    pr = PullRequest(tenant_id=tenant_id, proposal_id=proposal.id, provider="local", number=f"LOCAL-{proposal.id:04d}", title=f"fix(security): {proposal.title}", branch=f"coadbeat/remediate-{finding.code.lower()}", status="closed_verified", url=None, diff_stat="manual change plan", created_by=asset_owner.name, created_at=at(15))
    db.add(pr)
    stages = [
        {"key": key, "label": label, "agent": agent, "status": "succeeded", "summary": "Historical demonstration run (bundled evidence)." if key not in {"evidence"} else "Verification evidence, residual risk and audit record stored.", "started_at": at(16).isoformat(), "finished_at": (at(15).isoformat() if key in {"discover_context", "enrich", "risk", "validate"} else at(12).isoformat())}
        for key, label, agent in STAGE_DEFINITIONS
    ]
    workflow = WorkflowRun(
        tenant_id=tenant_id, finding_id=finding.id, proposal_id=proposal.id, workflow_type="autonomous_remediation", status="completed", current_stage="closed",
        stages=stages, context={"outcome": "verified_closed", "validation_run_id": post_validation.id, "residual_risk": finding.residual_risk, "historical_demo": True},
        initiated_by=asset_owner.name, created_at=at(16), updated_at=at(12), completed_at=at(12),
    )
    db.add(workflow)
    db.flush()
    finding.workflow_id = workflow.id
    append_event(db, tenant_id=tenant_id, actor=asset_owner, action="remediation.proposed", resource_type="proposal", resource_id=proposal.id, summary="Proposal created for the analytics gateway TLS policy.", metadata={"finding_id": finding.id}, created_at=at(15))
    append_event(db, tenant_id=tenant_id, actor=approver, action="approval.approved", resource_type="proposal", resource_id=proposal.id, summary="Elena Rossi approved proposal for the Tuesday change window.", metadata={"approval_id": approval.id}, created_at=at(14))
    append_event(db, tenant_id=tenant_id, actor=asset_owner, action="remediation.implemented", resource_type="finding", resource_id=finding.id, summary="TLS minimum raised to 1.2 through approved change CHG-2041.", metadata={"proposal_id": proposal.id}, created_at=at(13))
    append_event(db, tenant_id=tenant_id, actor=asset_owner, action="finding.verified_closed", resource_type="finding", resource_id=finding.id, summary=f"Verified closure of {finding.code}. Residual risk {finding.residual_risk}/100.", metadata={"validation_run_id": post_validation.id, "residual_risk": finding.residual_risk}, created_at=at(12))

    # False-positive disposition for RF-1005
    fp = db.scalars(select(Finding).where(Finding.tenant_id == tenant_id, Finding.code == "RF-1005")).first()
    fp_run = ValidationRun(
        tenant_id=tenant_id, finding_id=fp.id, mode="deterministic_static_and_config", status="completed", classification="false_positive",
        checks=[{"id": "fixture_absent", "label": "Reported fixture is absent from the authorised repository snapshot", "passed": True, "detail": "tests/legacy_fixture.py was not found and no secret pattern was present in app.py."}],
        evidence={"files_checked": ["app.py", "requirements.txt"], "condition_present": False, "captured_at": at(5).isoformat()},
        limitations=["Static scan of the authorised workspace snapshot only."], sandbox={"isolated": True, "production_write": False, "workspace_removed": True}, started_at=at(5), finished_at=at(5), executed_by=analyst.name,
    )
    db.add(fp_run)
    db.flush()
    append_event(db, tenant_id=tenant_id, actor=analyst, action="finding.false_positive", resource_type="finding", resource_id=fp.id, summary="RF-1005 closed as a false positive by deterministic evidence.", metadata={"validation_run_id": fp_run.id}, created_at=at(5))


def _seed_threat_models(db: Session, tenant_id: int, actor_name: str) -> list[ThreatModel]:
    now = utcnow()
    specs = [
        (
            "Customer Support AI Copilot",
            "The support copilot is an LLM application behind an internal API gateway. A LangGraph agent reads customer tickets, retrieves documents from a RAG vector knowledge base and can call MCP tools: search_kb, execute_sql and send_email. Customer personal data is stored in a PostgreSQL database and the Azure Blob storage archive. An internet-facing customer portal submits support requests. No human approval is required for high-impact tools.",
            now - timedelta(days=2),
        ),
        (
            "Card Payments API",
            "A public API gateway routes payment requests over HTTPS to a Python FastAPI service running in containers on ECS. The service reads cardholder data from a PostgreSQL database, calls an external bank over TLS, publishes events to an async queue and writes logs to CloudWatch. A CI/CD pipeline uses an AWS IAM deployment role and builds container images. Cardholder data must meet PCI DSS.",
            now - timedelta(days=1),
        ),
    ]
    models: list[ThreatModel] = []
    for name, text, created in specs:
        analysis = analyze_threat_model(name, text, "STRIDE + MITRE ATT&CK + OWASP")
        model = ThreatModel(tenant_id=tenant_id, name=name, methodology="STRIDE + MITRE ATT&CK + OWASP", input_text=text, threats=analysis["threats"], requirements=analysis["requirements"], status="analyzed", created_by=actor_name, created_at=created)
        db.add(model)
        models.append(model)
    db.flush()
    return models


COMPLIANCE_ROWS = [
    ("SOC 2", "CC6.1", "Logical and physical access controls", "implemented", "[{\"evidence\":\"SSO with phishing-resistant MFA; scoped IAM decision recorded\"}]"),
    ("SOC 2", "CC7.2", "Security event monitoring", "partial", "[{\"evidence\":\"GuardDuty and CloudTrail imported; containment workflow in validation\"}]"),
    ("SOC 2", "CC8.1", "Change management", "implemented", "[{\"evidence\":\"Approval-gated remediation workflow with rollback plans\"}]"),
    ("ISO 27001", "A.5.15", "Access control", "implemented", "[{\"evidence\":\"RBAC roles and least-privilege IAM findings tracked\"}]"),
    ("ISO 27001", "A.8.8", "Technical vulnerability management", "partial", "[{\"evidence\":\"Automated enrichment and validation; two open high risks\"}]"),
    ("ISO 27001", "A.8.16", "Monitoring activities", "implemented", "[{\"evidence\":\"Hash-chained audit log of security decisions\"}]"),
    ("ISO 27017", "CLD.9.5.1", "Cloud service access segregation", "partial", "[{\"evidence\":\"Customer data bucket exposure open\"}]"),
    ("ISO 42001", "A.6.2.4", "AI system verification and validation", "partial", "[{\"evidence\":\"AI governance scan identifies excessive tool agency\"}]"),
    ("NIST CSF 2.0", "GV.RM-01", "Risk management objectives are established", "implemented", "[{\"evidence\":\"Versioned contextual risk policy v1 with documented weights\"}]"),
    ("NIST CSF 2.0", "ID.RA-01", "Vulnerabilities in assets are identified", "implemented", "[{\"evidence\":\"Unified inventory and correlated findings\"}]"),
    ("NIST CSF 2.0", "RS.MA-01", "Incident management plan is executed", "partial", "[{\"evidence\":\"Investigation timelines available; containment requires approval\"}]"),
    ("NIST SP 800-53", "RA-5", "Vulnerability monitoring and scanning", "partial", "[{\"evidence\":\"Continuous discovery seeded from authorised demo sources\"}]"),
    ("NIST SP 800-53", "AU-9", "Protection of audit information", "implemented", "[{\"evidence\":\"Append-only hash-chained audit events\"}]"),
    ("NIST AI RMF", "GOVERN 1.2", "AI risk management is integrated into governance", "implemented", "[{\"evidence\":\"AI asset inventory mapped to ISO 42001 and OWASP LLM\"}]"),
    ("NIST AI RMF", "MANAGE 2.2", "AI risks are prioritized and treated", "partial", "[{\"evidence\":\"Support copilot excessive agency finding open\"}]"),
    ("CIS Benchmarks", "CIS AWS 2.1.5", "S3 Block Public Access is enabled", "partial", "[{\"evidence\":\"Public ACL finding RF-1002 open\"}]"),
    ("CIS Benchmarks", "CIS Azure 8.2", "Storage accounts require TLS 1.2", "partial", "[{\"evidence\":\"TLS 1.0 finding RF-1009 has a pending approval\"}]"),
    ("PCI DSS", "Req 6.3", "Security vulnerabilities are protected against", "partial", "[{\"evidence\":\"Reachable vulnerable dependency RF-1001 open\"}]"),
    ("PCI DSS", "Req 10", "Log and monitor all access", "implemented", "[{\"evidence\":\"CloudTrail and tamper-evident audit records\"}]"),
    ("GDPR", "Art. 32", "Security of processing", "partial", "[{\"evidence\":\"Encryption controls observed; public bucket exposure open\"}]"),
    ("India DPDP Act", "Sec 8(5)", "Reasonable security safeguards", "partial", "[{\"evidence\":\"Data inventory and access controls mapped; open storage risk\"}]"),
    ("IEC 62443", "SR 3.1", "Communication integrity", "not_implemented", "[{\"evidence\":\"No industrial control assets are in scope for this demo tenant\"}]"),
]


def _seed_compliance(db: Session, tenant_id: int) -> None:
    import json

    now = utcnow()
    for framework, control_id, title, status, evidence in COMPLIANCE_ROWS:
        db.add(ComplianceControl(tenant_id=tenant_id, framework=framework, control_id=control_id, title=title, status=status, evidence=json.loads(evidence), owner="Security Governance", last_checked_at=now - timedelta(hours=12)))
    db.flush()


INTEGRATION_ROWS = [
    ("ratflea_devsec", "RAT Flea DevSec", "RAT Flea product", "demo_feed", "SAST, SCA, SBOM, secret scanning and release risk. Demo import feed is active; no live API connection is configured."),
    ("ratflea_pentest", "RAT Flea PenTest", "RAT Flea product", "not_configured", "Authorised DAST and network exposure assessments. Provide PENEST_BASE_URL and PENTEST_API_TOKEN to enable."),
    ("ratflea_cortex", "RAT Flea Cortex", "RAT Flea product", "demo_feed", "Security monitoring, threat intelligence and investigation. Demo alert and finding feed is active."),
    ("ratflea_aishield", "RAT Flea AI Shield", "RAT Flea product", "demo_feed", "AI asset inventory and posture. Demo AI inventory feed is active."),
    ("github", "GitHub", "Source control", "not_configured", "Pull request creation and repository discovery. Set GITHUB_TOKEN and GITHUB_REPOSITORY on the server."),
    ("gitlab", "GitLab", "Source control", "not_configured", "Merge request and repository connector. Set GITLAB_TOKEN and GITLAB_PROJECT_ID."),
    ("azure_devops", "Azure DevOps", "Source control", "not_configured", "Repositories and pipelines connector. Set AZDO_ORG_URL and AZDO_PAT."),
    ("bitbucket", "Bitbucket", "Source control", "not_configured", "Repository connector. Set BITBUCKET_TOKEN and BITBUCKET_WORKSPACE."),
    ("jenkins", "Jenkins", "CI/CD", "not_configured", "Build and pipeline policy gates. Set JENKINS_URL and JENKINS_TOKEN."),
    ("jira", "Jira", "Ticketing", "not_configured", "Remediation ticket creation. Set JIRA_BASE_URL, JIRA_EMAIL and JIRA_API_TOKEN."),
    ("servicenow", "ServiceNow", "Ticketing", "not_configured", "Change and incident ticket creation. Set SERVICENOW_INSTANCE_URL and SERVICENOW_TOKEN."),
    ("slack", "Slack", "Collaboration", "not_configured", "Approval and incident notifications. Set SLACK_BOT_TOKEN and SLACK_CHANNEL_ID."),
    ("teams", "Microsoft Teams", "Collaboration", "not_configured", "Approval and incident notifications. Set TEAMS_WEBHOOK_URL."),
    ("aws_security_hub", "AWS Security Hub", "Cloud security", "not_configured", "Read-only finding import. Set AWS_SECURITY_HUB_REGION and an assumed read-only role."),
    ("azure_defender", "Microsoft Defender for Cloud", "Cloud security", "not_configured", "Read-only recommendations import. Set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET."),
    ("gcp_scc", "Google Security Command Center", "Cloud security", "not_configured", "Read-only findings import. Set GCP_ORG_ID and GOOGLE_APPLICATION_CREDENTIALS."),
    ("wazuh", "Wazuh", "SIEM / XDR", "not_configured", "Live read-only alert import from the Wazuh indexer. Set WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD and WAZUH_TENANT_SLUG."),
    ("splunk", "Splunk", "SIEM / XDR", "not_configured", "Alert and event enrichment. Set SPLUNK_URL and SPLUNK_TOKEN."),
    ("sentinel", "Microsoft Sentinel", "SIEM / XDR", "not_configured", "Incident import. Set SENTINEL_WORKSPACE_ID and SENTINEL_TOKEN."),
    ("crowdstrike", "CrowdStrike Falcon", "SIEM / XDR", "not_configured", "Detection enrichment. Set CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET."),
    ("trivy", "Trivy", "Scanner", "not_configured", "Container and filesystem scanning. Set TRIVY_SERVER_URL or rely on local CLI connector."),
    ("semgrep", "Semgrep", "Scanner", "not_configured", "SAST import through SARIF. Set SEMGREP_APP_TOKEN."),
    ("gitleaks", "Gitleaks", "Scanner", "not_configured", "Secret scanning SARIF import. Set GITLEAKS_REPORT_PATH."),
    ("owasp_zap", "OWASP ZAP", "Scanner", "not_configured", "DAST import for authorised targets. Set ZAP_BASE_URL and ZAP_API_KEY."),
    ("sonarqube", "SonarQube", "Scanner", "not_configured", "Code quality and SAST import. Set SONARQUBE_URL and SONARQUBE_TOKEN."),
    ("kubernetes", "Kubernetes", "Runtime", "not_configured", "Workload discovery through a read-only service account. Set KUBERNETES_API_URL and KUBERNETES_TOKEN."),
    ("container_registry", "Container Registry", "Runtime", "not_configured", "Image inventory and signature verification. Set REGISTRY_URL and REGISTRY_TOKEN."),
]


def _seed_integrations(db: Session, tenant_id: int) -> None:
    for key, name, category, status, description in INTEGRATION_ROWS:
        db.add(Integration(tenant_id=tenant_id, key=key, name=name, category=category, status=status, description=description, config={"mode": "bundled_demo_import"} if status == "demo_feed" else {}, health={"last_result": "demo_feed" if status == "demo_feed" else "not_checked"}))
    db.flush()


def _seed_alerts(db: Session, tenant_id: int, assets: dict[str, Asset]) -> None:
    now = utcnow()
    db.add(
        Alert(
            tenant_id=tenant_id, source="AWS GuardDuty", external_id="GD-8821-demo", title="Anomalous API activity for the ci-deployer role", severity="high", status="open", asset_id=assets["ci-deployer"].id,
            description="GuardDuty reported credential misuse patterns for the ci-deployer role, including IAM policy enumeration and S3 bucket listing from an unusual network location.",
            details={"principal": "arn:aws:iam::123456789012:role/ci-deployer", "region": "us-east-1", "related_finding": "RF-1004", "observed_actions": ["iam:ListPolicies", "s3:ListAllMyBuckets", "iam:SimulatePrincipalPolicy"], "demo_import": True},
            timeline=[{"at": (now - timedelta(hours=3, minutes=20)).isoformat(), "event": "Alert received", "detail": "GuardDuty finding GD-8821-demo imported through the Cortex demo feed."}, {"at": (now - timedelta(hours=3, minutes=18)).isoformat(), "event": "Asset correlated", "detail": "Principal matched to asset ci-deployer (Production deployment pipeline)."}, {"at": (now - timedelta(hours=3, minutes=18)).isoformat(), "event": "Finding correlated", "detail": "RF-1004 (wildcard IAM policy) increases the blast radius of this identity."}],
            recommended_actions=[{"key": "isolate_identity", "title": "Temporarily isolate the ci-deployer role", "rationale": "Block new session issuance for the role while the pipeline owner confirms whether the activity was legitimate.", "requires_approval": True, "blast_radius": 2, "rollback": "Re-enable role session issuance from the IAM change record."}, {"key": "rotate_credentials", "title": "Review and rotate federation trust", "rationale": "Confirm the OIDC trust policy still restricts only the approved repository and branch.", "requires_approval": False, "blast_radius": 1}],
            created_at=now - timedelta(hours=3, minutes=20), updated_at=now - timedelta(hours=3, minutes=18),
        )
    )
    db.add(
        Alert(
            tenant_id=tenant_id, source="Wazuh", external_id="WZH-4410-demo", title="Repeated TLS negotiation failures from an analytics client", severity="medium", status="investigating", asset_id=assets["analytics-storage"].id,
            description="A legacy analytics client produced repeated TLS 1.0 negotiation failures after the staging endpoint policy changed. The alert is correlated with the open TLS 1.0 configuration finding.",
            details={"source_ip": "10.42.8.15", "related_finding": "RF-1009", "demo_import": True},
            timeline=[{"at": (now - timedelta(hours=9)).isoformat(), "event": "Alert received", "detail": "Wazuh rule 50102 matched repeated TLS handshake failures."}, {"at": (now - timedelta(hours=8, minutes=40)).isoformat(), "event": "Investigation opened", "detail": "Analyst correlated the client subnet with the analytics export job."}],
            recommended_actions=[{"key": "monitor", "title": "Keep monitoring during the TLS remediation window", "rationale": "The failing client is a known legacy exporter scheduled for upgrade; no production containment is needed.", "requires_approval": False, "blast_radius": 0}],
            created_at=now - timedelta(hours=9), updated_at=now - timedelta(hours=8, minutes=40),
        )
    )
    db.flush()


def _seed_agent_activity(db: Session, tenant_id: int, assets: dict[str, Asset], threat_models: list[ThreatModel]) -> None:
    now = utcnow()
    agents = {a.key: a for a in db.scalars(select(Agent).where(Agent.tenant_id == tenant_id)).all()}
    checks = [c for a in assets.values() for c in (a.metadata_json or {}).get("security_checks", [])]
    passed = sum(1 for c in checks if c.get("status") == "pass")
    failed = sum(1 for c in checks if c.get("status") == "fail")
    implemented = sum(1 for row in COMPLIANCE_ROWS if row[3] == "implemented")
    rows = [
        ("supply_chain", "generate_sbom", "Authorised payments-service workspace", "CycloneDX 1.5 SBOM generated: 2 direct components. CVE-2023-32681 and CVE-2020-14343 correlated. No package signature or provenance attestation is present.", 2, {"format": "CycloneDX 1.5", "components": 2}),
        ("cloud", "assess_cloud_posture", "Imported AWS, Azure and GCP configuration snapshots", f"Evaluated {len(checks)} configuration checks across {len(assets)} assets: {passed} pass, {failed} fail. Live cloud APIs were not contacted.", 3, {"pass": passed, "fail": failed}),
        ("threat_modeling", "analyze_architecture", "Customer Support AI Copilot architecture description", f"Generated {len(threat_models[0].threats)} STRIDE-aligned threats and {len(threat_models[0].requirements)} security requirements for {threat_models[0].name}.", 26, {"threat_model_id": threat_models[0].id, "threats": len(threat_models[0].threats)}),
        ("ai_governance", "scan_ai_assets", "AI asset inventory and tool configuration", "Discovered 2 AI assets, 1 MCP server and 4 tool references. One high-risk excessive-agency condition found on support-llm-copilot.", 4, {"ai_assets": 2, "mcp_servers": 1}),
        ("compliance", "map_evidence", "Control evidence and findings", f"Mapped {len(COMPLIANCE_ROWS)} controls across 12 frameworks: {implemented} implemented and the remainder partial or not implemented. Automated mapping does not claim certification.", 5, {"controls_mapped": len(COMPLIANCE_ROWS), "implemented": implemented}),
        ("threat_response", "investigate_alert", "AWS GuardDuty alert GD-8821-demo", "Correlated the alert to identity ci-deployer, finding RF-1004 and a blast-radius path to customer-data-bucket. Recommended approval-gated identity isolation.", 3, {"alert_external_id": "GD-8821-demo", "finding": "RF-1004"}),
    ]
    for key, action, inp, out, hours_ago, evidence in rows:
        agent = agents.get(key)
        if agent is None:
            continue
        created = now - timedelta(hours=hours_ago, minutes=12)
        db.add(AgentRun(tenant_id=tenant_id, agent_id=agent.id, workflow_id=None, action=action, status="succeeded", input_summary=inp, output_summary=out, evidence=evidence, tokens=0, cost_usd=0.0, duration_ms=120 + hours_ago * 7, created_at=created))
        if agent.last_run_at is None or agent.last_run_at < created:
            agent.last_run_at = created
    db.flush()


def seed_demo(db: Session) -> Tenant:
    """Create the complete demonstration workspace. Idempotent by tenant slug."""
    existing = db.scalars(select(Tenant).where(Tenant.slug == DEMO_SLUG)).first()
    if existing is not None:
        return existing

    from .workflow import record_snapshot, run_workflow

    now = utcnow()
    tenant = Tenant(name="RAT Flea Demo Workspace", slug=DEMO_SLUG, plan="enterprise_lite", is_demo=True, created_at=now - timedelta(days=30))
    db.add(tenant)
    db.flush()
    tenant_id = tenant.id

    # Demo accounts cannot use password login. They are entered only through the demo endpoint while demo mode is on.
    demo_hash = unusable_password()
    users: dict[str, User] = {}
    for role, name, email in DEMO_USERS:
        user = User(tenant_id=tenant_id, email=email, name=name, role=role, password_hash=demo_hash, is_active=True, is_demo=True, created_at=now - timedelta(days=30))
        db.add(user)
        db.flush()
        users[role] = user

    policy = ensure_autonomy_policy(db, tenant_id)
    policy.updated_by = users["security_architect"].name
    ensure_risk_policy(db, tenant_id)

    agents: dict[str, Agent] = {}
    for ordinal, (key, name, description) in enumerate(AGENT_CATALOG, start=1):
        agent = Agent(tenant_id=tenant_id, key=key, ordinal=ordinal, name=name, description=description, permissions=list(AGENT_TOOL_PERMISSIONS[key]), status="active", enabled=True, created_at=now - timedelta(days=30))
        db.add(agent)
        agents[key] = agent
    db.flush()

    workspace_rel = provision_workspace(DEMO_SLUG)
    assets = _mk_assets(db, tenant_id, workspace_rel)
    _mk_controls(db, tenant_id, assets)
    findings = _mk_findings(db, tenant_id, assets)

    assets_by_id = {a.id: a for a in assets.values()}
    for finding in findings.values():
        rescore_finding(db, finding, assets_by_id[finding.asset_id], validation_status=finding.validation_status)
        if finding.status == "resolved":
            finding.residual_risk = finding.risk_score

    _seed_validated_history(db, tenant_id, users, findings["RF-0998"])
    threat_models = _seed_threat_models(db, tenant_id, users["security_architect"].name)
    _seed_compliance(db, tenant_id)
    _seed_integrations(db, tenant_id)
    _seed_alerts(db, tenant_id, assets)

    # Pending exception demonstrates the approval path for risk acceptance.
    db.add(
        ExceptionRecord(
            tenant_id=tenant_id, finding_id=findings["RF-1010"].id,
            reason="Development sandbox only. No production data or network path is attached, and the sandbox is scheduled for decommissioning within 30 days. Owner accepts the residual risk until the role is scoped.",
            status="pending_approval", requested_by=users["cloud_engineer"].name, expires_at=now + timedelta(days=30), created_at=now - timedelta(days=1),
        )
    )
    db.flush()

    # Run the real workflow for one manual-plan finding so the approval queue is populated by actual execution.
    workflow = run_workflow(db, finding=findings["RF-1009"], actor=users["security_architect"])
    assert workflow.proposal_id is not None

    _seed_agent_activity(db, tenant_id, assets, threat_models)

    sync_graph(db, tenant_id)
    today = record_snapshot(db, tenant_id)
    for index in range(13):
        days_ago = 13 - index
        day = (now - timedelta(days=days_ago)).date().isoformat()
        wiggle = ((index % 3) - 1) * 0.5
        older_extra_high = 1 if days_ago > 6 else 0
        db.add(
            RiskSnapshot(
                tenant_id=tenant_id,
                snapshot_date=day,
                overall_score=round(min(100.0, max(0.0, today.overall_score + days_ago * 0.62 + wiggle)), 1),
                critical=today.critical + (1 if days_ago > 9 else 0),
                high=today.high + older_extra_high,
                medium=max(0, today.medium - older_extra_high),
                low=today.low,
                created_at=now - timedelta(days=days_ago),
            )
        )
    db.flush()

    append_event(
        db, tenant_id=tenant_id, actor=users["platform_admin"], action="tenant.demo_seeded", resource_type="tenant", resource_id=tenant_id,
        summary="Demonstration workspace created with synthetic assets, findings, evidence and one approval-gated workflow. All records are labelled demo data.",
        metadata={"assets": len(assets), "findings": len(findings), "agent_runs": len(AGENT_CATALOG), "demo": True},
    )
    db.flush()
    return tenant
