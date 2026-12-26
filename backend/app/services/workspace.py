"""Trusted demo workspace, deterministic validation and sandbox execution.

Security boundary:
- All file operations resolve under ``COADBEAT_DATA_DIR/workspaces``.
- Remediation edits come only from trusted templates, never from model output.
- Sandbox runs use a disposable copy, a stripped environment, an argument list
  (no shell) and a hard timeout. This is process-level isolation for trusted
  synthetic tests, not a hostile-code security boundary.
"""
from __future__ import annotations

import ast
import difflib
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Asset, Finding, ValidationRun, utcnow

FIXTURE_ROOT = Path(__file__).resolve().parents[2] / "fixtures" / "workspace"
MAX_FILE_BYTES = 512_000
SANDBOX_TIMEOUT_SECONDS = 20
IMPORT_NAMES = {"requests": "requests", "pyyaml": "yaml"}
HIGH_IMPACT_TOOLS = {"execute_sql", "send_email", "execute_command", "run_shell", "delete_data", "write_file", "transfer_funds"}


class RemediationTemplateError(ValueError):
    """Raised when a trusted remediation template cannot be built or applied."""


# ---------------------------------------------------------------------------
# Workspace handling
# ---------------------------------------------------------------------------


def provision_workspace(tenant_slug: str) -> str:
    """Copy the fixture workspace for a tenant and return its relative path."""
    settings = get_settings()
    relative = f"{tenant_slug}/sample-app"
    destination = (settings.workspace_root / relative).resolve()
    root = settings.workspace_root.resolve()
    if not destination.is_relative_to(root):
        raise RemediationTemplateError("Workspace path escaped the configured root.")
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(FIXTURE_ROOT, destination)
    return relative


def resolve_workspace(relative: str | None) -> Path | None:
    if not relative:
        return None
    root = get_settings().workspace_root.resolve()
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root) or not candidate.is_dir():
        return None
    return candidate


def workspace_from_asset(asset: Asset) -> tuple[Path | None, str | None]:
    relative = (asset.metadata_json or {}).get("workspace")
    return resolve_workspace(relative), relative


def safe_join(workspace: Path, relative_path: str) -> Path:
    candidate = (workspace / relative_path).resolve()
    if not candidate.is_relative_to(workspace.resolve()):
        raise RemediationTemplateError("Edit path escaped the workspace.")
    return candidate


def read_text(path: Path) -> str:
    if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def parse_requirements(workspace: Path) -> dict[str, str]:
    content = read_text(workspace / "requirements.txt")
    pins: dict[str, str] = {}
    for line in content.splitlines():
        match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([^\s#;]+)", line)
        if match:
            pins[match.group(1).lower()] = match.group(2).strip()
    return pins


def imported_modules(workspace: Path) -> set[str]:
    source = read_text(workspace / "app.py")
    if not source:
        return set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0].lower())
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0].lower())
    return roots


def _version_lt(installed: str, fixed: str) -> bool | None:
    try:
        return Version(installed) < Version(fixed)
    except InvalidVersion:
        return None


def _resource_block(text: str, resource_type: str, resource_name: str) -> str:
    pattern = re.compile(r'resource\s+"' + re.escape(resource_type) + r'"\s+"' + re.escape(resource_name) + r'"\s*\{')
    match = pattern.search(text)
    if not match:
        return ""
    start = match.start()
    depth = 0
    for index in range(match.end() - 1, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return text[start:]


def _check(check_id: str, label: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"id": check_id, "label": label, "passed": bool(passed), "detail": detail}


# ---------------------------------------------------------------------------
# Deterministic validation
# ---------------------------------------------------------------------------


def run_validation_checks(
    finding: Finding,
    asset: Asset,
    workspace: Path,
    *,
    verification: bool = False,
) -> dict[str, Any]:
    """Evaluate a finding against authorised local evidence only."""
    key = str((finding.details or {}).get("remediation_key") or infer_remediation_key(finding) or "unknown")
    checks: list[dict[str, Any]] = []
    limitations: list[str] = []
    files_checked: list[str] = []
    condition_present: bool | None = None
    classification = "not_tested"

    if key in {"dependency_upgrade", "unused_dependency"}:
        files_checked = ["requirements.txt", "app.py"]
        component = (finding.component or "").lower()
        installed = parse_requirements(workspace).get(component)
        fixed = finding.fixed_version or "0"
        imports = imported_modules(workspace)
        module_name = IMPORT_NAMES.get(component, component)
        imported = module_name in imports
        affected = _version_lt(installed, fixed) if installed else None
        checks.append(_check("manifest_pin", f"{finding.component} is pinned in requirements.txt", installed is not None, f"Observed pin: {installed or 'not present'}."))
        checks.append(
            _check(
                "affected_version",
                f"Installed version is inside the affected range (< {fixed})",
                affected is True,
                f"Installed {installed or 'unknown'}; fixed {fixed}; catalog result: {'affected' if affected else 'not affected' if affected is False else 'unparseable'}.",
            )
        )
        checks.append(_check("import_reachable", f"{module_name} is imported by the service entrypoint", imported, "Static AST import reachability across app.py."))
        if installed is None:
            classification = "false_positive" if not verification else "mitigated"
            condition_present = False
        elif affected is False:
            classification = "mitigated" if verification else "false_positive"
            condition_present = False
        elif affected is True and imported:
            classification = "confirmed"
            condition_present = True
        elif affected is True and not imported:
            classification = "mitigated" if verification else "false_positive"
            condition_present = False
        else:
            classification = "inconclusive"
        limitations = [
            "Static import reachability is used. Dynamic imports and runtime call paths are not evaluated.",
            "Package code is not installed or executed in this workspace check.",
        ]
    elif key in {"s3_public_acl", "sg_open_ssh", "iam_wildcard"}:
        files_checked = ["infra/main.tf"]
        text = read_text(workspace / "infra" / "main.tf")
        if not text:
            return _not_tested("The declared infrastructure file is missing from the workspace.")
        if key == "s3_public_acl":
            block = _resource_block(text, "aws_s3_bucket", "customer_data")
            present = bool(re.search(r'acl\s*=\s*"public-read(?:-write)?"', block))
            checks.append(_check("bucket_acl_private", "S3 bucket ACL is not public", not present, "aws_s3_bucket.customer_data ACL evaluated in infra/main.tf."))
            condition_present = present
            classification = "confirmed" if present else ("mitigated" if verification else "false_positive")
        elif key == "sg_open_ssh":
            block = _resource_block(text, "aws_security_group_rule", "edge_ssh")
            open_cidr = bool(re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"', block))
            ssh = bool(re.search(r"from_port\s*=\s*22\b", block)) and bool(re.search(r"to_port\s*=\s*22\b", block))
            present = open_cidr and ssh
            checks.append(_check("ssh_restricted", "SSH ingress is restricted to the management CIDR", not open_cidr, "aws_security_group_rule.edge_ssh cidr_blocks evaluated."))
            checks.append(_check("ssh_port_detected", "TCP 22 is present in the rule", ssh, "Port range evaluated from the resource block."))
            condition_present = present
            classification = "confirmed" if present else ("mitigated" if verification else "false_positive")
        else:
            block = _resource_block(text, "aws_iam_policy", "ci_deployer")
            wildcard_action = bool(re.search(r'"Action"\s*:\s*"\*"', block))
            wildcard_resource = bool(re.search(r'"Resource"\s*:\s*"\*"', block))
            present = wildcard_action and wildcard_resource
            checks.append(_check("iam_no_wildcard", "CI deployer policy has no wildcard action and resource", not present, "aws_iam_policy.ci_deployer policy document evaluated."))
            condition_present = present
            classification = "confirmed" if present else ("mitigated" if verification else "false_positive")
        limitations = ["Validation evaluates the authorised workspace snapshot. Live cloud drift is not queried."]
    elif key == "tls_verify":
        files_checked = ["app.py"]
        source = read_text(workspace / "app.py")
        if not source:
            return _not_tested("The declared application entrypoint is missing from the workspace.")
        present = bool(re.search(r"verify\s*=\s*False", source))
        checks.append(_check("tls_verification_enabled", "Outbound requests enable TLS certificate verification", not present, "Static inspection of requests.get call in app.py."))
        condition_present = present
        classification = "confirmed" if present else ("mitigated" if verification else "false_positive")
        limitations = ["Static source inspection only. No outbound network request is made."]
    elif key == "ai_tool_scope":
        meta = asset.metadata_json or {}
        tools = [str(t) for t in meta.get("tools", [])]
        human_approval = bool(meta.get("human_approval_for_high_impact", False))
        high_tools = sorted({t for t in tools if t in HIGH_IMPACT_TOOLS or t.startswith(("write_", "delete_", "execute_"))})
        exposed = bool(high_tools) and not human_approval
        checks.append(_check("least_privilege_tools", "Agent tools are limited to least privilege", not bool(high_tools), f"Tools observed: {', '.join(tools) or 'none'}."))
        checks.append(_check("human_oversight", "High-impact tools require human approval", human_approval, f"High-impact tools: {', '.join(high_tools) or 'none'}."))
        condition_present = exposed
        classification = "potentially_exploitable" if exposed else "mitigated"
        limitations = ["Configuration review only. No prompt-injection payload is sent to the model or agent."]
    elif key == "azure_tls":
        meta = asset.metadata_json or {}
        minimum = str(meta.get("tls_minimum", ""))
        present = minimum in {"1.0", "1.1"}
        checks.append(_check("storage_tls_minimum", "Storage account requires TLS 1.2 or higher", not present, f"Observed minimum TLS version: {minimum or 'unknown'}."))
        condition_present = present
        classification = "confirmed" if present else ("mitigated" if verification else "false_positive")
        limitations = ["Validation evaluates the imported configuration snapshot. Live Azure Resource Manager state is not queried."]
    elif key == "gcp_iam_owner":
        meta = asset.metadata_json or {}
        role = str(meta.get("role", ""))
        present = role == "roles/owner"
        checks.append(_check("least_privilege_role", "Service account does not hold the primitive Owner role", not present, f"Observed role binding: {role or 'unknown'}."))
        condition_present = present
        classification = "confirmed" if present else ("mitigated" if verification else "false_positive")
        limitations = ["Validation evaluates the imported IAM snapshot. Live GCP IAM state is not queried."]
    else:
        return _not_tested("No deterministic validator exists for this finding type. It requires manual or live-cloud validation.")

    return {
        "classification": classification,
        "checks": checks,
        "limitations": limitations,
        "evidence": {
            "workspace": str(workspace.name),
            "files_checked": files_checked,
            "condition_present": condition_present,
            "verification": verification,
            "captured_at": utcnow().isoformat(),
        },
        "condition_present": condition_present,
    }


def _not_tested(reason: str) -> dict[str, Any]:
    return {
        "classification": "not_tested",
        "checks": [],
        "limitations": [reason],
        "evidence": {"files_checked": [], "condition_present": None, "captured_at": utcnow().isoformat()},
        "condition_present": None,
    }


def validate_finding(
    db: Session,
    *,
    finding: Finding,
    asset: Asset,
    executed_by: str,
    workflow_id: int | None = None,
    context: str = "validation",
) -> ValidationRun:
    started = utcnow()
    workspace, relative = workspace_from_asset(asset)
    if workspace is None:
        result = _not_tested("The asset is not linked to an authorised local validation workspace.")
    else:
        result = run_validation_checks(finding, asset, workspace, verification=(context == "verification"))
        result["evidence"]["workspace"] = relative
    classification = result["classification"]
    finished = utcnow()
    run = ValidationRun(
        tenant_id=finding.tenant_id,
        finding_id=finding.id,
        workflow_id=workflow_id,
        mode="deterministic_static_and_config",
        status="completed",
        classification=classification,
        checks=result["checks"],
        evidence=result["evidence"],
        limitations=result["limitations"],
        sandbox={"isolated": True, "production_write": False, "network_calls": "none by harness"} if workspace else {},
        started_at=started,
        finished_at=finished,
        executed_by=executed_by,
    )
    db.add(run)
    db.flush()
    if context == "validation":
        finding.validation_status = classification
        finding.validated_at = finished
        if classification == "false_positive":
            finding.status = "false_positive"
            finding.resolved_at = finished
        elif finding.status == "false_positive" and classification != "false_positive":
            finding.status = "open"
            finding.resolved_at = None
            finding.verified_at = None
        finding.evidence = list(finding.evidence or []) + [
            {
                "type": "validation",
                "validation_run_id": run.id,
                "classification": classification,
                "source": "RAT Flea CoadBeat deterministic validator",
                "captured_at": finished.isoformat(),
            }
        ]
    return run


# ---------------------------------------------------------------------------
# Trusted remediation templates
# ---------------------------------------------------------------------------


def infer_remediation_key(finding: Finding) -> str | None:
    details = finding.details or {}
    if details.get("remediation_key"):
        return str(details["remediation_key"])
    component = (finding.component or "").lower()
    if component == "requests":
        return "dependency_upgrade"
    if component == "pyyaml":
        return "unused_dependency"
    if component == "support-llm-copilot" or finding.category == "ai":
        return "ai_tool_scope"
    return None


def _template(key: str, finding: Finding, asset: Asset) -> dict[str, Any]:
    component = finding.component or ""
    installed = finding.installed_version or ""
    fixed = finding.fixed_version or ""
    if key == "dependency_upgrade":
        old_line = f"{component}=={installed}"
        new_line = f"{component}=={fixed}"
        return {
            "key": key,
            "title": f"Upgrade {component} from {installed} to {fixed}",
            "proposal_type": "dependency",
            "root_cause": f"The declared dependency {component}=={installed} is inside the affected range for {finding.cve or 'the reported vulnerability'} and is imported by the service entrypoint.",
            "proposed_change": f"Pin {component} to the vendor-fixed version {fixed} in requirements.txt. No application code change is needed for this reachability path.",
            "expected_improvement": f"Removes the vulnerable {component} version from the deployed dependency set and resolves the reported CVE condition.",
            "operational_impact": "Low. Patch-level upgrade of an HTTP client library; run the full test suite and monitor outbound proxy behaviour after deploy.",
            "blast_radius": "low",
            "blast_count": 1,
            "verification_plan": f"Confirm requirements.txt pins {component}=={fixed}; run functional and TLS regression checks in the sandbox; re-validate the original dependency condition after implementation.",
            "rollback_plan": f"Restore the previous requirements.txt with {component}=={installed} and redeploy the last known-good artifact.",
            "edits": [{"path": "requirements.txt", "find": old_line, "replace": new_line}],
        }
    if key == "s3_public_acl":
        return {
            "key": key,
            "title": "Remove public-read ACL from the customer data bucket",
            "proposal_type": "cloud_config",
            "root_cause": "The Terraform-managed S3 bucket sets a canned public-read ACL, which grants anonymous read access to stored customer records.",
            "proposed_change": 'Change `acl = "public-read"` to `acl = "private"` in the aws_s3_bucket.customer_data resource.',
            "expected_improvement": "Removes anonymous access to sensitive objects. Public access is denied at the bucket ACL layer.",
            "operational_impact": "Medium. Any website or partner that reads objects anonymously will fail until it uses signed URLs or an approved CDN origin access identity.",
            "blast_radius": "medium",
            "blast_count": 2,
            "verification_plan": "Confirm the bucket ACL is private in the workspace snapshot; run terraform plan in the approved pipeline; verify anonymous access is denied after apply.",
            "rollback_plan": "Revert the single-line Terraform change in version control and re-apply the previous plan if an approved anonymous consumer is identified.",
            "edits": [{"path": "infra/main.tf", "find": 'acl    = "public-read"', "replace": 'acl    = "private"'}],
        }
    if key == "sg_open_ssh":
        return {
            "key": key,
            "title": "Restrict SSH ingress on the edge gateway to the management network",
            "proposal_type": "network",
            "root_cause": "The edge gateway security group allows TCP 22 from 0.0.0.0/0, exposing administrative SSH to the internet.",
            "proposed_change": 'Replace the ingress CIDR 0.0.0.0/0 with the corporate management range 10.20.0.0/16.',
            "expected_improvement": "Removes internet-wide SSH reachability from the gateway while keeping approved management access.",
            "operational_impact": "Medium. Engineers who connect from outside the management network must use the approved bastion or VPN.",
            "blast_radius": "medium",
            "blast_count": 2,
            "verification_plan": "Confirm the ingress CIDR is restricted in the workspace snapshot; run terraform plan; verify SSH from an unauthorised address is blocked after apply.",
            "rollback_plan": "Restore the previous security group rule from version control if an approved management path is broken.",
            "edits": [{"path": "infra/main.tf", "find": 'cidr_blocks       = ["0.0.0.0/0"]', "replace": 'cidr_blocks       = ["10.20.0.0/16"]'}],
        }
    if key == "iam_wildcard":
        return {
            "key": key,
            "title": "Scope the CI deployer IAM policy to artifact publishing only",
            "proposal_type": "iam",
            "root_cause": "The ci_deployer policy grants Action '*' on Resource '*'. A compromised CI job could administer the entire account.",
            "proposed_change": "Replace the wildcard statement with s3:PutObject on the artifact bucket and ecr:PutImage on the payments repository.",
            "expected_improvement": "Reduces the CI identity from account-wide administrator to artifact publishing only, shrinking the blast radius of a pipeline compromise.",
            "operational_impact": "High. Pipelines that use this role for other actions will fail until each required permission is added explicitly to the policy.",
            "blast_radius": "high",
            "blast_count": 4,
            "verification_plan": "Confirm no wildcard action or resource remains; run the deployment pipeline in a non-production account; verify each pipeline step succeeds with the scoped policy.",
            "rollback_plan": "Restore the previous policy document from the reviewed commit and re-attach it to the ci_deployer role.",
            "edits": [
                {
                    "path": "infra/main.tf",
                    "find": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
                    "replace": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","ecr:PutImage"],"Resource":["arn:aws:s3:::rf-artifacts/*","arn:aws:ecr:us-east-1:123456789012:repository/payments-api"]}]}',
                }
            ],
        }
    if key == "tls_verify":
        return {
            "key": key,
            "title": "Enable TLS certificate verification for outbound status calls",
            "proposal_type": "code",
            "root_cause": "fetch_status calls requests.get with verify=False, disabling certificate validation and enabling man-in-the-middle interception.",
            "proposed_change": "Set verify=True in the requests.get call inside app.py.",
            "expected_improvement": "Restores certificate validation for outbound HTTPS calls so a forged upstream certificate is rejected.",
            "operational_impact": "Low. If the upstream uses a private CA, install the CA bundle in the trust store rather than disabling verification.",
            "blast_radius": "low",
            "blast_count": 1,
            "verification_plan": "Confirm verify=False is absent; run the unit regression test that asserts requests.get receives verify=True; re-validate after implementation.",
            "rollback_plan": "Revert the one-line change in app.py and redeploy the prior build if an approved private-CA trust path must be configured first.",
            "edits": [{"path": "app.py", "find": "verify=False", "replace": "verify=True"}],
        }
    if key == "ai_tool_scope":
        return {
            "key": key,
            "title": "Remove high-impact tools from the support copilot or add human approval",
            "proposal_type": "ai_governance",
            "root_cause": "The support copilot agent can call execute_sql and send_email without human approval. A successful prompt injection could read or change data and send messages.",
            "proposed_change": "Remove execute_sql from the tool allowlist, replace send_email with a draft-only tool, and require human approval for every high-impact tool invocation.",
            "expected_improvement": "Limits agent actions to read-only knowledge search and drafts, with human oversight for any externally visible action.",
            "operational_impact": "Medium. Support agents lose direct database execution and automatic email sending; use approved runbooks for those tasks.",
            "blast_radius": "medium",
            "blast_count": 2,
            "verification_plan": "Review the tool allowlist and approval gate configuration; run an authorised tabletop prompt-injection test in a non-production agent; confirm high-impact tools are unavailable.",
            "rollback_plan": "Restore the previous agent tool configuration only with a documented risk exception and Security Architect approval.",
            "edits": [],
        }
    if key == "azure_tls":
        return {
            "key": key,
            "title": "Require TLS 1.2 as the minimum version on the Azure storage account",
            "proposal_type": "cloud_config",
            "root_cause": "The storage account accepts TLS 1.0 and 1.1, which use deprecated cipher suites and are not permitted by the data protection policy.",
            "proposed_change": "Set minimumTlsVersion to TLS1_2 on the analytics storage account.",
            "expected_improvement": "Rejects legacy TLS handshakes and brings storage traffic in line with the minimum transport policy.",
            "operational_impact": "Medium. Legacy clients that cannot negotiate TLS 1.2 will fail to connect.",
            "blast_radius": "medium",
            "blast_count": 2,
            "verification_plan": "Confirm minimumTlsVersion is TLS1_2 after the change; verify a TLS 1.2 client succeeds and a TLS 1.0 client is rejected.",
            "rollback_plan": "Restore the previous minimumTlsVersion setting through the approved change window if a critical legacy consumer is identified.",
            "edits": [],
        }
    if key == "gcp_iam_owner":
        return {
            "key": key,
            "title": "Replace the Owner role on the dev service account with least privilege",
            "proposal_type": "iam",
            "root_cause": "The dev compute service account holds roles/owner at project level, allowing it to change IAM, billing and all project resources.",
            "proposed_change": "Remove roles/owner and grant only roles/logging.logWriter and roles/storage.objectViewer for the approved dev workload.",
            "expected_improvement": "Prevents a compromised dev workload from escalating to project ownership.",
            "operational_impact": "Medium. The dev workload may require additional narrow roles for its specific tasks.",
            "blast_radius": "medium",
            "blast_count": 2,
            "verification_plan": "Confirm the service account has no Owner binding and the workload still passes its smoke test with the scoped roles.",
            "rollback_plan": "Re-grant the previous role binding only with a time-bound exception approved by the Security Architect.",
            "edits": [],
        }
    raise RemediationTemplateError(f"No trusted remediation template exists for '{key}'.")


def build_proposal_data(finding: Finding, asset: Asset) -> dict[str, Any]:
    key = infer_remediation_key(finding)
    if not key:
        raise RemediationTemplateError("No remediation template is mapped to this finding.")
    if key == "unused_dependency" and finding.validation_status == "false_positive":
        raise RemediationTemplateError("Validation classified this finding as a false positive. No remediation is required.")
    data = _template(key, finding, asset)
    data["patch_diff"] = ""
    data["affected_resources"] = [asset.name] + [f"workspace/{edit['path']}" for edit in data["edits"]]
    data["required_approvals"] = ["remediation_approver"]
    data["auto_testable"] = bool(data["edits"])
    return data


def render_diff(workspace: Path, edits: list[dict[str, Any]]) -> str:
    chunks: list[str] = []
    for edit in edits:
        path = safe_join(workspace, edit["path"])
        original = read_text(path).splitlines(keepends=True)
        updated = read_text(path).replace(edit["find"], edit["replace"]).splitlines(keepends=True)
        rel = edit["path"]
        chunks.extend(difflib.unified_diff(original, updated, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=2))
    return "".join(chunks)


def apply_edits(workspace: Path, edits: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Apply exact single-occurrence replacements with rollback on failure."""
    originals: list[tuple[Path, str]] = []
    changed: list[str] = []
    try:
        for edit in edits:
            path = safe_join(workspace, edit["path"])
            original = read_text(path)
            find = str(edit["find"])
            replace = str(edit["replace"])
            occurrences = original.count(find)
            if occurrences != 1:
                raise RemediationTemplateError(f"Expected exactly one match in {edit['path']}, found {occurrences}. The target may have drifted.")
            originals.append((path, original))
            path.write_text(original.replace(find, replace), encoding="utf-8")
            changed.append(edit["path"])
    except Exception:
        for path, original in originals:
            path.write_text(original, encoding="utf-8")
        raise
    return {"changed": changed, "originals": [str(p) for p, _ in originals]}


def _safe_env() -> dict[str, str]:
    keep = {"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP", "HOME", "USERPROFILE"}
    env = {k: v for k, v in os.environ.items() if k in keep}
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1", "NO_PROXY": "*", "HTTP_PROXY": "", "HTTPS_PROXY": ""})
    return env


def _run_sandbox_tests(sandbox: Path, scope: str) -> subprocess.CompletedProcess:
    settings = get_settings()
    if settings.sandbox_mode == "docker":
        cmd = [
            "docker", "run", "--rm", "--network", settings.sandbox_network,
            "--memory=256m", "--cpus=1", "--read-only", "--tmpfs", "/tmp:size=64m",
            "-v", f"{sandbox.resolve()}:/work:ro", "-w", "/work",
            settings.sandbox_docker_image, "python", "-I", "test_app.py", scope,
        ]
        cwd = None
    else:
        cmd = [sys.executable, "-I", "test_app.py", scope]
        cwd = str(sandbox)
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=_safe_env() if cwd else None,
        capture_output=True,
        text=True,
        timeout=SANDBOX_TIMEOUT_SECONDS,
        check=False,
    )


def run_sandbox_test(
    *,
    finding: Finding,
    asset: Asset,
    workspace: Path,
    workspace_relative: str,
    proposal_data: dict[str, Any],
) -> dict[str, Any]:
    """Apply edits in a disposable copy, run tests and verification checks, then destroy it."""
    key = proposal_data["key"]
    edits = proposal_data.get("edits", [])
    started = utcnow()
    sandbox = Path(tempfile.mkdtemp(prefix="coadbeat-sandbox-")) / "sample-app"
    result: dict[str, Any] = {
        "status": "failed",
        "key": key,
        "started_at": started.isoformat(),
        "finished_at": None,
        "tests": [],
        "verification": {},
        "changes_applied": [],
        "sandbox": {
            "isolation": "docker_container" if get_settings().sandbox_mode == "docker" else "disposable_directory_process",
            "production_write_access": False,
            "network_credentials_provided": False,
            "timeout_seconds": SANDBOX_TIMEOUT_SECONDS,
            "workspace_removed": False,
            "notice": "Process-level isolation for trusted synthetic tests. Not a hostile-code security boundary.",
        },
    }
    try:
        if not edits:
            result["status"] = "not_testable"
            result["tests"].append({"name": "sandbox_precondition", "passed": False, "detail": "This proposal has no deterministic code or configuration patch. Use the manual verification plan."})
            return result
        shutil.copytree(workspace, sandbox)
        applied = apply_edits(sandbox, edits)
        result["changes_applied"] = applied["changed"]
        if key in {"dependency_upgrade", "tls_verify"}:
            scope = "dependency" if key == "dependency_upgrade" else "tls"
            completed = _run_sandbox_tests(sandbox, scope)
            lines = [line for line in (completed.stdout or "").splitlines() if line.strip()]
            for line in lines:
                if line.startswith("PASS "):
                    result["tests"].append({"name": line[5:], "passed": True, "detail": "Regression test passed in the disposable workspace."})
            if completed.returncode != 0:
                result["tests"].append(
                    {
                        "name": "regression_suite",
                        "passed": False,
                        "detail": f"Exit code {completed.returncode}: {((completed.stderr or completed.stdout or 'test failure').strip())[:600]}",
                    }
                )
        validation = run_validation_checks(finding, asset, sandbox, verification=True)
        result["verification"] = {
            "classification": validation["classification"],
            "condition_present": validation["condition_present"],
            "checks": validation["checks"],
            "limitations": validation["limitations"],
            "evidence": validation["evidence"],
        }
        tests_ok = all(t["passed"] for t in result["tests"]) if result["tests"] else True
        verified = validation["classification"] == "mitigated" and validation["condition_present"] is False
        result["status"] = "passed" if tests_ok and verified else "failed"
    except subprocess.TimeoutExpired:
        result["status"] = "failed"
        result["tests"].append({"name": "sandbox_timeout", "passed": False, "detail": f"Sandbox exceeded {SANDBOX_TIMEOUT_SECONDS}s and was terminated."})
    except Exception as exc:  # noqa: BLE001 - failure is recorded as evidence
        result["status"] = "failed"
        result["tests"].append({"name": "sandbox_error", "passed": False, "detail": f"{type(exc).__name__}: {exc}"})
    finally:
        shutil.rmtree(sandbox.parent, ignore_errors=True)
        result["sandbox"]["workspace_removed"] = not sandbox.parent.exists()
        result["finished_at"] = utcnow().isoformat()
    return result


def run_readonly_regression(finding: Finding, asset: Asset, workspace: Path, key: str) -> dict[str, Any]:
    """Re-run checks and trusted tests on a disposable copy of the current workspace."""
    sandbox = Path(tempfile.mkdtemp(prefix="coadbeat-verify-")) / "sample-app"
    result: dict[str, Any] = {"tests": [], "verification": {}, "status": "failed", "workspace_removed": False}
    try:
        shutil.copytree(workspace, sandbox)
        if key in {"dependency_upgrade", "tls_verify"}:
            scope = "dependency" if key == "dependency_upgrade" else "tls"
            completed = _run_sandbox_tests(sandbox, scope)
            for line in (completed.stdout or "").splitlines():
                if line.startswith("PASS "):
                    result["tests"].append({"name": line[5:], "passed": True, "detail": "Regression test passed on the implemented workspace."})
            if completed.returncode != 0:
                result["tests"].append({"name": "regression_suite", "passed": False, "detail": f"Exit code {completed.returncode}: {((completed.stderr or completed.stdout or 'test failure').strip())[:600]}"})
        validation = run_validation_checks(finding, asset, sandbox, verification=True)
        result["verification"] = {
            "classification": validation["classification"],
            "condition_present": validation["condition_present"],
            "checks": validation["checks"],
            "limitations": validation["limitations"],
            "evidence": validation["evidence"],
        }
        tests_ok = all(t["passed"] for t in result["tests"]) if result["tests"] else True
        result["status"] = "passed" if tests_ok and validation["classification"] == "mitigated" and validation["condition_present"] is False else "failed"
    except subprocess.TimeoutExpired:
        result["tests"].append({"name": "verification_timeout", "passed": False, "detail": f"Verification exceeded {SANDBOX_TIMEOUT_SECONDS}s and was terminated."})
    except Exception as exc:  # noqa: BLE001
        result["tests"].append({"name": "verification_error", "passed": False, "detail": f"{type(exc).__name__}: {exc}"})
    finally:
        shutil.rmtree(sandbox.parent, ignore_errors=True)
        result["workspace_removed"] = not sandbox.parent.exists()
    return result
