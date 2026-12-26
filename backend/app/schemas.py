"""Pydantic request models. Responses are explicit dictionaries built by serializers."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=256)
    mfa_code: str | None = Field(default=None, max_length=12)


class MfaVerifyIn(BaseModel):
    mfa_token: str
    code: str = Field(min_length=6, max_length=12)


class PasswordResetRequestIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class PasswordResetConfirmIn(BaseModel):
    token: str = Field(min_length=10, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=8, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class MfaSetupConfirmIn(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class DemoLoginIn(BaseModel):
    role: str = "security_architect"


class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    asset_type: str = Field(min_length=2, max_length=50)
    environment: str = Field(default="production", max_length=30)
    cloud_provider: str = Field(default="on_prem", max_length=30)
    region: str | None = Field(default=None, max_length=60)
    owner: str = Field(default="Unassigned", max_length=160)
    owner_email: str | None = Field(default=None, max_length=254)
    criticality: int | None = Field(default=None, ge=1, le=5)
    internet_exposed: bool | None = None
    data_classification: str | None = Field(default=None, max_length=30)
    business_process: str | None = Field(default=None, max_length=180)
    regulatory_scope: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("data_classification")
    @classmethod
    def _classification(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.lower()
        if value not in {"restricted", "confidential", "internal", "public"}:
            raise ValueError("data_classification must be restricted, confidential, internal or public")
        return value


class AssetUpdate(BaseModel):
    owner: str | None = Field(default=None, max_length=160)
    owner_email: str | None = Field(default=None, max_length=254)
    criticality: int | None = Field(default=None, ge=1, le=5)
    internet_exposed: bool | None = None
    data_classification: str | None = Field(default=None, max_length=30)
    business_process: str | None = Field(default=None, max_length=180)


class FindingCreate(BaseModel):
    code: str | None = Field(default=None, max_length=40)
    title: str = Field(min_length=4, max_length=260)
    description: str = Field(default="", max_length=8000)
    category: str = Field(default="sca", max_length=50)
    source: str = Field(default="manual", max_length=80)
    source_ref: str | None = Field(default=None, max_length=200)
    asset_id: int
    cve: str | None = Field(default=None, max_length=40)
    cwe: str | None = Field(default=None, max_length=40)
    cvss: float | None = Field(default=None, ge=0, le=10)
    epss: float | None = Field(default=None, ge=0, le=1)
    kev: bool | None = None
    component: str | None = Field(default=None, max_length=160)
    installed_version: str | None = Field(default=None, max_length=60)
    fixed_version: str | None = Field(default=None, max_length=60)
    original_severity: Literal["critical", "high", "medium", "low", "informational"] = "medium"
    owner: str | None = Field(default=None, max_length=160)
    remediation_sla_days: int = Field(default=14, ge=1, le=365)
    remediation_key: str | None = Field(default=None, max_length=60)
    details: dict[str, Any] = Field(default_factory=dict)


class FindingUpdate(BaseModel):
    owner: str | None = Field(default=None, max_length=160)
    remediation_sla_days: int | None = Field(default=None, ge=1, le=365)


class WorkflowStartIn(BaseModel):
    finding_id: int
    idempotency_key: str | None = Field(default=None, max_length=120)


class ApprovalDecisionIn(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str | None = Field(default=None, max_length=1000)


class PolicyUpdateIn(BaseModel):
    mode: Literal["learn", "assist", "enforce", "controlled_response"] | None = None
    authorized_assets: list[Any] | None = None
    allowed_actions: list[str] | None = None
    prohibited_actions: list[str] | None = None
    risk_threshold: float | None = Field(default=None, ge=0, le=100)
    approval_required: list[str] | None = None
    execution_window: dict[str, Any] | None = None
    max_blast_radius: int | None = Field(default=None, ge=0, le=25)
    rollback_required: bool | None = None


class KillSwitchIn(BaseModel):
    engaged: bool
    reason: str = Field(min_length=3, max_length=500)


class ThreatModelIn(BaseModel):
    name: str = Field(min_length=3, max_length=180)
    input_text: str = Field(min_length=20, max_length=20000)
    methodology: str = Field(default="STRIDE + MITRE ATT&CK + OWASP", max_length=80)


class ExceptionIn(BaseModel):
    finding_id: int
    reason: str = Field(min_length=20, max_length=2000)
    expires_at: datetime


class ExceptionDecisionIn(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str | None = Field(default=None, max_length=1000)


class ContainmentIn(BaseModel):
    action_key: str = Field(min_length=2, max_length=60)
    justification: str = Field(min_length=10, max_length=2000)


class ReportIn(BaseModel):
    report_type: str = Field(min_length=3, max_length=80)
    format: Literal["pdf", "html", "csv", "json", "sarif"] = "pdf"


class UserCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    email: str = Field(min_length=5, max_length=254)
    role: str
    password: str = Field(min_length=8, max_length=256)


class UserUpdate(BaseModel):
    role: str | None = None
    is_active: bool | None = None


class AgentToggleIn(BaseModel):
    enabled: bool
    reason: str | None = Field(default=None, max_length=500)


class IntegrationSyncIn(BaseModel):
    action: Literal["check", "sync"] = "check"
