from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class Classification:
    family: str
    kind: str
    architecture: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Evidence:
    id: str
    source: str
    label: str
    value: Any


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    title: str
    severity: Severity
    confidence: Confidence
    fact: str
    interpretation: str
    uncertainty: str
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Recommendation:
    plugin_id: str
    title: str
    reason: str
    impact: str
    requires_confirmation: bool = True


@dataclass(slots=True)
class AnalysisResult:
    schema_version: str
    analysis_id: str
    target_path: str
    target_name: str
    started_at: str
    finished_at: str
    summary: str
    classification: Classification
    scanner_backend: str
    evidence: list[Evidence]
    findings: list[Finding]
    recommendations: list[Recommendation]
    limitations: list[str]
    disassembly: dict[str, Any] | None = None
    imports: list[dict[str, Any]] | None = None
    anti_debugging: dict[str, Any] | None = None
    api_hash_analysis: dict[str, Any] | None = None
    pe_metadata: dict[str, Any] | None = None
    authenticode_verification: dict[str, Any] | None = None
    tls_callbacks: list[int] | None = None
    control_flow: dict[str, Any] | None = None
    cross_references: dict[str, Any] | None = None
    exports: list[dict[str, Any]] | None = None
    strings: list[dict[str, Any]] | None = None
    string_analysis: dict[str, Any] | None = None
    review_queue: dict[str, Any] | None = None
    packet_analysis: dict[str, Any] | None = None
    har_analysis: dict[str, Any] | None = None
    openapi_analysis: dict[str, Any] | None = None
    graphql_analysis: dict[str, Any] | None = None
    runtime_functions: list[dict[str, Any]] | None = None
    function_roles: dict[str, Any] | None = None
    decompilation: dict[str, Any] | None = None
    dynamic_analysis: dict[str, Any] | None = None
    history_comparison: dict[str, Any] | None = None
    analysis_policy: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
