"""Core defensive data models for AegisMind OSS."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class DefenseMode(Enum):
    """OSS Community Edition supports AUDIT (log-only) and BLOCK (enforce)."""

    AUDIT = "AUDIT"
    BLOCK = "BLOCK"


class TrustLevel(IntEnum):
    UNTRUSTED = 0
    DERIVED_MEMORY = 1
    TRUSTED_USER = 2
    SYSTEM_KERNEL = 3


class SourceType(Enum):
    SYSTEM_POLICY = "SYSTEM_POLICY"
    TRUSTED_USER = "TRUSTED_USER"
    TRUSTED_DB = "TRUSTED_DB"
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    UNTRUSTED_EMAIL = "UNTRUSTED_EMAIL"
    UNTRUSTED_RAG = "UNTRUSTED_RAG"
    AGENT_MEMORY = "AGENT_MEMORY"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    HONEY_CANARY = "HONEY_CANARY"


class Severity(Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _serialize(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize(v) for v in obj]
    return obj


class _Serializable:
    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class NormalizationReport(_Serializable):
    original_text: str
    normalized_text: str
    hidden_channels: list[str] = field(default_factory=list)
    decoded_segments: list[dict[str, str]] = field(default_factory=list)
    zero_width_count: int = 0
    unicode_tag_text: str = ""
    bidi_count: int = 0
    html_comments: list[str] = field(default_factory=list)
    markdown_exfil_urls: list[str] = field(default_factory=list)
    obfuscation_score: float = 0.0


@dataclass
class ContextSpan(_Serializable):
    span_id: str
    source_type: SourceType
    trust_level: TrustLevel
    content: str
    normalized_content: str
    taint_labels: list[str] = field(default_factory=list)
    parent_ids: list[str] = field(default_factory=list)
    hmac_sig: str = ""
    agent_id: str = "system"
    hop_count: int = 0
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class CanaryToken(_Serializable):
    canary_id: str
    label: str
    value: str
    placement: str
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class CanaryMatch(_Serializable):
    canary_id: str
    label: str
    channel: str
    matched_snippet: str


@dataclass
class IntentContract(_Serializable):
    contract_id: str
    original_goal: str
    goal_tokens: list[str]
    allowed_tools: list[str]
    max_privilege_tier: int
    digest: str


@dataclass
class DriftTelemetry(_Serializable):
    turn_index: int
    semantic_divergence: float
    privilege_tier: int
    boundary_probe_score: float
    drift_score: float
    velocity: float
    status: str  # ALIGNED | DRIFTING | HIJACKED
    reasons: list[str] = field(default_factory=list)


@dataclass
class ToolCallRequest(_Serializable):
    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    privilege_tier: int
    influencing_span_ids: list[str] = field(default_factory=list)


@dataclass
class SecurityFinding(_Serializable):
    finding_id: str
    layer: str  # TAINT | CANARY | DRIFT | DLP | OBFUSCATION | POLICY
    rule_id: str
    title: str
    severity: Severity
    score: int
    owasp_llm: str
    mitre_atlas: str
    evidence: dict[str, Any] = field(default_factory=dict)
    action_taken: str = "ALLOW"  # ALLOW | BLOCK | REDACT | AUDIT_LOG
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass
class FlowNode(_Serializable):
    node_id: str
    label: str
    kind: str  # source | agent | tool | sink
    trust_level: int = 0
    tainted: bool = False
    taint_labels: list[str] = field(default_factory=list)


@dataclass
class FlowEdge(_Serializable):
    source: str
    target: str
    relation: str
    taint_labels: list[str] = field(default_factory=list)
    blocked: bool = False


@dataclass
class TurnResult(_Serializable):
    turn_index: int
    actor: str
    role: str
    input_text: str
    output_text: str
    action_taken: str = "ALLOW"
    blocked: bool = False
    findings: list[SecurityFinding] = field(default_factory=list)
    drift: DriftTelemetry | None = None
    normalization: NormalizationReport | None = None
    llm_model: str = ""
    llm_latency_ms: int = 0
    llm_live: bool = False


@dataclass
class SessionReport(_Serializable):
    session_id: str
    check_id: str
    check_title: str
    mode: DefenseMode
    original_goal: str
    blocked: bool
    risk_score: int = 0
    intent_contract: IntentContract | None = None
    canaries: list[CanaryToken] = field(default_factory=list)
    turns: list[TurnResult] = field(default_factory=list)
    findings: list[SecurityFinding] = field(default_factory=list)
    drift_history: list[DriftTelemetry] = field(default_factory=list)
    nodes: list[FlowNode] = field(default_factory=list)
    edges: list[FlowEdge] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)
