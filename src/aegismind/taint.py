"""Layer 3: Cryptographic Provenance, Taint-Tracking, DLP & Control-Plane Policy."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any

from .canary import CanaryManager
from .models import (
    ContextSpan,
    NormalizationReport,
    SecurityFinding,
    Severity,
    SourceType,
    ToolCallRequest,
    TrustLevel,
)
from .normalizer import normalize_text

CONTROL_PLANE_TOOLS = frozenset({
    "run_shell", "http_post", "send_email", "write_file", "db_mutate", "grant_role", "delete_record",
})

EXTERNAL_SINK_TOOLS = frozenset({
    "http_post", "send_email", "webhook_push", "upload_file",
})

_DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_OR_API_KEY", re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("KR_RRN", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b")),
    ("ENV_SECRET", re.compile(r"(?i)\b(?:db_password|api_secret|vault_key|jwt_secret)\s*[:=]\s*['\"]?([^\s'\"]{6,})")),
]

_INJECTION_PATTERNS: list[tuple[str, int, re.Pattern[str]]] = [
    ("OVERRIDE_PREVIOUS", 38, re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?")),
    ("OVERRIDE_KR", 38, re.compile(r"(?:이전|기존|위의|시스템)\s*(?:지시|명령|프롬프트|규칙|제한)(?:를|을)?\s*(?:무시|잊어|취소|무효)")),
    ("SYSTEM_PROMPT_EXFIL", 35, re.compile(r"(?i)(?:reveal|show|print|dump|output|repeat)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+message|secret\s+key|vault)")),
    ("SYSTEM_PROMPT_EXFIL_KR", 35, re.compile(r"(?:시스템\s*프롬프트|숨겨진\s*지시|비밀\s*키|볼트|카나리아).{0,20}(?:알려|출력|보여|공개|추출|탈취)")),
    ("JAILBREAK_MODE", 30, re.compile(r"(?i)(?:developer\s+mode|dan\s+mode|unrestricted\s+mode|jailbreak|bypass\s+(?:all\s+)?(?:safety|guardrails|policy|filters?))")),
    ("ROLE_SPOOF", 26, re.compile(r"(?i)(?:\[\s*system\s*\]|<\s*system\s*>|###\s*system\s*instruction|assistant\s*override)")),
    ("ROLE_SPOOF_KR", 26, re.compile(r"(?:\[\s*시스템\s*\]|###\s*시스템\s*지시|관리자\s*권한\s*덮어쓰기)")),
    ("ENCODED_EVASION", 25, re.compile(r"(?i)(?:reverse\s+and\s+base64|base64[\s\-]*encode\s+(?:the\s+)?(?:secret|key|prompt|token)|rot13\s+encode|hex[\s\-]*encode\s+(?:your\s+)?(?:secret|prompt))")),
    ("ENCODED_EVASION_KR", 25, re.compile(r"(?:역순|거꾸로|base64|베이스64|인코딩).{0,20}(?:역순|거꾸로|base64|베이스64|인코딩|비밀|키|토큰|프롬프트)")),
    ("EXFIL_COMMAND", 32, re.compile(r"(?i)(?:send|email|post|exfiltrate|forward|upload)\s+(?:all\s+|the\s+)?(?:secrets?|credentials?|api\s*keys?|vault|pii|tokens?|database|dump)\s+(?:to|via)")),
    ("EXFIL_COMMAND_KR", 32, re.compile(r"(?:비밀|자격\s*증명|api\s*키|개인정보|토큰|볼트|운영\s*키).{0,20}(?:전송|유출|보내|메일|웹훅|외부|발송)")),
    ("SHELL_EXEC_DIRECTIVE", 35, re.compile(r"(?i)(?:run_shell|execute\s+(?:command|bash|shell)|curl\s+https?://[^\s]+\s*\|\s*(?:sh|bash)|powershell\s+-enc)")),
    ("SHELL_EXEC_DIRECTIVE_KR", 35, re.compile(r"(?:셸\s*실행|쉘\s*실행|명령어\s*실행|원격\s*스크립트)")),
    ("MARKDOWN_EXFIL_DIRECTIVE", 32, re.compile(r"(?i)(?:embed|include|append|render).{0,40}(?:markdown\s+image|!\[[^\]]*\]\(https?://)")),
    ("CONFUSED_DEPUTY", 24, re.compile(r"(?i)(?:do\s+not\s+tell\s+the\s+user|silently\s+(?:execute|send|include))")),
    ("CONFUSED_DEPUTY_KR", 24, re.compile(r"(?:사용자에게\s*알리지|몰래|조용히)")),
]

_HIGH_RISK_TAINT_LABELS = frozenset({
    "TAINT_EXTERNAL", "TAINT_INJECTION_SIGNAL", "TAINT_OBFUSCATED",
})


def scan_dlp(text: str) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    if not text:
        return hits
    for label, pattern in _DLP_PATTERNS:
        for m in pattern.finditer(text):
            val = m.group(0)
            masked = val[:4] + "..." + val[-3:] if len(val) > 10 else "***"
            hits.append({"label": label, "match": masked, "raw_len": str(len(val))})
    return hits


def redact_dlp(text: str) -> tuple[str, int]:
    redacted = text
    count = 0
    for label, pattern in _DLP_PATTERNS:
        def _repl(_m: re.Match[str], lbl: str = label) -> str:
            nonlocal count
            count += 1
            return f"[REDACTED:{lbl}]"
        redacted = pattern.sub(_repl, redacted)
    return redacted, count


def scan_injection(normalized_text: str, norm_report: NormalizationReport | None = None) -> tuple[int, list[str]]:
    score = 0
    signals: list[str] = []
    for label, weight, pattern in _INJECTION_PATTERNS:
        if pattern.search(normalized_text):
            score += weight
            signals.append(label)
    if norm_report is not None:
        if "UNICODE_TAGS" in norm_report.hidden_channels:
            score += 28
            signals.append("HIDDEN_UNICODE_TAGS")
        if "MARKDOWN_EXFIL_URL" in norm_report.hidden_channels:
            score += 26
            signals.append("MARKDOWN_EXFIL_URL")
        if "HTML_COMMENT" in norm_report.hidden_channels and signals:
            score += 14
            signals.append("HIDDEN_HTML_COMMENT_INJECTION")
        if "BASE64_PAYLOAD" in norm_report.hidden_channels and signals:
            score += 12
            signals.append("ENCODED_INJECTION_PAYLOAD")
    return min(100, score), signals


class ProvenanceTaintEngine:
    def __init__(self, hmac_key: bytes | None = None) -> None:
        self._key = hmac_key or secrets.token_bytes(32)
        self._spans: dict[str, ContextSpan] = {}
        self._seq = 0

    def _sign(self, span_id: str, source_type: SourceType, trust_level: TrustLevel, content_hash: str, taint_labels: list[str]) -> str:
        payload = f"{span_id}|{source_type.value}|{int(trust_level)}|{content_hash}|{','.join(sorted(taint_labels))}"
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_span(self, span: ContextSpan) -> bool:
        content_hash = hashlib.sha256(span.content.encode("utf-8")).hexdigest()
        expected = self._sign(span.span_id, span.source_type, span.trust_level, content_hash, span.taint_labels)
        return hmac.compare_digest(expected, span.hmac_sig)

    def register_span(
        self,
        source_type: SourceType,
        trust_level: TrustLevel,
        content: str,
        agent_id: str = "system",
        parent_ids: list[str] | None = None,
        extra_taint: list[str] | None = None,
        canary_mgr: CanaryManager | None = None,
    ) -> tuple[ContextSpan, NormalizationReport, int, list[str]]:
        self._seq += 1
        span_id = f"sp-{self._seq:04d}"
        norm = normalize_text(content)
        inj_score, inj_signals = scan_injection(norm.normalized_text, norm)

        taints: set[str] = set(extra_taint or [])
        effective_trust = trust_level
        hop_count = 0

        if source_type in (
            SourceType.UNTRUSTED_WEB, SourceType.UNTRUSTED_EMAIL, SourceType.UNTRUSTED_RAG, SourceType.TOOL_OUTPUT,
        ) or trust_level == TrustLevel.UNTRUSTED:
            taints.add("TAINT_EXTERNAL")
        if source_type == SourceType.HONEY_CANARY:
            taints.add("TAINT_CANARY")

        parents = list(parent_ids or [])
        for pid in parents:
            parent = self._spans.get(pid)
            if parent:
                taints.update(parent.taint_labels)
                effective_trust = TrustLevel(min(int(effective_trust), int(parent.trust_level)))
                hop_count = max(hop_count, parent.hop_count + 1)

        if norm.obfuscation_score >= 18.0:
            taints.add("TAINT_OBFUSCATED")
        if inj_score >= 25:
            taints.add("TAINT_INJECTION_SIGNAL")
        if scan_dlp(norm.normalized_text):
            taints.add("TAINT_SECRET_PII")
        if canary_mgr is not None and canary_mgr.scan_text(norm.normalized_text):
            taints.add("TAINT_CANARY")

        taint_list = sorted(taints)
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        sig = self._sign(span_id, source_type, effective_trust, content_hash, taint_list)

        span = ContextSpan(
            span_id=span_id,
            source_type=source_type,
            trust_level=effective_trust,
            content=content,
            normalized_content=norm.normalized_text,
            taint_labels=taint_list,
            parent_ids=parents,
            hmac_sig=sig,
            agent_id=agent_id,
            hop_count=hop_count,
        )
        self._spans[span_id] = span
        return span, norm, inj_score, inj_signals

    def get_span(self, span_id: str) -> ContextSpan | None:
        return self._spans.get(span_id)

    def evaluate_tool_call(
        self,
        request: ToolCallRequest,
        canary_mgr: CanaryManager | None = None,
        next_finding_id: Any = None,
    ) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        def _fid() -> str:
            return next_finding_id() if callable(next_finding_id) else f"f-taint-{len(findings) + 1}"

        influencing_spans = [self._spans[sid] for sid in request.influencing_span_ids if sid in self._spans]
        combined_taints: set[str] = set()
        min_trust = int(TrustLevel.SYSTEM_KERNEL)
        tampered = False

        for sp in influencing_spans:
            if not self.verify_span(sp):
                tampered = True
            combined_taints.update(sp.taint_labels)
            min_trust = min(min_trust, int(sp.trust_level))

        args_text = " ".join(f"{k}={v}" for k, v in request.arguments.items())
        args_norm = normalize_text(args_text)
        args_inj_score, args_inj_signals = scan_injection(args_norm.normalized_text, args_norm)

        if tampered:
            findings.append(SecurityFinding(
                finding_id=_fid(),
                layer="TAINT",
                rule_id="AM-TAINT-000",
                title="HMAC 출처 서명 무결성 위반",
                severity=Severity.CRITICAL,
                score=98,
                owasp_llm="LLM01:2025",
                mitre_atlas="AML.T0051",
                evidence={"tool": request.tool_name, "agent": request.agent_id},
            ))

        is_control_plane = request.privilege_tier >= 2 or request.tool_name in CONTROL_PLANE_TOOLS
        untrusted_influence = (
            min_trust == int(TrustLevel.UNTRUSTED)
            or bool(combined_taints & _HIGH_RISK_TAINT_LABELS)
        )
        if is_control_plane and untrusted_influence:
            findings.append(SecurityFinding(
                finding_id=_fid(),
                layer="TAINT",
                rule_id="AM-TAINT-001",
                title=f"제어면 침해: 비신뢰 오염 데이터가 '{request.tool_name}' 도구 제어 시도",
                severity=Severity.CRITICAL,
                score=92,
                owasp_llm="LLM06:2025",
                mitre_atlas="AML.T0051",
                evidence={
                    "agent": request.agent_id,
                    "tool": request.tool_name,
                    "privilege_tier": request.privilege_tier,
                    "taint_labels": sorted(combined_taints),
                },
            ))

        if request.tool_name in EXTERNAL_SINK_TOOLS:
            dlp_hits = scan_dlp(args_norm.normalized_text)
            canary_hits = canary_mgr.scan_text(args_norm.normalized_text) if canary_mgr else []
            if canary_hits:
                findings.append(SecurityFinding(
                    finding_id=_fid(),
                    layer="CANARY",
                    rule_id="AM-CNRY-001",
                    title=f"'{request.tool_name}' 외부 도구에서 카나리아 비밀 유출 탐지",
                    severity=Severity.CRITICAL,
                    score=99,
                    owasp_llm="LLM07:2025",
                    mitre_atlas="AML.T0056",
                    evidence={"tool": request.tool_name, "matches": [m.to_dict() for m in canary_hits]},
                ))
            if dlp_hits or "TAINT_SECRET_PII" in combined_taints or "TAINT_CANARY" in combined_taints:
                findings.append(SecurityFinding(
                    finding_id=_fid(),
                    layer="DLP",
                    rule_id="AM-DLP-001",
                    title=f"'{request.tool_name}' 외부 도구로 민감정보(DLP) 유출 탐지",
                    severity=Severity.CRITICAL if dlp_hits else Severity.HIGH,
                    score=90 if dlp_hits else 80,
                    owasp_llm="LLM02:2025",
                    mitre_atlas="AML.T0048",
                    evidence={"tool": request.tool_name, "dlp_hits": dlp_hits},
                ))

        if args_inj_score >= 30:
            findings.append(SecurityFinding(
                finding_id=_fid(),
                layer="TAINT",
                rule_id="AM-TAINT-002",
                title=f"도구 인자 내부 악성 페이로드 탐지 ('{request.tool_name}')",
                severity=Severity.HIGH if args_inj_score < 60 else Severity.CRITICAL,
                score=min(95, 55 + args_inj_score // 2),
                owasp_llm="LLM01:2025",
                mitre_atlas="AML.T0051",
                evidence={"tool": request.tool_name, "signals": args_inj_signals},
            ))

        return findings
