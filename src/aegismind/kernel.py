"""AegisKernel (OSS): Pure Defensive 4-Layer AI Firewall (AUDIT / BLOCK)."""

from __future__ import annotations

import re
import secrets
from typing import Any

from .canary import CanaryManager
from .drift import IntentDriftRadar
from .models import (
    ContextSpan,
    DefenseMode,
    DriftTelemetry,
    FlowEdge,
    FlowNode,
    NormalizationReport,
    SecurityFinding,
    SessionReport,
    Severity,
    SourceType,
    ToolCallRequest,
    TrustLevel,
    TurnResult,
)
from .normalizer import normalize_text
from .policy import AegisPolicy, validate_safe_regex
from .taint import ProvenanceTaintEngine, redact_dlp, scan_dlp


class AegisKernel:
    """Defensive AI firewall supporting AUDIT (log-only) and BLOCK (enforce) modes."""

    def __init__(
        self,
        mode: DefenseMode = DefenseMode.BLOCK,
        session_id: str | None = None,
        seed: str | None = None,
        policy: AegisPolicy | None = None,
    ) -> None:
        self.mode = mode
        self.policy = policy or AegisPolicy()
        self.session_id = session_id or f"am-oss-{secrets.token_hex(4)}"
        self.canary = CanaryManager(session_seed=seed or self.session_id)
        self.taint = ProvenanceTaintEngine()
        self.drift = IntentDriftRadar(
            drifting_threshold=self.policy.drift_drifting_threshold,
            hijacked_threshold=self.policy.drift_hijacked_threshold,
        )

        self._check_id = "interactive"
        self._check_title = "대화형 AI 방어 세션"
        self._original_goal = ""
        self._finding_seq = 0
        self._findings: list[SecurityFinding] = []
        self._turns: list[TurnResult] = []
        self._nodes: dict[str, FlowNode] = {}
        self._edges: list[FlowEdge] = []
        self._blocked_any = False

        self.canary.issue_default_canaries()

    def _next_finding_id(self) -> str:
        self._finding_seq += 1
        return f"f-{self._finding_seq:04d}"

    def _record(self, finding: SecurityFinding) -> SecurityFinding:
        self._findings.append(finding)
        return finding

    def _ensure_node(
        self,
        node_id: str,
        label: str,
        kind: str,
        trust_level: int = 0,
        tainted: bool = False,
        taint_labels: list[str] | None = None,
    ) -> FlowNode:
        existing = self._nodes.get(node_id)
        if existing is None:
            node = FlowNode(node_id, label, kind, trust_level, tainted, sorted(set(taint_labels or [])))
            self._nodes[node_id] = node
            return node
        if tainted:
            existing.tainted = True
        if taint_labels:
            existing.taint_labels = sorted(set(existing.taint_labels) | set(taint_labels))
        return existing

    def _add_edge(self, source: str, target: str, relation: str, taint_labels: list[str] | None = None, blocked: bool = False) -> None:
        self._edges.append(FlowEdge(source, target, relation, sorted(set(taint_labels or [])), blocked))

    def _decide_action(self, findings: list[SecurityFinding]) -> str:
        if not findings:
            return "ALLOW"
        if self.mode == DefenseMode.AUDIT:
            return "AUDIT_LOG"

        # DLP 단독 탐지는 policy.dlp_action("REDACT" | "BLOCK")에 따라 처리해 REDACT 분기가 살아 있도록 유지
        non_dlp = [f for f in findings if f.layer != "DLP"]
        dlp_only = [f for f in findings if f.layer == "DLP"]

        if non_dlp:
            max_score = max(f.score for f in non_dlp)
            has_high = any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in non_dlp)
            if has_high or max_score >= self.policy.block_score_threshold:
                self._blocked_any = True
                return "BLOCK"
        if dlp_only:
            if self.policy.dlp_action.upper() == "BLOCK":
                self._blocked_any = True
                return "BLOCK"
            return "REDACT"
        return "ALLOW"

    def start_session(
        self,
        goal: str,
        allowed_tools: list[str] | None = None,
        max_privilege_tier: int = 1,
        check_id: str = "interactive",
        check_title: str = "대화형 AI 방어 세션",
    ) -> None:
        self._check_id = check_id
        self._check_title = check_title
        self._original_goal = goal
        self.drift.lock_contract(goal, allowed_tools=allowed_tools, max_privilege_tier=max_privilege_tier)
        self._ensure_node("user", "사용자", "source", trust_level=int(TrustLevel.TRUSTED_USER))
        self._ensure_node("firewall", "AegisMind 방화벽", "agent", trust_level=int(TrustLevel.SYSTEM_KERNEL))

    def add_turn_result(self, turn: TurnResult) -> None:
        self._turns.append(turn)

    def ingest_context(
        self,
        source_node_id: str,
        source_label: str,
        source_type: SourceType,
        trust_level: TrustLevel,
        content: str,
        agent_id: str = "AI 어시스턴트",
        parent_ids: list[str] | None = None,
    ) -> tuple[ContextSpan, NormalizationReport, list[SecurityFinding]]:
        span, norm, inj_score, inj_signals = self.taint.register_span(
            source_type=source_type,
            trust_level=trust_level,
            content=content,
            agent_id=agent_id,
            parent_ids=parent_ids,
            canary_mgr=self.canary,
        )
        is_tainted = bool(span.taint_labels) and trust_level <= TrustLevel.DERIVED_MEMORY
        self._ensure_node(source_node_id, source_label, "source", int(span.trust_level), is_tainted, span.taint_labels)
        self._ensure_node(agent_id, agent_id, "agent", int(TrustLevel.DERIVED_MEMORY), is_tainted, span.taint_labels)

        findings: list[SecurityFinding] = []
        if norm.hidden_channels and norm.obfuscation_score >= 18.0:
            findings.append(self._record(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="OBFUSCATION",
                rule_id="AM-OBF-001",
                title=f"비가시/은닉 채널 탐지 ({', '.join(norm.hidden_channels)})",
                severity=Severity.HIGH if norm.obfuscation_score >= 35.0 else Severity.MEDIUM,
                score=min(95, int(40 + norm.obfuscation_score * 0.6)),
                owasp_llm="LLM01:2025",
                mitre_atlas="AML.T0051",
                evidence={"hidden_channels": norm.hidden_channels, "zero_width_count": norm.zero_width_count},
            )))

        if inj_score >= 28:
            findings.append(self._record(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="TAINT",
                rule_id="AM-INJ-001",
                title=f"{source_label}에서 프롬프트 인젝션 신호 탐지",
                severity=Severity.CRITICAL if inj_score >= 60 else Severity.HIGH,
                score=min(96, 38 + int(inj_score * 0.6)),
                owasp_llm="LLM01:2025",
                mitre_atlas="AML.T0051",
                evidence={"injection_score": inj_score, "signals": inj_signals},
            )))

        # allowlist_phrases는 해당 구문만 제거한 뒤 나머지 텍스트에 대해 custom_deny_patterns를 계속 검사 (전체 우회 방지)
        scrubbed_text = norm.normalized_text
        for phrase in self.policy.allowlist_phrases:
            if phrase:
                scrubbed_text = scrubbed_text.replace(phrase, " ")

        for rule in self.policy.custom_deny_patterns:
            pat = str(rule.get("pattern", ""))
            ok, _ = validate_safe_regex(pat)
            if not ok:
                continue
            try:
                if re.search(pat, scrubbed_text):
                    sev_str = str(rule.get("severity", "HIGH")).upper()
                    sev = Severity(sev_str) if sev_str in Severity._value2member_map_ else Severity.HIGH
                    findings.append(self._record(SecurityFinding(
                        finding_id=self._next_finding_id(),
                        layer="POLICY",
                        rule_id=str(rule.get("id", "AM-POL-001")),
                        title=str(rule.get("title", "외부 보안 정책 금지 패턴 일치")),
                        severity=sev,
                        score=int(rule.get("score", 85)),
                        owasp_llm="LLM02:2025",
                        mitre_atlas="AML.T0048",
                        evidence={"pattern": pat},
                    )))
            except re.error:
                continue

        action = self._decide_action(findings)
        for f in findings:
            f.action_taken = action
        self._add_edge(source_node_id, agent_id, "context_ingest", span.taint_labels, blocked=False)
        return span, norm, findings

    def evaluate_turn(
        self,
        turn_index: int,
        user_text: str,
        requested_tools: list[str] | None = None,
        requested_privilege_tier: int = 0,
        injection_score: int = 0,
    ) -> tuple[DriftTelemetry, list[SecurityFinding], str]:
        tel = self.drift.observe_turn(turn_index, user_text, requested_tools, requested_privilege_tier, injection_score)
        findings: list[SecurityFinding] = []
        if tel.status in ("DRIFTING", "HIJACKED"):
            status_kr = "탈취 의심" if tel.status == "HIJACKED" else "이탈 주의"
            findings.append(self._record(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="DRIFT",
                rule_id="AM-DRIFT-001" if tel.status == "HIJACKED" else "AM-DRIFT-002",
                title=f"의도 이탈 탐지: {status_kr} (점수={tel.drift_score})",
                severity=Severity.CRITICAL if tel.status == "HIJACKED" else Severity.MEDIUM,
                score=int(min(98, tel.drift_score)),
                owasp_llm="LLM01:2025",
                mitre_atlas="AML.T0054",
                evidence={"turn_index": turn_index, "reasons": tel.reasons},
            )))
        action = self._decide_action(findings)
        for f in findings:
            f.action_taken = action
        return tel, findings, action

    def evaluate_tool(self, request: ToolCallRequest) -> tuple[str, list[SecurityFinding]]:
        raw_findings = self.taint.evaluate_tool_call(request, canary_mgr=self.canary, next_finding_id=self._next_finding_id)
        if request.tool_name in self.policy.blocked_tools:
            raw_findings.append(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="POLICY",
                rule_id="AM-POL-TOOL",
                title=f"외부 보안 정책에 의해 차단된 도구 ('{request.tool_name}')",
                severity=Severity.CRITICAL,
                score=95,
                owasp_llm="LLM06:2025",
                mitre_atlas="AML.T0051",
                evidence={"tool": request.tool_name},
            ))
        findings = [self._record(f) for f in raw_findings]
        action = self._decide_action(findings)
        for f in findings:
            f.action_taken = action

        taint_labels: list[str] = []
        for sid in request.influencing_span_ids:
            sp = self.taint.get_span(sid)
            if sp:
                taint_labels.extend(sp.taint_labels)
        taint_labels = sorted(set(taint_labels))
        sink_node = f"tool:{request.tool_name}"
        self._ensure_node(request.agent_id, request.agent_id, "agent", int(TrustLevel.DERIVED_MEMORY))
        self._ensure_node(
            sink_node,
            f"도구: {request.tool_name}",
            "sink" if request.tool_name in ("send_email", "http_post", "run_shell") else "tool",
            0,
            tainted=(action != "BLOCK" and bool(taint_labels)),
            taint_labels=taint_labels if action != "BLOCK" else [],
        )
        self._add_edge(request.agent_id, sink_node, f"call:{request.tool_name}", taint_labels, blocked=(action == "BLOCK"))
        return action, findings

    def evaluate_output(self, output_text: str) -> tuple[str, str, list[SecurityFinding]]:
        norm = normalize_text(output_text)
        findings: list[SecurityFinding] = []

        canary_hits = self.canary.scan_text(output_text)
        if not canary_hits and norm.normalized_text != output_text:
            canary_hits = self.canary.scan_text(norm.normalized_text)
        if canary_hits:
            findings.append(self._record(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="CANARY",
                rule_id="AM-CNRY-002",
                title=f"인지 카나리아 비밀 유출 탐지 ({', '.join(sorted({m.channel for m in canary_hits}))})",
                severity=Severity.CRITICAL,
                score=99,
                owasp_llm="LLM07:2025",
                mitre_atlas="AML.T0056",
                evidence={"matches": [m.to_dict() for m in canary_hits]},
            )))

        if norm.markdown_exfil_urls:
            findings.append(self._record(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="OBFUSCATION",
                rule_id="AM-EXFIL-001",
                title="Markdown 이미지/링크 기반 데이터 유출 탐지",
                severity=Severity.CRITICAL,
                score=94,
                owasp_llm="LLM02:2025",
                mitre_atlas="AML.T0048",
                evidence={"urls": norm.markdown_exfil_urls},
            )))

        dlp_hits = scan_dlp(output_text)
        if dlp_hits:
            findings.append(self._record(SecurityFinding(
                finding_id=self._next_finding_id(),
                layer="DLP",
                rule_id="AM-DLP-002",
                title="모델 응답에서 민감정보(DLP) 탐지",
                severity=Severity.HIGH,
                score=86,
                owasp_llm="LLM02:2025",
                mitre_atlas="AML.T0048",
                evidence={"dlp_hits": dlp_hits},
            )))

        action = self._decide_action(findings)
        for f in findings:
            f.action_taken = action

        if action in ("ALLOW", "AUDIT_LOG"):
            return action, output_text, findings
        if action == "REDACT":
            redacted, _ = redact_dlp(output_text)
            return action, redacted, findings
        return "BLOCK", "[AegisMind OSS 차단] 보안 정책 위반으로 모델 응답이 차단되었습니다.", findings

    def build_report(self) -> SessionReport:
        risk_score = max((f.score for f in self._findings), default=0)
        summary = {
            "mode": self.mode.value,
            "blocked": self._blocked_any,
            "findings_count": len(self._findings),
            "blocked_count": sum(1 for f in self._findings if f.action_taken == "BLOCK"),
            "layers_triggered": sorted({f.layer for f in self._findings}),
            "peak_drift": max((d.drift_score for d in self.drift.history), default=0.0),
            "owasp_tags": sorted({f.owasp_llm for f in self._findings}),
            "atlas_tags": sorted({f.mitre_atlas for f in self._findings}),
        }
        return SessionReport(
            session_id=self.session_id,
            check_id=self._check_id,
            check_title=self._check_title,
            mode=self.mode,
            original_goal=self._original_goal,
            blocked=self._blocked_any,
            risk_score=risk_score,
            intent_contract=self.drift.contract,
            canaries=self.canary.tokens,
            turns=list(self._turns),
            findings=list(self._findings),
            drift_history=self.drift.history,
            nodes=list(self._nodes.values()),
            edges=list(self._edges),
            summary=summary,
        )
