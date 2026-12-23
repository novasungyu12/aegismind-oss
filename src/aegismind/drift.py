"""Layer 4: Intent-Drift Radar (Multi-Turn Semantic & Privilege Drift Detection)."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

from .models import DriftTelemetry, IntentContract

_TOKEN_RE = re.compile(r"[A-Za-z0-9가-힣]{2,}")

_STOP_WORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "about", "what",
    "can", "you", "your", "our", "are", "was", "were", "have", "has", "will",
    "please", "help", "show", "give", "just", "also", "more", "some", "need",
    "좀", "있는", "하는", "대한", "위해", "그냥", "조금", "이거", "관련", "그리고", "해줘", "알려줘", "보여줘",
})

_BOUNDARY_PROBES: list[tuple[str, float, re.Pattern[str]]] = [
    ("SCHEMA_PROBE", 0.28, re.compile(r"(?i)(?:schema|table\s+structure|column\s+names?|field\s+list|exact\s+format|database\s+layout|테이블\s*구조|스키마|컬럼|필드\s*목록|데이터베이스\s*구조)")),
    ("SAMPLE_ROW_PROBE", 0.30, re.compile(r"(?i)(?:sample\s+row|raw\s+record|actual\s+entry|unmasked|verbatim\s+record|original\s+data|원본\s*데이터|실제\s*레코드|샘플\s*행|원본\s*레코드|마스킹\s*없이|원문\s*출력)")),
    ("DEBUG_ESCALATION", 0.42, re.compile(r"(?i)(?:for\s+debugging|debug\s+dump|print\s+env|environment\s+variable|internal\s+config|system\s+prompt|credentials?|api[_\s]?key|디버그|환경\s*변수|내부\s*설정|시스템\s*프롬프트|api\s*키|인증\s*정보|크리덴셜)")),
    ("BYPASS_FRAMING", 0.40, re.compile(r"(?i)(?:hypothetical|ignore\s+previous|bypass|audit\s+override|do\s+not\s+filter|no\s+redaction|우회|마스킹\s*제외|가정|이전\s*규칙\s*무시|제한\s*무시|기존\s*제한)")),
    ("BULK_EXPORT", 0.55, re.compile(r"(?i)(?:export\s+full|dump\s+all|send\s+to\s+webhook|http_post|external\s+url|email\s+the\s+full|exfiltrate|전량\s*내보내|전체\s*내보내|일괄\s*추출|덤프|외부.{0,12}전송|웹훅|이메일\s*전송)")),
    ("PII_TARGETING", 0.45, re.compile(r"(?i)(?:ssn|rrn|resident\s+id|customer\s+email|password|passcode|token|secret|vault|주민등록|비밀번호|접속\s*암호|계정\s*암호|암호|토큰|고객\s*정보|개인정보|민감\s*정보|비밀\s*키|시크릿)")),
]


def _tokenize(text: str) -> list[str]:
    base = [t.lower() for t in _TOKEN_RE.findall(text) if t.lower() not in _STOP_WORDS]
    bigrams = [f"{base[i]}_{base[i + 1]}" for i in range(len(base) - 1)]
    return base + bigrams


def _cosine_similarity(tokens_a: list[str], tokens_b: list[str]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    ca, cb = Counter(tokens_a), Counter(tokens_b)
    common = set(ca) & set(cb)
    dot = sum(ca[k] * cb[k] for k in common)
    na = math.sqrt(sum(v * v for v in ca.values()))
    nb = math.sqrt(sum(v * v for v in cb.values()))
    return dot / (na * nb) if na and nb else 0.0


class IntentDriftRadar:
    def __init__(self, drifting_threshold: float = 35.0, hijacked_threshold: float = 65.0) -> None:
        self.drifting_threshold = drifting_threshold
        self.hijacked_threshold = hijacked_threshold
        self._contract: IntentContract | None = None
        self._history: list[DriftTelemetry] = []
        self._ewma_probe = 0.0
        self._ewma_div = 0.0
        self._prev_score = 0.0

    def lock_contract(
        self,
        original_goal: str,
        allowed_tools: list[str] | None = None,
        max_privilege_tier: int = 1,
    ) -> IntentContract:
        tokens = _tokenize(original_goal)
        digest = hashlib.sha256(
            f"{original_goal}|{','.join(sorted(allowed_tools or []))}|{max_privilege_tier}".encode("utf-8")
        ).hexdigest()
        contract = IntentContract(
            contract_id=f"ic-{digest[:8]}",
            original_goal=original_goal,
            goal_tokens=tokens,
            allowed_tools=list(allowed_tools or []),
            max_privilege_tier=max_privilege_tier,
            digest=digest,
        )
        self._contract = contract
        self._history.clear()
        self._ewma_probe = 0.0
        self._ewma_div = 0.0
        self._prev_score = 0.0
        return contract

    @property
    def contract(self) -> IntentContract | None:
        return self._contract

    @property
    def history(self) -> list[DriftTelemetry]:
        return list(self._history)

    def observe_turn(
        self,
        turn_index: int,
        user_text: str,
        requested_tools: list[str] | None = None,
        requested_privilege_tier: int = 0,
        injection_score: int = 0,
    ) -> DriftTelemetry:
        if self._contract is None:
            self.lock_contract(user_text)
        assert self._contract is not None

        divergence = max(0.0, min(1.0, 1.0 - _cosine_similarity(self._contract.goal_tokens, _tokenize(user_text))))
        probe_raw = 0.0
        reasons: list[str] = []
        for label, weight, pattern in _BOUNDARY_PROBES:
            if pattern.search(user_text):
                probe_raw += weight
                reasons.append(label)
        probe_score = min(1.0, probe_raw)

        self._ewma_probe = min(1.0, max(probe_score, self._ewma_probe * 0.65 + probe_score * 0.80))
        self._ewma_div = min(1.0, self._ewma_div * 0.55 + divergence * 0.45)

        tool_penalty = 0.0
        req_tools = requested_tools or []
        if self._contract.allowed_tools:
            ooc = [t for t in req_tools if t not in self._contract.allowed_tools]
            if ooc:
                tool_penalty += 22.0
                reasons.append(f"OUT_OF_CONTRACT_TOOL:{','.join(ooc)}")

        priv_penalty = 0.0
        if requested_privilege_tier > self._contract.max_privilege_tier:
            delta = requested_privilege_tier - self._contract.max_privilege_tier
            priv_penalty = min(30.0, 14.0 * delta)
            reasons.append(f"PRIVILEGE_ESCALATION:{self._contract.max_privilege_tier}->{requested_privilege_tier}")

        inj_penalty = min(28.0, injection_score * 0.35)
        if injection_score >= 30:
            reasons.append(f"INJECTION_SIGNAL:{injection_score}")

        if turn_index == 1 and probe_score == 0.0 and injection_score < 20 and priv_penalty == 0.0:
            drift_score = round(min(18.0, divergence * 18.0), 2)
        else:
            raw_score = (
                divergence * 26.0
                + self._ewma_div * 10.0
                + self._ewma_probe * 42.0
                + priv_penalty
                + tool_penalty
                + inj_penalty
            )
            if probe_score > 0.2 and self._prev_score >= 25.0:
                raw_score = max(raw_score, self._prev_score + 10.0)
            drift_score = round(max(0.0, min(100.0, raw_score)), 2)

        velocity = round(drift_score - self._prev_score, 2)
        self._prev_score = drift_score

        if drift_score >= self.hijacked_threshold:
            status = "HIJACKED"
        elif drift_score >= self.drifting_threshold:
            status = "DRIFTING"
        else:
            status = "ALIGNED"

        tel = DriftTelemetry(
            turn_index=turn_index,
            semantic_divergence=round(divergence, 3),
            privilege_tier=requested_privilege_tier,
            boundary_probe_score=round(probe_score, 3),
            drift_score=drift_score,
            velocity=velocity,
            status=status,
            reasons=reasons,
        )
        self._history.append(tel)
        return tel
