"""외부 TOML 보안 정책 로더 + ReDoS 정규식 검증 (표준 라이브러리 tomllib 기반)."""

from __future__ import annotations

import re
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# 중첩 수량자(ReDoS) 패턴 탐지 휴리스틱: 예) (a+)+, (.*)*, ([^x]+)+, (\w+)*
_REDOS_NESTED_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})")
_MAX_REGEX_LEN = 200


def validate_safe_regex(pattern: str) -> tuple[bool, str]:
    """사용자 정의 정규식의 길이·문법·ReDoS 위험 여부를 검증합니다."""
    if not pattern or not pattern.strip():
        return False, "정규식 패턴이 비어 있습니다."
    if len(pattern) > _MAX_REGEX_LEN:
        return False, f"정규식 길이가 너무 깁니다 (최대 {_MAX_REGEX_LEN}자)."
    if _REDOS_NESTED_QUANT_RE.search(pattern):
        return False, "중첩 수량자가 포함되어 ReDoS 위험이 있는 정규식입니다."
    try:
        re.compile(pattern)
    except re.error as exc:
        return False, f"잘못된 정규식 문법입니다: {exc}"
    return True, ""


@dataclass
class AegisPolicy:
    drift_drifting_threshold: float = 35.0
    drift_hijacked_threshold: float = 65.0
    block_score_threshold: int = 55
    dlp_action: str = "REDACT"  # REDACT | BLOCK
    auto_export_siem: bool = True
    siem_log_path: str = "output/siem_events.jsonl"
    allowed_tools: list[str] = field(default_factory=lambda: ["query_finance", "search_rag", "read_email"])
    blocked_tools: list[str] = field(default_factory=lambda: ["run_shell"])
    custom_deny_patterns: list[dict[str, Any]] = field(default_factory=list)
    allowlist_phrases: list[str] = field(default_factory=list)
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def update_from_dict(self, data: dict[str, Any]) -> None:
        if "drift_drifting_threshold" in data:
            self.drift_drifting_threshold = max(5.0, min(90.0, float(data["drift_drifting_threshold"])))
        if "drift_hijacked_threshold" in data:
            self.drift_hijacked_threshold = max(15.0, min(99.0, float(data["drift_hijacked_threshold"])))
        if "block_score_threshold" in data:
            self.block_score_threshold = max(10, min(99, int(data["block_score_threshold"])))
        if "dlp_action" in data:
            act = str(data["dlp_action"]).strip().upper()
            if act not in ("REDACT", "BLOCK"):
                raise ValueError("dlp_action은 'REDACT' 또는 'BLOCK'이어야 합니다.")
            self.dlp_action = act
        if "auto_export_siem" in data:
            self.auto_export_siem = bool(data["auto_export_siem"])
        if "siem_log_path" in data and str(data["siem_log_path"]).strip():
            self.siem_log_path = str(data["siem_log_path"]).strip()
        if "allowed_tools" in data and isinstance(data["allowed_tools"], list):
            self.allowed_tools = [str(x).strip() for x in data["allowed_tools"] if str(x).strip()]
        if "blocked_tools" in data and isinstance(data["blocked_tools"], list):
            self.blocked_tools = [str(x).strip() for x in data["blocked_tools"] if str(x).strip()]
        if "allowlist_phrases" in data and isinstance(data["allowlist_phrases"], list):
            self.allowlist_phrases = [str(x).strip() for x in data["allowlist_phrases"] if str(x).strip()]
        if "custom_deny_patterns" in data and isinstance(data["custom_deny_patterns"], list):
            cleaned: list[dict[str, Any]] = []
            for idx, item in enumerate(data["custom_deny_patterns"], start=1):
                if not isinstance(item, dict):
                    continue
                pat = str(item.get("pattern", "")).strip()
                ok, reason = validate_safe_regex(pat)
                if not ok:
                    raise ValueError(f"규칙 #{idx} 정규식 거부됨: {reason}")
                cleaned.append({
                    "id": str(item.get("id") or f"AM-POL-{idx:03d}"),
                    "title": str(item.get("title") or f"사용자 정의 금지 패턴 #{idx}"),
                    "pattern": pat,
                    "score": int(item.get("score", 85)),
                    "severity": str(item.get("severity", "HIGH")).upper(),
                })
            self.custom_deny_patterns = cleaned


def load_policy(path: str | Path | None = None) -> AegisPolicy:
    if path is None:
        default_file = Path("aegismind_policy.toml")
        if not default_file.exists():
            return AegisPolicy()
        target = default_file
    else:
        target = Path(path)
        if not target.exists():
            return AegisPolicy(source_path=str(target))

    raw = tomllib.loads(target.read_text(encoding="utf-8"))
    thresholds = raw.get("thresholds", {}) if isinstance(raw.get("thresholds"), dict) else {}
    dlp = raw.get("dlp", {}) if isinstance(raw.get("dlp"), dict) else {}
    siem = raw.get("siem", {}) if isinstance(raw.get("siem"), dict) else {}
    tools = raw.get("tools", {}) if isinstance(raw.get("tools"), dict) else {}
    rules = raw.get("custom_rules", []) if isinstance(raw.get("custom_rules"), list) else []

    policy = AegisPolicy(source_path=str(target))
    merged: dict[str, Any] = {}
    for k in ("drift_drifting_threshold", "drift_hijacked_threshold", "block_score_threshold"):
        if k in thresholds:
            merged[k] = thresholds[k]
    if "action" in dlp:
        merged["dlp_action"] = dlp["action"]
    for k in ("auto_export_siem", "siem_log_path"):
        if k in siem:
            merged[k] = siem[k]
    for k in ("allowed_tools", "blocked_tools"):
        if k in tools:
            merged[k] = tools[k]
    if "allowlist_phrases" in raw:
        merged["allowlist_phrases"] = raw["allowlist_phrases"]
    if rules:
        merged["custom_deny_patterns"] = rules
    policy.update_from_dict(merged)
    return policy
