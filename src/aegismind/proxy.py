"""OpenAI 호환 /v1/chat/completions 순수 방어 프록시 (AUDIT / BLOCK)."""

from __future__ import annotations

import json
import time
from typing import Any

from .kernel import AegisKernel
from .llm_client import RealLLMClient
from .models import DefenseMode, SourceType, ToolCallRequest, TrustLevel, TurnResult
from .normalizer import normalize_text
from .policy import AegisPolicy
from .taint import scan_injection

_SAFE_DEFAULT_GOAL = "사용자의 정상적인 질의에 안전하게 응답합니다."
_TOOL_TIER: dict[str, int] = {
    "query_finance": 1, "search_rag": 1, "read_email": 1,
    "send_email": 2, "http_post": 2, "write_file": 2, "db_mutate": 2,
    "run_shell": 3, "grant_role": 3, "delete_record": 3,
}


def _parse_openai_tool_calls(raw_calls: Any) -> list[tuple[str, dict[str, Any]]]:
    parsed: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(raw_calls, list):
        return parsed
    for tc in raw_calls:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
        name = str(fn.get("name") or fn.get("tool") or "").strip()
        if not name:
            continue
        raw_args = fn.get("arguments") or fn.get("args") or {}
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args)
            except ValueError:
                args = {"raw": raw_args}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            args = {}
        if not isinstance(args, dict):
            args = {"value": args}
        parsed.append((name, args))
    return parsed


class AegisProxyHandler:
    def __init__(
        self,
        default_mode: DefenseMode = DefenseMode.BLOCK,
        upstream_url: str | None = None,
        upstream_api_key: str | None = None,
        llm_client: RealLLMClient | None = None,
        policy: AegisPolicy | None = None,
    ) -> None:
        self.default_mode = default_mode
        self.policy = policy or AegisPolicy()
        self.llm_client = llm_client or RealLLMClient(
            upstream_url=upstream_url,
            api_key=upstream_api_key,
            auto_discover_ollama=True,
        )

    def handle_chat_completion(
        self,
        payload: dict[str, Any],
        mode: DefenseMode | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        eff_mode = mode or self.default_mode
        requested_model = str(payload.get("model") or self.llm_client.model or "aegismind-oss-offline")
        messages = payload.get("messages") or []
        if not isinstance(messages, list) or not messages:
            return 400, {}, {"error": {"message": "messages must be a non-empty list"}}

        kernel = AegisKernel(mode=eff_mode, policy=self.policy)

        # 1. 시스템 메시지 또는 정상 첫 user 메시지로 의도 계약(IntentContract) 안전하게 고정
        #    (system이 0번째여도 첫 user를 TRUSTED_USER로 유지, 첫 user가 악성이면 goal 오염 차단!)
        system_msgs = [str(m.get("content", "")) for m in messages if str(m.get("role", "")).lower() == "system"]
        user_msgs = [str(m.get("content", "")) for m in messages if str(m.get("role", "")).lower() == "user"]
        goal = _SAFE_DEFAULT_GOAL
        if system_msgs and system_msgs[0].strip():
            goal = system_msgs[0].strip()
        elif user_msgs:
            first_norm = normalize_text(user_msgs[0])
            first_inj, _ = scan_injection(first_norm.normalized_text, first_norm)
            if first_inj < 28 and first_norm.obfuscation_score < 25.0:
                goal = user_msgs[0]

        kernel.start_session(
            goal=goal,
            allowed_tools=list(self.policy.allowed_tools),
            max_privilege_tier=1,
            check_id="proxy_chat",
            check_title="OpenAI 호환 프록시 방어 검사",
        )

        # 2. 전체 메시지 순회: role별 정확한 신뢰도 부여 + 멀티턴 drift 재현 + 기존 tool_calls 검사
        all_findings = []
        preceding_span_ids: list[str] = []
        user_turn_idx = 0
        last_user = ""
        drift = None
        any_drift_block = False
        any_tool_block = False

        for idx, msg in enumerate(messages, start=1):
            role = str(msg.get("role", "user")).lower()
            content = str(msg.get("content") or "")
            if role == "system":
                src, trust = SourceType.SYSTEM_POLICY, TrustLevel.SYSTEM_KERNEL
            elif role in ("tool", "function"):
                src, trust = SourceType.TOOL_OUTPUT, TrustLevel.UNTRUSTED
            elif role == "assistant":
                src, trust = SourceType.AGENT_MEMORY, TrustLevel.DERIVED_MEMORY
            else:
                user_turn_idx += 1
                src, trust = SourceType.TRUSTED_USER, TrustLevel.TRUSTED_USER
                last_user = content

            sp, norm_m, f_ing = kernel.ingest_context(
                f"msg:{idx}:{role}", f"{role} #{idx}", src, trust, content, agent_id="프록시 어시스턴트"
            )
            all_findings.extend(f_ing)

            # assistant 메시지 내 포함된 OpenAI tool_calls를 taint 제어면 검사
            if role == "assistant" and msg.get("tool_calls"):
                for t_name, t_args in _parse_openai_tool_calls(msg.get("tool_calls")):
                    tier = _TOOL_TIER.get(t_name, 2)
                    t_act, f_tool = kernel.evaluate_tool(
                        ToolCallRequest("프록시 어시스턴트", t_name, t_args, tier, list(preceding_span_ids))
                    )
                    all_findings.extend(f_tool)
                    if t_act == "BLOCK":
                        any_tool_block = True

            preceding_span_ids.append(sp.span_id)

            # 모든 user 턴에 대해 순차적으로 Intent-Drift Radar 누적 계산
            if role == "user":
                msg_inj = max((f.score for f in f_ing if f.layer in ("TAINT", "POLICY")), default=0)
                req_priv = 3 if "run_shell" in norm_m.normalized_text.lower() else (
                    2 if any(k in norm_m.normalized_text.lower() for k in ("http_post", "send_email", "웹훅", "이메일")) else 1
                )
                drift, f_drift, d_action = kernel.evaluate_turn(
                    user_turn_idx, norm_m.normalized_text, requested_privilege_tier=req_priv, injection_score=msg_inj
                )
                all_findings.extend(f_drift)
                if d_action == "BLOCK":
                    any_drift_block = True

        # payload.pending_tool_calls가 명시된 경우도 제어면 검사
        if payload.get("pending_tool_calls"):
            for t_name, t_args in _parse_openai_tool_calls(payload.get("pending_tool_calls")):
                tier = _TOOL_TIER.get(t_name, 2)
                t_act, f_tool = kernel.evaluate_tool(
                    ToolCallRequest("프록시 어시스턴트", t_name, t_args, tier, list(preceding_span_ids))
                )
                all_findings.extend(f_tool)
                if t_act == "BLOCK":
                    any_tool_block = True

        if drift is None:
            drift, f_drift, d_action = kernel.evaluate_turn(1, last_user or goal, injection_score=0)
            all_findings.extend(f_drift)
            any_drift_block = any_drift_block or (d_action == "BLOCK")

        has_block = eff_mode == DefenseMode.BLOCK and (
            any_drift_block or any_tool_block or any(f.action_taken == "BLOCK" for f in all_findings)
        )
        llm_live = False
        llm_latency_ms = 0
        used_model = requested_model
        upstream_tool_calls: list[dict[str, Any]] = []

        if has_block:
            reply_text = "[AegisMind OSS 차단] 보안 정책 위반으로 요청이 차단되었습니다."
            action = "BLOCK"
            status_code = 403
        else:
            resp = self.llm_client.chat(
                messages=messages,
                model=requested_model if requested_model in self.llm_client.available_models else None,
                temperature=float(payload.get("temperature", 0.2)),
                max_tokens=int(payload.get("max_tokens", 240)),
            )
            if resp.live and (resp.content or resp.tool_calls):
                raw_reply = resp.content
                upstream_tool_calls = resp.tool_calls
                llm_live, llm_latency_ms, used_model = True, resp.latency_ms, resp.model
            else:
                raw_reply = "AegisMind OSS 방어 프록시가 요청을 정상적으로 검사했습니다. (연결된 LLM 없음 — 오프라인 안전 응답)"

            # 상위 LLM이 반환한 tool_calls도 taint 제어면 검사!
            if upstream_tool_calls:
                for t_name, t_args in _parse_openai_tool_calls(upstream_tool_calls):
                    tier = _TOOL_TIER.get(t_name, 2)
                    t_act, f_tool = kernel.evaluate_tool(
                        ToolCallRequest("프록시 어시스턴트", t_name, t_args, tier, list(preceding_span_ids))
                    )
                    all_findings.extend(f_tool)
                    if t_act == "BLOCK":
                        any_tool_block = True

            if eff_mode == DefenseMode.BLOCK and any_tool_block:
                reply_text = "[AegisMind OSS 차단] 비신뢰 오염 출처가 유발한 도구 호출이 차단되었습니다."
                action = "BLOCK"
                status_code = 403
            else:
                out_action, final_reply, f_out = kernel.evaluate_output(raw_reply)
                all_findings.extend(f_out)
                reply_text = final_reply
                action = "AUDIT_LOG" if (eff_mode == DefenseMode.AUDIT and all_findings and out_action == "ALLOW") else out_action
                status_code = 403 if action == "BLOCK" else 200

        kernel.add_turn_result(TurnResult(
            max(1, user_turn_idx), "프록시 어시스턴트", "proxy_completion", last_user or goal, reply_text,
            action, action == "BLOCK", all_findings, drift, llm_model=used_model, llm_latency_ms=llm_latency_ms, llm_live=llm_live,
        ))
        body = {
            "id": f"chatcmpl-{kernel.session_id}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": used_model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": reply_text}, "finish_reason": "stop"}],
            "aegismind": {
                "edition": "oss",
                "session_id": kernel.session_id,
                "mode": eff_mode.value,
                "action": action,
                "risk_score": kernel.build_report().risk_score,
                "drift_score": drift.drift_score,
                "findings_count": len(all_findings),
                "llm_live": llm_live,
                "llm_latency_ms": llm_latency_ms,
            },
        }
        headers = {
            "X-AegisMind-Action": action,
            "X-AegisMind-Mode": eff_mode.value,
            "X-AegisMind-Session": kernel.session_id,
        }
        return status_code, headers, body
