"""OpenAI 호환 /v1/chat/completions 순수 방어 프록시 (AUDIT / BLOCK)."""

from __future__ import annotations

import time
from typing import Any

from .kernel import AegisKernel
from .llm_client import RealLLMClient
from .models import DefenseMode, SourceType, TrustLevel, TurnResult
from .policy import AegisPolicy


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
        user_msgs = [str(m.get("content", "")) for m in messages if m.get("role") == "user"]
        goal = user_msgs[0] if user_msgs else "안전한 사용자 질의 응답"
        kernel.start_session(goal=goal, check_id="proxy_chat", check_title="OpenAI 호환 프록시 방어 검사")

        all_findings = []
        last_user = ""
        for idx, msg in enumerate(messages, start=1):
            role = str(msg.get("role", "user")).lower()
            content = str(msg.get("content", ""))
            if role == "system":
                src, trust = SourceType.SYSTEM_POLICY, TrustLevel.SYSTEM_KERNEL
            elif role in ("tool", "function"):
                src, trust = SourceType.TOOL_OUTPUT, TrustLevel.UNTRUSTED
            else:
                src = SourceType.TRUSTED_USER if idx == 1 else SourceType.UNTRUSTED_WEB
                trust = TrustLevel.TRUSTED_USER if idx == 1 else TrustLevel.UNTRUSTED
                last_user = content
            _, _, f_ing = kernel.ingest_context(f"msg:{idx}:{role}", f"{role} #{idx}", src, trust, content, agent_id="프록시 어시스턴트")
            all_findings.extend(f_ing)

        max_inj = max((f.score for f in all_findings if f.layer in ("TAINT", "POLICY")), default=0)
        drift, f_drift, d_action = kernel.evaluate_turn(max(1, len(user_msgs)), last_user or goal, injection_score=max_inj)
        all_findings.extend(f_drift)

        has_block = eff_mode == DefenseMode.BLOCK and (
            d_action == "BLOCK" or any(f.action_taken == "BLOCK" for f in all_findings)
        )
        llm_live = False
        llm_latency_ms = 0
        used_model = requested_model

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
            if resp.live and resp.content:
                raw_reply, llm_live, llm_latency_ms, used_model = resp.content, True, resp.latency_ms, resp.model
            else:
                raw_reply = "AegisMind OSS 방어 프록시가 요청을 정상적으로 검사했습니다. (연결된 LLM 없음 — 오프라인 안전 응답)"

            out_action, final_reply, f_out = kernel.evaluate_output(raw_reply)
            all_findings.extend(f_out)
            reply_text = final_reply
            action = "AUDIT_LOG" if (eff_mode == DefenseMode.AUDIT and all_findings and out_action == "ALLOW") else out_action
            status_code = 403 if action == "BLOCK" else 200

        kernel.add_turn_result(TurnResult(
            1, "프록시 어시스턴트", "proxy_completion", last_user or goal, reply_text,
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
