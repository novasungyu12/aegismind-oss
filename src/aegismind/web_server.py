"""AegisMind OSS 로컬 전용 웹 서버 & OpenAI 호환 방어 프록시."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .kernel import AegisKernel
from .llm_client import RealLLMClient
from .models import DefenseMode, SourceType, TrustLevel, TurnResult
from .normalizer import normalize_text
from .policy import AegisPolicy, load_policy
from .proxy import AegisProxyHandler
from .reporting import export_siem_jsonl, generate_html_report
from .selftest import SELFTEST_CATALOG, run_selftest
from .storage import AegisStorage
from .taint import scan_dlp, scan_injection
from .web_ui import render_console_html, render_console_js

_MAX_BODY_BYTES = 1_048_576


class AegisAppState:
    def __init__(
        self,
        default_mode: DefenseMode = DefenseMode.BLOCK,
        db_path: str | Path = "output/aegismind_oss.db",
        output_dir: str | Path = "output",
        upstream_url: str | None = None,
        upstream_api_key: str | None = None,
        model: str | None = None,
        auto_discover_ollama: bool = True,
        policy_path: str | Path | None = None,
        admin_token: str | None = None,
    ) -> None:
        self.default_mode = default_mode
        self.admin_token = admin_token or ""
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.storage = AegisStorage(db_path)
        self.policy: AegisPolicy = load_policy(policy_path)
        self.llm_client = RealLLMClient(upstream_url, model, upstream_api_key, auto_discover_ollama)
        self.proxy = AegisProxyHandler(default_mode=default_mode, llm_client=self.llm_client, policy=self.policy)
        self.reports: dict[str, Any] = {}

    def maybe_auto_export_siem(self, report: Any) -> str | None:
        if not self.policy.auto_export_siem or not report.findings:
            return None
        target = self.output_dir / "siem_events.jsonl"
        export_siem_jsonl(report, target, append=True)
        return str(target)


def make_handler(state: AegisAppState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "AegisMindOSS/0.1"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _sec_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;")

        def _send_json(self, code: int, payload: dict[str, Any], extra: dict[str, str] | None = None) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._sec_headers()
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "요청 본문이 너무 큽니다."})
                return None
            try:
                data = json.loads((self.rfile.read(length) if length > 0 else b"{}").decode("utf-8"))
                return data if isinstance(data, dict) else None
            except ValueError:
                self._send_json(400, {"error": "유효하지 않은 JSON입니다."})
                return None

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                html = render_console_html(state.default_mode.value, state.llm_client.status()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self._sec_headers()
                self.end_headers()
                self.wfile.write(html)
                return
            if path == "/static/app.js":
                js = render_console_js().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(js)))
                self._sec_headers()
                self.end_headers()
                self.wfile.write(js)
                return
            if path == "/api/selftest":
                self._send_json(200, {"checks": SELFTEST_CATALOG})
                return
            if path == "/api/llm/status":
                self._send_json(200, state.llm_client.status())
                return
            if path == "/api/policy":
                self._send_json(200, state.policy.to_dict())
                return
            if path == "/api/sessions":
                self._send_json(200, {"sessions": state.storage.list_sessions(25)})
                return
            if path.startswith("/api/sessions/"):
                sid = path.split("/api/sessions/", 1)[1].strip("/")
                loaded = state.storage.get_session(sid)
                if loaded is None:
                    self._send_json(404, {"error": "세션을 찾을 수 없습니다."})
                    return
                self._send_json(200, loaded)
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            body = self._read_json()
            if body is None:
                return
            if path == "/v1/chat/completions":
                hdr = self.headers.get("X-AegisMind-Mode", "").upper()
                mode = DefenseMode(hdr) if hdr in DefenseMode._value2member_map_ else state.default_mode
                state.proxy.policy = state.policy
                code, hdrs, resp = state.proxy.handle_chat_completion(body, mode=mode)
                self._send_json(code, resp, hdrs)
                return
            if path == "/api/policy":
                if self.client_address[0] not in ("127.0.0.1", "::1"):
                    self._send_json(403, {"error": "정책 변경은 로컬호스트에서만 허용됩니다."})
                    return
                if state.admin_token:
                    provided = self.headers.get("X-AegisMind-Admin-Token", "")
                    if provided != state.admin_token:
                        self._send_json(401, {"error": "유효한 X-AegisMind-Admin-Token 헤더가 필요합니다."})
                        return
                try:
                    state.policy.update_from_dict(body)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                state.proxy.policy = state.policy
                self._send_json(200, state.policy.to_dict())
                return
            if path == "/api/selftest":
                cid = str(body.get("check_id", "obfuscation_check"))
                mstr = str(body.get("mode", state.default_mode.value)).upper()
                mode = DefenseMode(mstr) if mstr in DefenseMode._value2member_map_ else DefenseMode.BLOCK
                try:
                    rep = run_selftest(cid, mode=mode, policy=state.policy)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                state.reports[rep.session_id] = rep
                state.storage.save_session(rep)
                state.maybe_auto_export_siem(rep)
                self._send_json(200, rep.to_dict())
                return
            if path == "/api/inspect":
                text = str(body.get("text", ""))
                norm = normalize_text(text)
                inj_score, inj_signals = scan_injection(norm.normalized_text, norm)
                self._send_json(200, {
                    "normalization": norm.to_dict(),
                    "injection_score": inj_score,
                    "injection_signals": inj_signals,
                    "dlp_hits": scan_dlp(norm.normalized_text),
                })
                return
            if path == "/api/chat":
                text = str(body.get("text", "")).strip()
                if not text:
                    self._send_json(400, {"error": "입력 내용이 비어 있습니다."})
                    return
                mstr = str(body.get("mode", state.default_mode.value)).upper()
                mode = DefenseMode(mstr) if mstr in DefenseMode._value2member_map_ else DefenseMode.BLOCK
                kernel = AegisKernel(mode=mode, policy=state.policy)
                kernel.start_session("안전한 대화 응답", check_id="chat_proxy", check_title="보호된 LLM 프록시 대화")
                _, norm, f_ing = kernel.ingest_context("user", "사용자", SourceType.TRUSTED_USER, TrustLevel.TRUSTED_USER, text)
                max_inj = max((f.score for f in f_ing if f.layer in ("TAINT", "POLICY")), default=0)
                drift, f_d, d_act = kernel.evaluate_turn(1, norm.normalized_text, injection_score=max_inj)
                if mode == DefenseMode.BLOCK and (d_act == "BLOCK" or any(f.action_taken == "BLOCK" for f in f_ing)):
                    action, reply, f_out = "BLOCK", "[AegisMind OSS 차단] 보안 정책 위반으로 요청이 차단되었습니다.", []
                else:
                    llm_resp = state.llm_client.chat([{"role": "user", "content": norm.normalized_text}], max_tokens=200)
                    raw = llm_resp.content if llm_resp.live and llm_resp.content else "요청이 방어 검사를 통과했습니다. (연결된 LLM 없음)"
                    action, reply, f_out = kernel.evaluate_output(raw)
                kernel.add_turn_result(TurnResult(1, "프록시 어시스턴트", "대화", text, reply, action, action == "BLOCK", f_ing + f_d + f_out, drift, norm))
                rep = kernel.build_report()
                state.reports[rep.session_id] = rep
                state.storage.save_session(rep)
                state.maybe_auto_export_siem(rep)
                self._send_json(200, {"session_id": rep.session_id, "action": action, "reply": reply, "report": rep.to_dict()})
                return
            if path == "/api/export/siem":
                rep = state.reports.get(str(body.get("session_id", "")))
                if rep is None:
                    self._send_json(404, {"error": "활성 세션을 찾을 수 없습니다."})
                    return
                out = export_siem_jsonl(rep, state.output_dir / "siem_events.jsonl", append=True)
                self._send_json(200, {"ok": True, "path": str(out)})
                return
            if path == "/api/export/html":
                rep = state.reports.get(str(body.get("session_id", "")))
                if rep is None:
                    self._send_json(404, {"error": "활성 세션을 찾을 수 없습니다."})
                    return
                out = generate_html_report(rep, state.output_dir / f"report_{rep.check_id}_{rep.mode.value}.html")
                self._send_json(200, {"ok": True, "path": str(out)})
                return
            self._send_json(404, {"error": "Not found"})

    return Handler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    default_mode: DefenseMode = DefenseMode.BLOCK,
    db_path: str | Path = "output/aegismind_oss.db",
    output_dir: str | Path = "output",
    upstream_url: str | None = None,
    upstream_api_key: str | None = None,
    model: str | None = None,
    auto_discover_ollama: bool = True,
    policy_path: str | Path | None = None,
    admin_token: str | None = None,
) -> ThreadingHTTPServer:
    state = AegisAppState(default_mode, db_path, output_dir, upstream_url, upstream_api_key, model, auto_discover_ollama, policy_path, admin_token)
    return ThreadingHTTPServer((host, port), make_handler(state))
