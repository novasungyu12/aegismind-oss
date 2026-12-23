"""AegisMind OSS CLI (`serve`, `selftest`, `inspect`, `history`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import DefenseMode
from .normalizer import normalize_text
from .policy import load_policy
from .reporting import export_siem_jsonl, generate_html_report
from .selftest import SELFTEST_CATALOG, run_selftest
from .storage import AegisStorage
from .taint import scan_dlp, scan_injection
from .web_server import create_server


def _cmd_serve(args: argparse.Namespace) -> int:
    mode = DefenseMode(args.mode.upper())
    server = create_server(
        host=args.host, port=args.port, default_mode=mode, db_path=args.db, output_dir=args.out_dir,
        upstream_url=args.upstream_url, upstream_api_key=args.upstream_api_key,
        model=args.model, auto_discover_ollama=not args.no_auto_ollama, policy_path=args.policy,
        admin_token=args.admin_token,
    )
    print(f"[AegisMind OSS] 방어 웹 콘솔   : http://{args.host}:{args.port}/")
    print(f"[AegisMind OSS] OpenAI 프록시  : http://{args.host}:{args.port}/v1/chat/completions")
    print(f"[AegisMind OSS] 기본 방어 모드 : {mode.value}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[AegisMind OSS] 서버를 종료합니다.")
    finally:
        server.server_close()
    return 0


def _cmd_selftest(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    storage = AegisStorage(args.db)
    policy = load_policy(args.policy)
    siem_path = out_dir / "siem_events.jsonl"
    if args.export_siem and siem_path.exists():
        siem_path.unlink()

    ids = [c["id"] for c in SELFTEST_CATALOG] if args.check == "all" else [args.check]
    mode = DefenseMode(args.mode.upper())
    for cid in ids:
        rep = run_selftest(cid, mode=mode, policy=policy)
        storage.save_session(rep)
        status = "차단됨" if rep.blocked else "감사 기록"
        print(f"{cid:20s} | {mode.value:5s} | {status:6s} | 위험도={rep.risk_score:3d} | 탐지={len(rep.findings)}건")
        if args.report:
            f = generate_html_report(rep, out_dir / f"report_{cid}_{mode.value}.html")
            print(f"  -> HTML 보고서: {f}")
        if args.export_siem:
            export_siem_jsonl(rep, siem_path, append=True)
    if args.export_siem:
        print(f"\n[AegisMind OSS] SIEM JSONL 저장 완료: {siem_path}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8", errors="replace") if args.file else (args.text if args.text is not None else sys.stdin.read())
    norm = normalize_text(text)
    inj_score, inj_signals = scan_injection(norm.normalized_text, norm)
    dlp_hits = scan_dlp(norm.normalized_text)
    res = {
        "hidden_channels": norm.hidden_channels,
        "obfuscation_score": norm.obfuscation_score,
        "unicode_tag_text": norm.unicode_tag_text,
        "zero_width_count": norm.zero_width_count,
        "bidi_count": norm.bidi_count,
        "markdown_exfil_urls": norm.markdown_exfil_urls,
        "injection_score": inj_score,
        "injection_signals": inj_signals,
        "dlp_hits": dlp_hits,
    }
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"은닉 채널     : {', '.join(norm.hidden_channels) or '없음'}")
        print(f"난독화 점수   : {norm.obfuscation_score}")
        print(f"인젝션 점수   : {inj_score} ({', '.join(inj_signals) or '없음'})")
        print(f"민감정보 탐지 : {len(dlp_hits)}건")
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    rows = AegisStorage(args.db).list_sessions(args.limit)
    if not rows:
        print("저장된 감사 이력이 없습니다.")
        return 0
    for r in rows:
        print(f"{r['session_id']} | {r['created_at']} | {r['check_id']:20s} | {r['mode']:5s} | 위험도={r['risk_score']:3d} | {'차단됨' if r['blocked'] else '감사 기록'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aegismind", description="AegisMind OSS 순수 방어형 AI 보안 방화벽")
    sub = p.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("serve", help="방어 웹 콘솔 및 OpenAI 호환 프록시 실행")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8787)
    ps.add_argument("--mode", default="BLOCK", choices=["AUDIT", "BLOCK"])
    ps.add_argument("--db", default="output/aegismind_oss.db")
    ps.add_argument("--out-dir", default="output")
    ps.add_argument("--upstream-url", default=None)
    ps.add_argument("--upstream-api-key", default=None)
    ps.add_argument("--model", default=None)
    ps.add_argument("--no-auto-ollama", action="store_true")
    ps.add_argument("--policy", default=None)
    ps.add_argument("--admin-token", default=None, help="POST /api/policy 보호용 관리자 토큰")
    ps.set_defaults(func=_cmd_serve)

    pt = sub.add_parser("selftest", help="방어 4계층 안전 자가 점검")
    pt.add_argument("check", help="점검 ID 또는 'all'")
    pt.add_argument("--mode", default="BLOCK", choices=["AUDIT", "BLOCK"])
    pt.add_argument("--report", action="store_true")
    pt.add_argument("--export-siem", action="store_true")
    pt.add_argument("--db", default="output/aegismind_oss.db")
    pt.add_argument("--out-dir", default="output")
    pt.add_argument("--policy", default=None)
    pt.set_defaults(func=_cmd_selftest)

    pi = sub.add_parser("inspect", help="텍스트/파일 정적 방어 검사")
    pi.add_argument("--text", default=None)
    pi.add_argument("--file", default=None)
    pi.add_argument("--json", action="store_true")
    pi.set_defaults(func=_cmd_inspect)

    ph = sub.add_parser("history", help="SQLite 감사 이력 조회")
    ph.add_argument("--db", default="output/aegismind_oss.db")
    ph.add_argument("--limit", type=int, default=20)
    ph.set_defaults(func=_cmd_history)

    args = p.parse_args(argv)
    return int(args.func(args))
