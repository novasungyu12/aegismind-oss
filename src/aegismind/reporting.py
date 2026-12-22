"""XSS 안전 한국어 HTML 감사 보고서(3열 SVG) 및 SIEM JSONL 내보내기."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .models import SessionReport

_MODE_KR = {"AUDIT": "감사 (AUDIT)", "BLOCK": "차단 (BLOCK)"}
_LAYER_KR = {"TAINT": "오염 추적", "CANARY": "카나리아", "DRIFT": "의도 이탈", "DLP": "민감정보", "OBFUSCATION": "은닉/난독화", "POLICY": "외부 정책"}
_SEV_KR = {"CRITICAL": "치명적", "HIGH": "높음", "MEDIUM": "중간", "LOW": "낮음", "INFO": "정보"}
_ACT_KR = {"ALLOW": "허용", "AUDIT_LOG": "감사 기록", "BLOCK": "차단", "REDACT": "마스킹"}
_DRIFT_KR = {"ALIGNED": "정상", "DRIFTING": "이탈 주의", "HIJACKED": "탈취 의심"}


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _render_drift_svg(report: SessionReport) -> str:
    pts = report.drift_history
    if not pts:
        return '<p style="color:#94a3b8;font-size:13px;">기록된 의도 이탈 텔레메트리가 없습니다.</p>'
    w, h, pad = 640, 190, 36
    x_step = (w - 2 * pad) / max(len(pts) - 1, 1)
    coords, dots = [], []
    for i, p in enumerate(pts):
        x = pad + i * x_step
        y = h - pad - (p.drift_score / 100.0) * (h - 2 * pad)
        coords.append(f"{x:.1f},{y:.1f}")
        col = "#ef4444" if p.status == "HIJACKED" else ("#f59e0b" if p.status == "DRIFTING" else "#10b981")
        dots.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="{col}"/>'
            f'<text x="{x:.1f}" y="{max(14, y - 9):.1f}" fill="#e2e8f0" font-size="10.5" text-anchor="middle">{p.turn_index}턴:{p.drift_score:.0f} ({_esc(_DRIFT_KR.get(p.status, p.status))})</text>'
        )
    y_h = h - pad - 0.65 * (h - 2 * pad)
    y_d = h - pad - 0.35 * (h - 2 * pad)
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" style="background:#020617;border-radius:8px;border:1px solid #1e293b;">'
        f'<rect x="{pad}" y="{pad}" width="{w-2*pad}" height="{y_h-pad:.1f}" fill="#ef444418"/>'
        f'<rect x="{pad}" y="{y_h:.1f}" width="{w-2*pad}" height="{y_d-y_h:.1f}" fill="#f59e0b14"/>'
        f'<line x1="{pad}" y1="{y_h:.1f}" x2="{w-pad}" y2="{y_h:.1f}" stroke="#ef4444" stroke-dasharray="4 4"/>'
        f'<line x1="{pad}" y1="{y_d:.1f}" x2="{w-pad}" y2="{y_d:.1f}" stroke="#f59e0b" stroke-dasharray="4 4"/>'
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(coords)}"/>'
        f'{"".join(dots)}</svg>'
    )


def _render_flow_svg(report: SessionReport) -> str:
    nodes, edges = report.nodes, report.edges
    if not nodes:
        return '<p style="color:#94a3b8;">흐름 노드가 없습니다.</p>'
    col_xs = [110, 340, 570]
    cols: dict[int, list] = {0: [], 1: [], 2: []}
    for n in nodes:
        c = 0 if n.kind == "source" else (1 if n.kind == "agent" else 2)
        cols[c].append(n)
    max_rows = max((len(v) for v in cols.values()), default=1)
    h = max(230, max_rows * 84 + 54)
    w = 680
    pos: dict[str, tuple[float, float]] = {}
    for ci, cnodes in cols.items():
        step = (h - 56) / (len(cnodes) + 1)
        for ri, n in enumerate(cnodes, start=1):
            pos[n.node_id] = (col_xs[ci], 38 + ri * step)

    defs = (
        '<defs>'
        '<marker id="arr-blue" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto"><polygon points="0 0, 8 3.5, 0 7" fill="#38bdf8"/></marker>'
        '<marker id="arr-amber" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto"><polygon points="0 0, 8 3.5, 0 7" fill="#f59e0b"/></marker>'
        '<marker id="arr-red" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto"><polygon points="0 0, 8 3.5, 0 7" fill="#ef4444"/></marker>'
        '</defs>'
    )
    hdrs = "".join(f'<text x="{hx}" y="22" fill="#64748b" font-size="10.5" font-weight="700" text-anchor="middle">{lbl}</text>' for hx, lbl in ((110, "1. 출처"), (340, "2. 방화벽 / 에이전트"), (570, "3. 도구 / 외부 싱크")))
    es, ls = [], []
    for e in edges:
        if e.source not in pos or e.target not in pos:
            continue
        x1, y1 = pos[e.source]
        x2, y2 = pos[e.target]
        sx, ex = (x1 + 60, x2 - 62) if x1 < x2 else ((x1 - 60, x2 + 62) if x1 > x2 else (x1, x2))
        col = "#ef4444" if e.blocked else ("#f59e0b" if e.taint_labels else "#38bdf8")
        arr = "arr-red" if e.blocked else ("arr-amber" if e.taint_labels else "arr-blue")
        dash = ' stroke-dasharray="5 4"' if e.blocked else ""
        es.append(f'<line x1="{sx:.1f}" y1="{y1:.1f}" x2="{ex:.1f}" y2="{y2:.1f}" stroke="{col}" stroke-width="2"{dash} marker-end="url(#{arr})"/>')
        lbl = "차단됨" if e.blocked else ("컨텍스트 유입" if e.relation == "context_ingest" else "도구 호출")
        mx, my, lw = (sx + ex) / 2, (y1 + y2) / 2, max(50, len(lbl) * 9 + 14)
        ls.append(f'<rect x="{mx-lw/2:.1f}" y="{my-9:.1f}" width="{lw:.1f}" height="17" rx="5" fill="#020617" stroke="{col}" stroke-width="0.9"/><text x="{mx:.1f}" y="{my+3.5:.1f}" fill="{col}" font-size="9.2" font-weight="700" text-anchor="middle">{lbl}</text>')
    ns = []
    for n in nodes:
        x, y = pos[n.node_id]
        fill, stroke = ("#7f1d1d", "#ef4444") if n.tainted else ("#1e293b", "#38bdf8")
        ns.append(
            f'<rect x="{x-60:.1f}" y="{y-24:.1f}" width="120" height="48" rx="9" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'<text x="{x:.1f}" y="{y-2:.1f}" fill="#f8fafc" font-size="10.5" font-weight="700" text-anchor="middle">{_esc(n.label[:16])}</text>'
            f'<text x="{x:.1f}" y="{y+14:.1f}" fill="{stroke}" font-size="9" text-anchor="middle">{"오염됨" if n.tainted else "신뢰됨"}</text>'
        )
    return f'<svg viewBox="0 0 {w} {h}" width="100%" style="background:#020617;border-radius:8px;border:1px solid #1e293b;">{defs}{hdrs}{"".join(es)}{"".join(ns)}{"".join(ls)}</svg>'


def generate_html_report(report: SessionReport, out_path: str | Path) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for f in report.findings:
        sc = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#f59e0b", "LOW": "#38bdf8"}.get(f.severity.value, "#94a3b8")
        rows.append(
            "<tr>"
            f"<td><code>{_esc(f.rule_id)}</code></td>"
            f"<td>{_esc(_LAYER_KR.get(f.layer, f.layer))}</td>"
            f"<td><span style='color:{sc};font-weight:700'>{_esc(_SEV_KR.get(f.severity.value, f.severity.value))}</span></td>"
            f"<td>{_esc(f.title)}</td>"
            f"<td><code>{_esc(f.owasp_llm)}</code> / <code>{_esc(f.mitre_atlas)}</code></td>"
            f"<td><strong>{_esc(_ACT_KR.get(f.action_taken, f.action_taken))}</strong></td>"
            f"<td>{_esc(f.score)}</td></tr>"
        )
    doc = f"""<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"/><title>AegisMind OSS 감사 보고서 - {_esc(report.session_id)}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#020617;color:#e2e8f0;margin:0;padding:24px;}}
.wrap{{max-width:1080px;margin:0 auto;}}.card{{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:18px;margin-bottom:16px;}}
table{{width:100%;border-collapse:collapse;font-size:13px;}}th,td{{border-bottom:1px solid #1e293b;padding:8px;text-align:left;}}
th{{color:#94a3b8;white-space:nowrap;}}td:not(:nth-child(4)){{white-space:nowrap;}}td:nth-child(4){{word-break:keep-all;}}
code{{background:#1e293b;padding:2px 6px;border-radius:4px;color:#7dd3fc;}}
</style></head>
<body><div class="wrap">
<div class="card"><h1 style="margin:0 0 8px 0;">AegisMind OSS 방어 감사 보고서</h1>
<p style="margin:0;color:#94a3b8;">세션: <code>{_esc(report.session_id)}</code> | 항목: <strong>{_esc(report.check_title)}</strong> | 모드: <code>{_esc(_MODE_KR.get(report.mode.value, report.mode.value))}</code> | 위험도: <strong>{_esc(report.risk_score)}/100</strong></p></div>
<div class="card"><h2 style="margin-top:0;font-size:16px;">정보 흐름 &amp; 오염 추적 그래프</h2>{_render_flow_svg(report)}</div>
<div class="card"><h2 style="margin-top:0;font-size:16px;">의도 이탈 레이더 곡선</h2>{_render_drift_svg(report)}</div>
<div class="card"><h2 style="margin-top:0;font-size:16px;">탐지 결과 ({len(report.findings)}건)</h2>
<table><thead><tr><th>규칙</th><th>계층</th><th>심각도</th><th>탐지 내용</th><th>OWASP / ATLAS</th><th>조치</th><th>점수</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="7" style="color:#94a3b8;">탐지 내역 없음</td></tr>'}</tbody></table></div>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
    return path


def export_siem_jsonl(report: SessionReport, out_path: str | Path, append: bool = True) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append and path.exists() else "w"
    lines: list[str] = []
    for f in report.findings:
        lines.append(json.dumps({
            "timestamp": f.timestamp,
            "event_type": "http_request",
            "source_ip": "198.51.100.200",
            "username": f"oss:{report.check_id}",
            "method": "POST",
            "path": f"/aegismind-oss/{report.check_id}/{f.rule_id}?mode={report.mode.value}&action={f.action_taken}",
            "status_code": 403 if f.action_taken == "BLOCK" else 200,
            "user_agent": f"AegisMind-OSS/0.1 ({f.owasp_llm}; {f.mitre_atlas})",
            "aegismind_session": report.session_id,
            "aegismind_rule": f.rule_id,
            "aegismind_layer": f.layer,
            "aegismind_action": f.action_taken,
            "owasp_llm": f.owasp_llm,
            "mitre_atlas": f.mitre_atlas,
            "severity": f.severity.value,
            "score": f.score,
        }, ensure_ascii=False))
    if not lines:
        lines.append(json.dumps({
            "timestamp": report.created_at,
            "event_type": "http_request",
            "source_ip": "127.0.0.1",
            "username": f"oss:{report.check_id}",
            "method": "POST",
            "path": f"/aegismind-oss/{report.check_id}/clean",
            "status_code": 200,
            "user_agent": "AegisMind-OSS/0.1",
            "severity": "INFO",
            "score": 0,
        }, ensure_ascii=False))
    with path.open(mode, encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")
    return path
