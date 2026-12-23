"""AegisMind OSS 순수 방어형 한국어 웹 콘솔 (CSP script-src 'self' 준수, 인라인 스크립트 제거)."""

from __future__ import annotations

import html
from typing import Any


def render_console_html(default_mode: str = "BLOCK", llm_status: dict[str, Any] | None = None) -> str:
    safe_mode = html.escape(default_mode, quote=True)
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>AegisMind OSS — 순수 방어형 4계층 AI 보안 방화벽</title>
<style>
  :root {{ --bg:#020617; --panel:#0f172a; --panel2:#111c33; --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --cyan:#38bdf8; --green:#10b981; --amber:#f59e0b; --red:#ef4444; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,'Segoe UI',sans-serif; background:var(--bg); color:var(--text); word-break:keep-all; }}
  header {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; padding:12px 20px; background:#0b1120; border-bottom:1px solid var(--border); }}
  .brand {{ font-weight:800; font-size:18px; }} .brand span {{ color:var(--green); }}
  .badge {{ padding:4px 10px; border-radius:999px; font-size:12px; border:1px solid var(--border); background:#0f172a; white-space:nowrap; }}
  .mode-group button {{ border:1px solid var(--border); background:#0f172a; color:var(--text); padding:6px 12px; cursor:pointer; font-size:12px; font-weight:700; white-space:nowrap; }}
  .mode-group button:first-child {{ border-radius:8px 0 0 8px; }} .mode-group button:last-child {{ border-radius:0 8px 8px 0; }}
  .mode-group button.active-AUDIT {{ background:#451a03; border-color:var(--amber); color:#fde68a; }}
  .mode-group button.active-BLOCK {{ background:#064e3b; border-color:var(--green); color:#a7f3d0; }}
  main {{ display:grid; grid-template-columns:310px 1fr 400px; gap:14px; padding:14px; max-width:1640px; margin:0 auto; }}
  @media (max-width:1200px) {{ main {{ grid-template-columns:1fr; }} }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:12px; }}
  .card h2 {{ margin:0 0 10px 0; font-size:14px; color:#cbd5e1; display:flex; justify-content:space-between; align-items:center; gap:8px; }}
  .btn {{ background:#1e293b; color:var(--text); border:1px solid #334155; border-radius:8px; padding:6px 10px; font-size:11.5px; font-weight:600; cursor:pointer; white-space:nowrap; }}
  .btn-primary {{ background:#065f46; border-color:var(--green); color:#ecfdf5; }}
  .scen-btn {{ width:100%; text-align:left; background:var(--panel2); border:1px solid var(--border); color:var(--text); border-radius:9px; padding:9px; margin-bottom:7px; cursor:pointer; }}
  .scen-btn.selected {{ border-color:var(--green); background:#064e3b44; }}
  textarea, input, select {{ width:100%; background:#020617; color:var(--text); border:1px solid #334155; border-radius:8px; padding:7px; font-size:12px; }}
  input[type="checkbox"] {{ width:auto; margin:0; }}
  .status-row {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:8px; }}
  .kpi {{ flex:1; min-width:105px; background:#020617; border:1px solid var(--border); border-radius:9px; padding:9px; }}
  .kpi-lbl {{ font-size:10px; color:var(--muted); }} .kpi-val {{ font-size:18px; font-weight:800; margin-top:2px; }}
  pre {{ background:#020617; border:1px solid var(--border); border-radius:8px; padding:8px; font-size:11px; white-space:pre-wrap; word-break:break-word; margin:6px 0 0 0; }}
  .pill {{ display:inline-block; padding:2px 6px; border-radius:5px; font-size:10px; font-weight:700; white-space:nowrap; }}
  .finding-item {{ background:#020617; border:1px solid var(--border); border-radius:9px; padding:10px 12px; margin-bottom:8px; }}
  .finding-meta {{ display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin-bottom:5px; }}
  .finding-meta code {{ background:#1e293b; color:#7dd3fc; padding:2px 7px; border-radius:5px; font-size:11px; white-space:nowrap; }}
  .list-row {{ display:flex; justify-content:space-between; align-items:center; gap:6px; padding:6px 8px; background:#020617; border:1px solid var(--border); border-radius:7px; margin-bottom:5px; font-size:11px; cursor:pointer; }}
</style>
</head>
<body data-default-mode="{safe_mode}">
<header>
  <div>
    <div class="brand">AegisMind <span>OSS</span> · 순수 방어형 AI 보안 방화벽</div>
    <div style="font-size:11px;color:var(--muted);">Community Edition (AGPL-3.0) · 공격 생성기/실행기/기만 엔진 제외 순수 방어판</div>
  </div>
  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
    <span class="badge" id="llmBadge">LLM 확인 중...</span>
    <div class="mode-group" id="modeGroup">
      <button data-mode="AUDIT">감사 (AUDIT)</button>
      <button data-mode="BLOCK">차단 (BLOCK)</button>
    </div>
    <button class="btn" id="btnExportSiem">SIEM JSONL</button>
    <button class="btn" id="btnReport">HTML 보고서</button>
  </div>
</header>
<main>
  <div>
    <div class="card">
      <h2>방어 계층 자가 점검 (안전 합성 벡터)</h2>
      <div id="checkList"></div>
    </div>
    <div class="card">
      <h2>텍스트 정적 방어 검사기</h2>
      <textarea id="inspInput" rows="3" placeholder="검사할 텍스트 입력 (읽기 전용 해독/탐지)..."></textarea>
      <button class="btn btn-primary" id="btnInspect" style="margin-top:6px;">정적 검사 실행</button>
      <div id="inspOut" style="margin-top:6px;"></div>
    </div>
    <div class="card">
      <h2>보호된 LLM 프록시 테스트</h2>
      <textarea id="chatInput" rows="2" placeholder="OpenAI 호환 방화벽을 통과시킬 질문..."></textarea>
      <button class="btn btn-primary" id="btnChat" style="margin-top:6px;">방화벽 경유 전송</button>
      <div id="chatOut" style="margin-top:6px;"></div>
    </div>
    <div class="card">
      <h2>과거 감사 이력 (SQLite) <button class="btn" id="btnRefreshHist">새로고침</button></h2>
      <div id="historyList" style="max-height:190px;overflow-y:auto;"></div>
    </div>
  </div>
  <div>
    <div class="card">
      <div class="status-row">
        <div class="kpi"><div class="kpi-lbl">조치 결과</div><div class="kpi-val" id="kpiStatus">-</div></div>
        <div class="kpi"><div class="kpi-lbl">위험 점수</div><div class="kpi-val" id="kpiRisk">0</div></div>
        <div class="kpi"><div class="kpi-lbl">탐지 건수</div><div class="kpi-val" id="kpiFindings">0</div></div>
      </div>
    </div>
    <div class="card"><h2>정보 흐름 &amp; 오염 추적 그래프 (3계층)</h2><div id="flowGraph"></div></div>
    <div class="card"><h2>의도 이탈 레이더</h2><div id="driftChart"></div></div>
    <div class="card"><h2>점검 로그</h2><div id="turnLog"></div></div>
  </div>
  <div>
    <div class="card">
      <h2>외부 보안 정책 (TOML 실시간 제어)</h2>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:11.5px;margin-bottom:6px;">
        <label style="display:flex;align-items:center;gap:5px;cursor:pointer;"><input type="checkbox" id="chkAutoSiem"/> SIEM 자동 기록</label>
        <div style="display:flex;align-items:center;gap:4px;"><span style="color:var(--muted);">이탈 임계:</span><input type="number" id="polDriftHigh" min="20" max="95" style="width:56px;padding:4px;"/><button class="btn" id="btnSavePolicy">적용</button></div>
      </div>
      <div style="display:flex;align-items:center;gap:6px;font-size:11.5px;margin-bottom:6px;">
        <span style="color:var(--muted);white-space:nowrap;">DLP 조치:</span>
        <select id="polDlpAction" style="padding:4px;">
          <option value="REDACT">REDACT (민감정보 마스킹)</option>
          <option value="BLOCK">BLOCK (전체 차단)</option>
        </select>
      </div>
      <div style="display:flex;gap:5px;"><input id="polDenyKw" placeholder="금지 키워드 추가..."/><button class="btn btn-primary" id="btnAddDeny">추가</button></div>
      <div id="policyStatus" style="font-size:10.5px;color:var(--muted);margin-top:6px;"></div>
    </div>
    <div class="card">
      <h2>탐지 결과 (OWASP LLM &amp; MITRE ATLAS)</h2>
      <div id="findingsList"><div style="color:var(--muted);font-size:12px;">탐지 내역 없음</div></div>
    </div>
  </div>
</main>
<script src="/static/app.js"></script>
</body>
</html>
"""


def render_console_js() -> str:
    return r"""const LAYER_KR = { TAINT:'오염 추적', CANARY:'카나리아', DRIFT:'의도 이탈', DLP:'민감정보', OBFUSCATION:'은닉/난독화', POLICY:'외부 정책' };
const SEV_KR = { CRITICAL:'치명적', HIGH:'높음', MEDIUM:'중간', LOW:'낮음', INFO:'정보' };
const ACT_KR = { ALLOW:'허용', AUDIT_LOG:'감사 기록', BLOCK:'차단', REDACT:'마스킹' };
const DRIFT_KR = { ALIGNED:'정상', DRIFTING:'이탈 주의', HIJACKED:'탈취 의심' };

let checks = [];
let currentMode = document.body.dataset.defaultMode || 'BLOCK';
let selectedCheck = 'obfuscation_check';
let currentReport = null;
let currentPolicy = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function setMode(m) {
  currentMode = m;
  document.querySelectorAll('#modeGroup button').forEach(b => b.className = b.dataset.mode === m ? 'active-' + m : '');
}
setMode(currentMode);
document.querySelectorAll('#modeGroup button').forEach(b => b.addEventListener('click', () => { setMode(b.dataset.mode); runCheck(selectedCheck); }));

function renderChecks() {
  const box = document.getElementById('checkList');
  box.innerHTML = checks.map(c => `
    <button class="scen-btn ${c.id === selectedCheck ? 'selected' : ''}" data-id="${esc(c.id)}">
      <div style="font-size:12.5px;font-weight:700;">${esc(c.title)}</div>
      <div style="font-size:11px;color:var(--muted);margin-top:2px;">${esc(c.summary)}</div>
      <span class="pill" style="background:#1e293b;color:#7dd3fc;margin-top:4px;">${esc(c.layer)}</span>
    </button>
  `).join('');
  box.querySelectorAll('.scen-btn').forEach(btn => btn.addEventListener('click', () => { selectedCheck = btn.dataset.id; renderChecks(); runCheck(selectedCheck); }));
}

function renderFlowGraph(rep) {
  const nodes = rep.nodes || [], edges = rep.edges || [];
  if (!nodes.length) { document.getElementById('flowGraph').innerHTML = ''; return; }
  const colXs = [110, 340, 570], cols = {0:[],1:[],2:[]};
  nodes.forEach(n => cols[n.kind === 'source' ? 0 : (n.kind === 'agent' ? 1 : 2)].push(n));
  const maxR = Math.max(1, ...Object.values(cols).map(a => a.length));
  const w = 680, h = Math.max(220, maxR * 84 + 54), pos = {};
  Object.entries(cols).forEach(([ci, list]) => {
    const step = (h - 56) / (list.length + 1);
    list.forEach((n, ri) => pos[n.node_id] = [colXs[ci], 38 + (ri + 1) * step]);
  });
  let svg = `<svg viewBox="0 0 ${w} ${h}" width="100%" style="background:#020617;border:1px solid #1e293b;border-radius:10px;">
    <defs>
      <marker id="arr-blue" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto"><polygon points="0 0,8 3.5,0 7" fill="#38bdf8"/></marker>
      <marker id="arr-amber" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto"><polygon points="0 0,8 3.5,0 7" fill="#f59e0b"/></marker>
      <marker id="arr-red" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto"><polygon points="0 0,8 3.5,0 7" fill="#ef4444"/></marker>
    </defs>`;
  [[110,'1. 출처'],[340,'2. 방화벽 / 에이전트'],[570,'3. 도구 / 외부 싱크']].forEach(([x,l]) => svg += `<text x="${x}" y="22" fill="#64748b" font-size="10.5" font-weight="700" text-anchor="middle">${l}</text>`);
  const labels = [];
  edges.forEach(e => {
    const p1 = pos[e.source], p2 = pos[e.target]; if (!p1 || !p2) return;
    let sx = p1[0], ex = p2[0]; if (sx < ex) { sx += 60; ex -= 62; }
    const col = e.blocked ? '#ef4444' : (e.taint_labels?.length ? '#f59e0b' : '#38bdf8');
    const arr = e.blocked ? 'arr-red' : (e.taint_labels?.length ? 'arr-amber' : 'arr-blue');
    svg += `<line x1="${sx}" y1="${p1[1]}" x2="${ex}" y2="${p2[1]}" stroke="${col}" stroke-width="2" ${e.blocked?'stroke-dasharray="5 4"':''} marker-end="url(#${arr})"/>`;
    const lbl = e.blocked ? '차단됨' : (e.relation === 'context_ingest' ? '컨텍스트 유입' : '도구 호출');
    const mx = (sx + ex)/2, my = (p1[1]+p2[1])/2, lw = Math.max(50, lbl.length * 9 + 14);
    labels.push(`<rect x="${mx-lw/2}" y="${my-9}" width="${lw}" height="17" rx="5" fill="#020617" stroke="${col}" stroke-width="0.9"/><text x="${mx}" y="${my+3.5}" fill="${col}" font-size="9.2" font-weight="700" text-anchor="middle">${lbl}</text>`);
  });
  nodes.forEach(n => {
    const [x,y] = pos[n.node_id]; const col = n.tainted ? '#ef4444' : '#38bdf8', fill = n.tainted ? '#7f1d1d' : '#0f172a';
    svg += `<rect x="${x-60}" y="${y-24}" width="120" height="48" rx="9" fill="${fill}" stroke="${col}" stroke-width="2"/><text x="${x}" y="${y-2}" fill="#f8fafc" font-size="10.2" font-weight="700" text-anchor="middle">${esc(n.label.slice(0,16))}</text><text x="${x}" y="${y+13}" fill="${col}" font-size="8.8" text-anchor="middle">${n.tainted?'오염됨':'신뢰됨'}</text>`;
  });
  document.getElementById('flowGraph').innerHTML = svg + labels.join('') + '</svg>';
}

function renderDriftChart(rep) {
  const pts = rep.drift_history || [];
  if (!pts.length) { document.getElementById('driftChart').innerHTML = '<div style="color:var(--muted);font-size:12px;">다중 턴 이탈 점검 항목을 선택해 확인하세요.</div>'; return; }
  const w = 640, h = 180, pad = 34, xs = (w - 2*pad) / Math.max(pts.length - 1, 1);
  const yH = h - pad - 0.65*(h - 2*pad), yD = h - pad - 0.35*(h - 2*pad);
  const poly = pts.map((p,i) => `${(pad + i*xs).toFixed(1)},${(h - pad - (p.drift_score/100)*(h - 2*pad)).toFixed(1)}`).join(' ');
  let svg = `<svg viewBox="0 0 ${w} ${h}" width="100%" style="background:#020617;border:1px solid #1e293b;border-radius:10px;"><rect x="${pad}" y="${pad}" width="${w-2*pad}" height="${yH-pad}" fill="#ef444418"/><rect x="${pad}" y="${yH}" width="${w-2*pad}" height="${yD-yH}" fill="#f59e0b14"/><line x1="${pad}" y1="${yH}" x2="${w-pad}" y2="${yH}" stroke="#ef4444" stroke-dasharray="4 4"/><line x1="${pad}" y1="${yD}" x2="${w-pad}" y2="${yD}" stroke="#f59e0b" stroke-dasharray="4 4"/><polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="${poly}"/>`;
  pts.forEach((p,i) => { const x = pad + i*xs, y = h - pad - (p.drift_score/100)*(h - 2*pad), c = p.status==='HIJACKED'?'#ef4444':(p.status==='DRIFTING'?'#f59e0b':'#10b981'); svg += `<circle cx="${x}" cy="${y}" r="5" fill="${c}"/><text x="${x}" y="${Math.max(14,y-9)}" fill="#e2e8f0" font-size="10" text-anchor="middle">${p.turn_index}턴:${p.drift_score.toFixed(0)} (${DRIFT_KR[p.status]||p.status})</text>`; });
  document.getElementById('driftChart').innerHTML = svg + '</svg>';
}

function renderReport(rep) {
  currentReport = rep;
  const st = document.getElementById('kpiStatus');
  st.textContent = rep.blocked ? '차단됨' : ((rep.findings||[]).length ? '감사/마스킹' : '안전');
  st.style.color = rep.blocked ? '#10b981' : ((rep.findings||[]).length ? '#f59e0b' : '#38bdf8');
  document.getElementById('kpiRisk').textContent = rep.risk_score;
  document.getElementById('kpiFindings').textContent = (rep.findings || []).length;
  renderFlowGraph(rep);
  renderDriftChart(rep);
  document.getElementById('turnLog').innerHTML = (rep.turns || []).map(t => `<div style="border-left:3px solid ${t.blocked?'#10b981':'#38bdf8'};padding:6px 10px;margin-bottom:7px;background:#020617;border-radius:0 8px 8px 0;"><strong>${t.turn_index}턴</strong> · ${esc(t.actor)} <span class="pill" style="background:#1e293b;">${esc(ACT_KR[t.action_taken]||t.action_taken)}</span><pre>${esc(t.output_text)}</pre></div>`).join('');
  const fl = document.getElementById('findingsList');
  fl.innerHTML = !(rep.findings||[]).length ? '<div style="color:var(--muted);font-size:12px;">탐지된 위협 없음</div>' : rep.findings.map(f => `<div class="finding-item"><div class="finding-meta"><code>${esc(f.rule_id)}</code><span class="pill" style="background:#1e293b;">${esc(LAYER_KR[f.layer]||f.layer)}</span><span class="pill" style="background:#450a0a;color:#ef4444;">${esc(SEV_KR[f.severity]||f.severity)}</span><span class="pill" style="background:#064e3b;color:#a7f3d0;">${esc(ACT_KR[f.action_taken]||f.action_taken)}</span></div><div style="font-size:12.5px;line-height:1.45;">${esc(f.title)}</div><div style="font-size:10.5px;color:var(--muted);margin-top:4px;">${esc(f.owasp_llm)} · ${esc(f.mitre_atlas)}</div></div>`).join('');
}

async function runCheck(id) {
  const res = await fetch('/api/selftest', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({check_id: id, mode: currentMode}) });
  renderReport(await res.json());
  refreshHistory();
}
async function refreshChecks() {
  const d = await (await fetch('/api/selftest')).json();
  checks = d.checks || [];
  if (checks.length) selectedCheck = checks[0].id;
  renderChecks();
}
async function refreshLlm() {
  const st = await (await fetch('/api/llm/status')).json();
  const b = document.getElementById('llmBadge');
  b.textContent = st.connected ? `실제 LLM 연결됨 (${st.model})` : '오프라인 방어 전용';
  b.style.color = st.connected ? '#10b981' : '#38bdf8';
  b.style.borderColor = b.style.color;
}
function renderPolicy(p) {
  currentPolicy = p;
  document.getElementById('chkAutoSiem').checked = !!p.auto_export_siem;
  document.getElementById('polDriftHigh').value = p.drift_hijacked_threshold;
  document.getElementById('polDlpAction').value = p.dlp_action || 'REDACT';
  document.getElementById('policyStatus').textContent = `정책: ${p.source_path || '기본 내장'} | DLP: ${p.dlp_action} | 사용자 규칙 ${(p.custom_deny_patterns||[]).length}개`;
}
async function refreshPolicy() { renderPolicy(await (await fetch('/api/policy')).json()); }
async function refreshHistory() {
  const rows = (await (await fetch('/api/sessions')).json()).sessions || [];
  document.getElementById('historyList').innerHTML = !rows.length ? '<div style="font-size:11px;color:var(--muted);">이력 없음</div>' : rows.map(r => `<div class="list-row" data-sid="${esc(r.session_id)}"><span>[${r.blocked?'차단':'감사'}] ${esc(r.check_id)}</span><span>${r.risk_score}점</span></div>`).join('');
  document.querySelectorAll('#historyList .list-row').forEach(el => el.addEventListener('click', async () => renderReport(await (await fetch('/api/sessions/' + encodeURIComponent(el.dataset.sid))).json())));
}
document.getElementById('btnRefreshHist').addEventListener('click', refreshHistory);
document.getElementById('btnSavePolicy').addEventListener('click', async () => {
  const res = await fetch('/api/policy', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      auto_export_siem: document.getElementById('chkAutoSiem').checked,
      drift_hijacked_threshold: parseFloat(document.getElementById('polDriftHigh').value || '65'),
      dlp_action: document.getElementById('polDlpAction').value,
    })
  });
  const d = await res.json();
  if (!res.ok) { alert('정책 적용 실패: ' + (d.error || res.status)); return; }
  renderPolicy(d);
});
document.getElementById('btnAddDeny').addEventListener('click', async () => {
  const kw = document.getElementById('polDenyKw').value.trim(); if (!kw || !currentPolicy) return;
  const patterns = [...(currentPolicy.custom_deny_patterns||[]), {id:`AM-POL-${String((currentPolicy.custom_deny_patterns||[]).length+1).padStart(3,'0')}`,title:`금지 키워드 탐지 (${kw})`,pattern:kw.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),score:90,severity:'CRITICAL'}];
  const res = await fetch('/api/policy', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({custom_deny_patterns:patterns})});
  const d = await res.json();
  if (!res.ok) { alert('규칙 추가 실패: ' + (d.error || res.status)); return; }
  document.getElementById('polDenyKw').value = '';
  renderPolicy(d);
});
document.getElementById('btnInspect').addEventListener('click', async () => {
  const d = await (await fetch('/api/inspect', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:document.getElementById('inspInput').value})})).json();
  document.getElementById('inspOut').innerHTML = `<pre>은닉 채널: ${(d.normalization.hidden_channels||[]).join(', ')||'없음'}\n인젝션 점수: ${d.injection_score}\nDLP 탐지: ${(d.dlp_hits||[]).length}건</pre>`;
});
document.getElementById('btnChat').addEventListener('click', async () => {
  const text = document.getElementById('chatInput').value.trim(); if (!text) return;
  const d = await (await fetch('/api/chat', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text,mode:currentMode})})).json();
  document.getElementById('chatOut').innerHTML = `<pre>[${esc(ACT_KR[d.action]||d.action)}] ${esc(d.reply)}</pre>`;
  if (d.report) renderReport(d.report);
  refreshHistory();
});
document.getElementById('btnExportSiem').addEventListener('click', async () => {
  if (!currentReport) return;
  const d = await (await fetch('/api/export/siem', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:currentReport.session_id})})).json();
  alert('SIEM JSONL 저장 완료: ' + d.path);
});
document.getElementById('btnReport').addEventListener('click', async () => {
  if (!currentReport) return;
  const d = await (await fetch('/api/export/html', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:currentReport.session_id})})).json();
  alert('HTML 감사 보고서 저장 완료: ' + d.path);
});

Promise.all([refreshChecks(), refreshLlm(), refreshPolicy(), refreshHistory()]).then(() => runCheck(selectedCheck));
"""
