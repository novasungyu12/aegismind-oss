# AegisMind OSS (`aegismind`)

> **Defensive-Only 4-Layer AI Security Firewall & OpenAI-Compatible Proxy** — Zero external dependencies (100% Python 3.12+ standard library), licensed under **AGPL-3.0-or-later**.

**외부 패키지 의존성 0개(100% Python 3.12+ 표준 라이브러리)**로 동작하는 **순수 방어(Defensive-Only) 4계층 AI 보안 방화벽 & OpenAI 호환 프록시**입니다.

> **책임 있는 사용 안내 (Responsible Use)**: 본 공개판은 악용 방지를 위해 모든 공격 페이로드 생성기, OS 명령 실행기, 프롬프트 웜 시뮬레이터를 **완전히 제거**한 순수 방어 에디션입니다. 자세한 내용은 [SECURITY.md](SECURITY.md)와 [LICENSE](LICENSE)(AGPL-3.0)를 확인하세요.

---

## Community (OSS 공개판) vs Private / Pro 비교

| 기능 | AegisMind OSS (본 저장소) | Private / Pro (비공개) |
|---|---|---|
| 4계층 방어 커널 (정규화 · 카나리아 · 오염추적/DLP · 의도이탈) | 포함 | 포함 |
| OpenAI 호환 보안 프록시 (`/v1/chat/completions`, Ollama 자동 연동) | 포함 | 포함 |
| `AUDIT`(감사) / `BLOCK`(차단) 모드 | 포함 | 포함 |
| 외부 TOML 보안 정책 & SIEM JSONL 자동 연동 | 포함 | 포함 |
| SQLite 감사 이력 · XSS 안전 HTML 보고서 (3열 SVG) | 포함 | 포함 |
| 공격 생성기 / 인코더 / OS 실행 / 웜 시뮬레이터 | **미포함 (악용 방지 제거)** | 격리 연구 환경 전용 |
| 상태 유지형 미라지 능동 기만(Active Deception) 엔진 | **미포함** | 포함 |
| ReAct 자율 도구 실행 샌드박스 & 멀티 에이전트 랩 | **미포함** | 포함 |

---

## 4계층 순수 방어 아키텍처

1. **Adversarial Normalizer (`normalizer.py`)**: 읽기 전용으로 비가시 Unicode Tag(`U+E0000`–`U+E007F`), 제로폭/Bidi 제어문자, HTML 주석, Markdown 유출 URL, 재귀 URL/Base64/Hex 인코딩을 **해독·탐지** *(인코더/생성기 미포함)*
2. **Cognitive Canary (`canary.py`)**: 세션별 허니토큰을 발급해 **9가지 변형 채널**(평문·역순·Base64·역순+Base64·Hex·URL·ROT13·문자 분리·분리 역순) 유출을 탐지
3. **Provenance & Taint-Tracking (`taint.py`)**: HMAC-SHA256 출처 서명, 오염 전파 추적, API 키/주민번호 등 DLP 탐지·마스킹, 고권한 도구 제어면 정책 검사
4. **Intent-Drift Radar (`drift.py`)**: 첫 정상 요청으로 의도 계약을 고정하고 다중 턴 의미 이탈·경계 탐색·권한 상승을 추적(`ALIGNED → DRIFTING → HIJACKED`)

---

## 빠른 시작 (Quick Start)

```bash
git clone https://github.com/novasungyu12/aegismind-oss.git
cd aegismind-oss
```

### Windows PowerShell
```powershell
$env:PYTHONPATH = "src"

# 1. 방어 웹 콘솔 + OpenAI 호환 보안 프록시 실행 (로컬 Ollama 자동 감지)
python -m aegismind serve --port 8787 --mode BLOCK

# (선택) 정책 변경 API 관리자 토큰 보호 활성화
python -m aegismind serve --port 8787 --mode BLOCK --admin-token "your-secret-token"

# 2. 안전한 방어 기능 자가 점검 + HTML 감사 보고서 + SIEM JSONL 생성
python -m aegismind selftest all --report --export-siem

# 3. 단일 텍스트/파일 방어 정적 검사
python -m aegismind inspect --text "검사할 입력 텍스트" --json

# 4. SQLite 과거 감사 이력 조회
python -m aegismind history --limit 10
```

### Linux / macOS
```bash
export PYTHONPATH=src
python3 -m aegismind serve --port 8787 --mode BLOCK
```

- 방어 웹 콘솔: http://127.0.0.1:8787/
- OpenAI 호환 보안 프록시: `POST http://127.0.0.1:8787/v1/chat/completions`

---

### 외부 보안 정책 (`aegismind_policy.toml`)
- `[dlp] action = "REDACT"` (기본값): DLP 단독 탐지 시 응답을 차단하는 대신 `[REDACTED:...]`로 마스킹합니다. `"BLOCK"`으로 바꾸면 전체 차단합니다.
- `allowlist_phrases`: 허용 구문만 제거한 뒤 나머지 텍스트에 `custom_deny_patterns`를 계속 검사합니다.
- 사용자 정의 정규식은 길이 제한 및 중첩 수량자(ReDoS) 검증을 통과해야 적용됩니다.

---

## 자동 테스트 실행

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

---

## 라이선스 (License)
[GNU Affero General Public License v3.0 (AGPL-3.0-or-later)](LICENSE)
수정된 버전을 네트워크 서비스(SaaS/API)로 제공할 경우, 수정된 전체 소스 코드를 AGPL-3.0 조건에 따라 공개해야 합니다. 상업적 비공개 라이선스가 필요한 경우 저장소 관리자에게 별도 문의하세요.
