"""SQLite 감사 로그 저장소."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .models import SessionReport


class AegisStorage:
    def __init__(self, db_path: str | Path = "output/aegismind_oss.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    check_id TEXT NOT NULL,
                    check_title TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    blocked INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    findings_count INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    report_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    owasp_llm TEXT NOT NULL,
                    mitre_atlas TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS drift_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    turn_index INTEGER NOT NULL,
                    drift_score REAL NOT NULL,
                    velocity REAL NOT NULL,
                    status TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS flow_edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    target TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    blocked INTEGER NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                """
            )

    def save_session(self, report: SessionReport) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO sessions
                (session_id, check_id, check_title, mode, blocked, risk_score, findings_count, created_at, report_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.session_id, report.check_id, report.check_title, report.mode.value,
                    1 if report.blocked else 0, report.risk_score, len(report.findings), report.created_at,
                    json.dumps(report.to_dict(), ensure_ascii=False),
                ),
            )
            for tbl in ("findings", "drift_points", "flow_edges"):
                conn.execute(f"DELETE FROM {tbl} WHERE session_id = ?", (report.session_id,))
            for f in report.findings:
                conn.execute(
                    """
                    INSERT INTO findings
                    (session_id, finding_id, layer, rule_id, title, severity, score, owasp_llm, mitre_atlas, action_taken, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.session_id, f.finding_id, f.layer, f.rule_id, f.title, f.severity.value,
                        f.score, f.owasp_llm, f.mitre_atlas, f.action_taken, json.dumps(f.evidence, ensure_ascii=False),
                    ),
                )
            for d in report.drift_history:
                conn.execute(
                    "INSERT INTO drift_points (session_id, turn_index, drift_score, velocity, status) VALUES (?, ?, ?, ?, ?)",
                    (report.session_id, d.turn_index, d.drift_score, d.velocity, d.status),
                )
            for e in report.edges:
                conn.execute(
                    "INSERT INTO flow_edges (session_id, source, target, relation, blocked) VALUES (?, ?, ?, ?, ?)",
                    (report.session_id, e.source, e.target, e.relation, 1 if e.blocked else 0),
                )

    def list_sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT session_id, check_id, check_title, mode, blocked, risk_score, findings_count, created_at
                FROM sessions ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "session_id": r["session_id"], "check_id": r["check_id"], "check_title": r["check_title"],
                "mode": r["mode"], "blocked": bool(r["blocked"]), "risk_score": r["risk_score"],
                "findings_count": r["findings_count"], "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT report_json FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        return json.loads(row["report_json"]) if row else None
