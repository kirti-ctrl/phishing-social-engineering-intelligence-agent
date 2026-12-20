"""SQLite persistence for analysis history."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .schemas import AnalysisResult


def _connect(database_path: str) -> sqlite3.Connection:
    path = Path(database_path)
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize(database_path: str) -> None:
    with _connect(database_path) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS analyses (
                analysis_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                mode TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                verdict TEXT NOT NULL,
                result_json TEXT NOT NULL
            )"""
        )


def save_result(result: AnalysisResult, database_path: str) -> None:
    initialize(database_path)
    with _connect(database_path) as connection:
        connection.execute(
            """INSERT INTO analyses
               (analysis_id, created_at, mode, risk_score, risk_level, verdict, result_json)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                result.analysis_id,
                result.created_at,
                result.mode.value,
                result.risk_score,
                result.risk_level.value,
                result.verdict,
                result.model_dump_json(),
            ),
        )


def list_results(database_path: str, limit: int = 100) -> list[AnalysisResult]:
    initialize(database_path)
    with _connect(database_path) as connection:
        rows = connection.execute(
            "SELECT result_json FROM analyses ORDER BY created_at DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
    return [AnalysisResult.model_validate(json.loads(row["result_json"])) for row in rows]
