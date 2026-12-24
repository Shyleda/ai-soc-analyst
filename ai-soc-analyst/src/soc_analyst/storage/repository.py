"""SQLite persistence. The database holds raw log data, so never commit it."""
import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from soc_analyst.detection.models import Detection
from soc_analyst.normalization.schema import NormalizedEvent
from soc_analyst.pipeline import AnalysisResult
from soc_analyst.scoring.scorer import Incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY, filename TEXT NOT NULL,
    created_at TEXT NOT NULL, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS explanations (
    analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (analysis_id, incident_id));
"""


@dataclass(frozen=True)
class StoredAnalysis:
    analysis_id: str
    filename: str
    created_at: datetime
    result: AnalysisResult


def _restore(text: str) -> AnalysisResult:
    """Rebuild the dataclasses from JSON."""
    data = json.loads(text)
    events = [NormalizedEvent(**{**e, "timestamp": e["timestamp"] and
                                 datetime.fromisoformat(e["timestamp"])})
              for e in data["events"]]

    def detection(d: dict) -> Detection:
        return Detection(**{**d, "mitre": tuple(d["mitre"])})

    incidents = [Incident(**{**i, "breakdown": tuple(i["breakdown"]),
                             "detections": tuple(map(detection, i["detections"]))})
                 for i in data["incidents"]]
    return AnalysisResult(events, [detection(d) for d in data["detections"]],
                          incidents, data["errors"])


class SQLiteRepository:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._ready = False

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """One connection per operation: safe across the server's threads."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=10)) as con:
            con.execute("PRAGMA foreign_keys = ON")
            if not self._ready:
                con.executescript(SCHEMA)
                self._ready = True
            with con:  # commits, or rolls back on error
                yield con

    def add(self, filename: str, result: AnalysisResult) -> StoredAnalysis:
        item = StoredAnalysis(uuid.uuid4().hex, filename, datetime.now(timezone.utc), result)
        body = json.dumps(asdict(result), default=lambda v: v.isoformat())
        with self._connect() as con:
            con.execute("INSERT INTO analyses VALUES (?, ?, ?, ?)",
                        (item.analysis_id, filename, item.created_at.isoformat(), body))
        return item

    def _query(self, where: str, args: tuple) -> list[StoredAnalysis]:
        with self._connect() as con:
            rows = con.execute(
                f"SELECT id, filename, created_at, result FROM analyses {where}",
                args).fetchall()
        return [StoredAnalysis(i, f, datetime.fromisoformat(c), _restore(r))
                for i, f, c, r in rows]

    def get(self, analysis_id: str) -> StoredAnalysis | None:
        return next(iter(self._query("WHERE id = ?", (analysis_id,))), None)

    def list(self, limit: int = 20) -> list[StoredAnalysis]:
        return self._query("ORDER BY created_at DESC LIMIT ?", (limit,))

    def save_explanation(self, analysis_id: str, incident_id: str, body: str) -> None:
        with self._connect() as con:
            con.execute("INSERT OR REPLACE INTO explanations VALUES (?, ?, ?)",
                        (analysis_id, incident_id, body))

    def get_explanation(self, analysis_id: str, incident_id: str) -> str | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT body FROM explanations WHERE analysis_id = ? AND incident_id = ?",
                (analysis_id, incident_id)).fetchone()
        return row[0] if row else None
