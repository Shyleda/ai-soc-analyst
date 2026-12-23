"""Where analyses are kept. Stage 10 replaces this class with SQLite."""
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock

from soc_analyst.pipeline import AnalysisResult


@dataclass(frozen=True)
class StoredAnalysis:
    analysis_id: str
    filename: str
    created_at: datetime
    result: AnalysisResult


class InMemoryRepository:
    """Keeps the newest analyses; everything is lost on restart."""

    def __init__(self, capacity: int = 20) -> None:
        self._items: OrderedDict[str, StoredAnalysis] = OrderedDict()
        self._capacity = capacity
        self._lock = Lock()  # requests run in several threads

    def add(self, filename: str, result: AnalysisResult) -> StoredAnalysis:
        item = StoredAnalysis(uuid.uuid4().hex, filename, datetime.now(timezone.utc), result)
        with self._lock:
            self._items[item.analysis_id] = item
            while len(self._items) > self._capacity:
                self._items.popitem(last=False)
        return item

    def get(self, analysis_id: str) -> StoredAnalysis | None:
        with self._lock:
            return self._items.get(analysis_id)

    def list(self) -> list[StoredAnalysis]:
        with self._lock:
            return list(reversed(self._items.values()))
