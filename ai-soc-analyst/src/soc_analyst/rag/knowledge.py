"""Retrieve reference text for an incident: exact technique IDs, then similarity."""
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

from soc_analyst.detection.rules import DEFAULT_RULES
from soc_analyst.scoring.scorer import Incident

logger = logging.getLogger(__name__)
Embedder = Callable[[list[str]], list[list[float]]]


@dataclass(frozen=True)
class Document:
    id: str
    title: str
    text: str
    url: str | None = None


def load_documents(folder: Path) -> list[Document]:
    """Markdown sections '## ID | Title | URL', plus one document per rule."""
    documents = []
    for path in sorted(folder.glob("*.md")):
        for section in path.read_text(encoding="utf-8").split("## ")[1:]:
            header, _, body = section.partition("\n")
            doc_id, title, url = (part.strip() for part in header.split("|"))
            documents.append(Document(doc_id, title, body.strip(), url))
    for r in DEFAULT_RULES:
        documents.append(Document(
            r.rule_id, r.name, f"{r.explanation} Benign causes: {r.benign_causes}"))
    return documents


class KnowledgeBase:
    def __init__(self, folder: Path, model: str, embedder: Embedder | None = None):
        self.folder, self.model, self._embed = folder, model, embedder
        self._collection = None
        self._documents: dict[str, Document] = {}
        self._lock = Lock()

    def _build(self) -> None:
        """Index on first use, so the app starts without loading the model."""
        import chromadb
        from chromadb.config import Settings as ChromaSettings

        if self._embed is None:
            from sentence_transformers import SentenceTransformer
            encoder = SentenceTransformer(self.model)
            self._embed = lambda texts: encoder.encode(
                texts, normalize_embeddings=True).tolist()
        documents = load_documents(self.folder)
        self._documents = {d.id: d for d in documents}
        client = chromadb.EphemeralClient(ChromaSettings(anonymized_telemetry=False))
        collection = client.create_collection(
            f"kb-{uuid.uuid4().hex}", metadata={"hnsw:space": "cosine"},
            embedding_function=None)
        collection.add(
            ids=list(self._documents),
            embeddings=self._embed([f"{d.title}. {d.text}" for d in documents]))
        self._collection = collection

    def retrieve(self, incident: Incident, limit: int = 6) -> list[Document]:
        """Returns [] on failure: explanations then run without references."""
        try:
            with self._lock:
                if self._collection is None:
                    self._build()
            wanted = [t for a in incident.detections for t in a.mitre]
            wanted += [a.rule_id for a in incident.detections]
            query = " ".join(f"{a.rule_name}. {a.explanation}" for a in incident.detections)
            found = self._collection.query(
                query_embeddings=self._embed([query[:2000]]), n_results=limit)["ids"][0]
            ids = [i for i in dict.fromkeys(wanted + found) if i in self._documents]
            return [self._documents[i] for i in ids[:limit]]
        except Exception:
            logger.exception("Knowledge retrieval unavailable")
            return []
