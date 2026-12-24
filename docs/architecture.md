# Architecture

```mermaid
flowchart TD
    UI[Streamlit dashboard] -->|HTTP| API[FastAPI]
    API --> ING[Ingestion] --> NORM[Normalization] --> DET[Detection] --> SCORE[Scoring]
    SCORE --> DB[(SQLite)]
    SCORE -.alert evidence.-> LLM[Ollama]
    KB[Knowledge base] --> RAG[Embeddings + ChromaDB] -.context.-> LLM
    LLM -.validated JSON.-> DB
    DB --> PDF[PDF report]
```

## Design decisions
1. Rules decide what is an alert; the LLM only explains it.
2. The LLM is optional. Dotted paths can fail without losing detections.
3. Log content is untrusted input. A command line can carry prompt injection.
4. Uploaded commands are never executed, and remediation is advice only.
5. The dashboard calls the API and holds no detection logic.

## Modules
| Package | Responsibility |
|---|---|
| ingestion | Validate and parse files |
| normalization | One schema, UTC, duplicates |
| detection / scoring | Rules, correlation, scores |
| rag / llm | Retrieval, prompt, output validation |
| storage | SQLite |
| reporting | PDF |
| api | HTTP interface used by the dashboard |

`pipeline.py` runs ingestion through scoring. The LLM runs only when requested.
