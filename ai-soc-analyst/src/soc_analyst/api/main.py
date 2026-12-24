"""HTTP layer only: the analysis logic lives in pipeline.py.

There is no authentication, so run it on 127.0.0.1 only.
"""
from pathlib import PurePath

from fastapi import FastAPI, HTTPException, Query, Response, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from soc_analyst.api.schemas import AnalysisOut, EventOut, IncidentOut, Summary
from soc_analyst.config import Settings, get_settings
from soc_analyst.ingestion.models import IngestionError
from soc_analyst.llm.analyst import explain
from soc_analyst.llm.client import OllamaClient
from soc_analyst.llm.schemas import Explanation
from soc_analyst.logging_config import configure_logging
from soc_analyst.pipeline import analyze
from soc_analyst.rag.knowledge import KnowledgeBase
from soc_analyst.reporting.pdf import build_report
from soc_analyst.storage.repository import SQLiteRepository, StoredAnalysis


def create_app(settings: Settings | None = None,
               llm: OllamaClient | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings)
    repository = SQLiteRepository(settings.database_path)
    llm = llm or OllamaClient(settings.ollama_base_url, settings.ollama_model,
                              settings.llm_timeout_seconds)
    app = FastAPI(title="AI-Powered SOC Analyst", version="0.1.0")
    # Rejects requests addressed to other host names (DNS rebinding).
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    knowledge = KnowledgeBase(settings.knowledge_dir, settings.embedding_model)

    def find(analysis_id: str) -> StoredAnalysis:
        if item := repository.get(analysis_id):
            return item
        raise HTTPException(404, "Analysis not found")

    def full(item: StoredAnalysis) -> AnalysisOut:
        incidents = [IncidentOut.model_validate(i) for i in item.result.incidents]
        return AnalysisOut(**Summary.of(item).model_dump(), incidents=incidents)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Plain "def": FastAPI runs it in a thread, so parsing does not block the server.
    @app.post("/api/analyses", status_code=201)
    def create_analysis(file: UploadFile) -> AnalysisOut:
        limit = settings.max_upload_mb * 1024 * 1024
        data = file.file.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(413, f"File is larger than {settings.max_upload_mb} MB")
        name = PurePath(file.filename or "upload").name
        try:
            result = analyze(name, data, settings)
        except IngestionError as exc:
            raise HTTPException(400, str(exc)) from None
        return full(repository.add(name, result))

    @app.get("/api/analyses")
    def list_analyses() -> list[Summary]:
        return [Summary.of(item) for item in repository.list()]

    @app.get("/api/analyses/{analysis_id}")
    def get_analysis(analysis_id: str) -> AnalysisOut:
        return full(find(analysis_id))

    @app.get("/api/analyses/{analysis_id}/events")
    def get_events(analysis_id: str, offset: int = Query(0, ge=0),
                   limit: int = Query(100, ge=1, le=1000)) -> list[EventOut]:
        events = find(analysis_id).result.events[offset:offset + limit]
        return [EventOut.model_validate(e) for e in events]

    @app.post("/api/analyses/{analysis_id}/incidents/{incident_id}/explain")
    def explain_incident(analysis_id: str, incident_id: str) -> Explanation:
        for incident in find(analysis_id).result.incidents:
            if incident.incident_id == incident_id:
                answer = explain(incident, llm, knowledge)
                if answer.status == "ok":  # keep a good answer if a retry fails
                    repository.save_explanation(
                        analysis_id, incident_id, answer.model_dump_json())
                return answer
        raise HTTPException(404, "Incident not found")

    @app.get("/api/analyses/{analysis_id}/incidents/{incident_id}/explanation")
    def saved_explanation(analysis_id: str, incident_id: str) -> Explanation | None:
        body = repository.get_explanation(analysis_id, incident_id)
        return Explanation.model_validate_json(body) if body else None

    @app.get("/api/analyses/{analysis_id}/incidents/{incident_id}/report.pdf")
    def report(analysis_id: str, incident_id: str) -> Response:
        item = find(analysis_id)
        for incident in item.result.incidents:
            if incident.incident_id == incident_id:
                body = repository.get_explanation(analysis_id, incident_id)
                saved = Explanation.model_validate_json(body) if body else None
                return Response(
                    build_report(incident, item.filename, saved),
                    media_type="application/pdf",
                    headers={"Content-Disposition":
                             f'attachment; filename="{incident.incident_id}.pdf"'})
        raise HTTPException(404, "Incident not found")

    return app


app = create_app()
