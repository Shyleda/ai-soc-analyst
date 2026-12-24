# AI-Powered SOC Analyst

Explainable detection over Windows Event and Sysmon logs, with local LLM explanations.
No paid APIs; log data stays on your machine.

![Overview](docs/screenshots/overview.png)
![Investigation](docs/screenshots/investigation.png)

## Features
- JSON and CSV ingestion with validation, UTC normalization and deduplication
- Seven rules mapped to MITRE ATT&CK where appropriate, with scoring and correlation
- Local Ollama explanations with schema validation, plus RAG references
- FastAPI, Streamlit dashboard, SQLite storage and PDF reports

## Quick start (Windows PowerShell, Python 3.11+)
    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    Copy-Item .env.example .env
    ollama pull llama3.2:3b     # set SOC_OLLAMA_MODEL=llama3.2:3b in .env
    uvicorn soc_analyst.api.main:app

In a second window: `streamlit run dashboard\app.py`. Upload a file from `data\samples`.
Run tests with `python -m pytest -v`.

## Detection methodology
| Rule | Detects |
|---|---|
| SOC-001 | Encoded PowerShell |
| SOC-002 | Suspicious PowerShell content |
| SOC-003 | Office application starting a shell |
| SOC-004 | Unusual WMI activity |
| SOC-005 | Suspicious process location |
| SOC-006 | Potential LOLBin abuse |
| SOC-007 | Unusual network connection |

Alert score = severity points x confidence weight. Alerts from one process within a time
window form an incident, with bonuses for distinct rules and telemetry types.

## GenAI and RAG
The model receives alert evidence only and must return a fixed JSON structure. Cited events
are checked against those supplied. Technique and rule notes are retrieved by ID and by
embedding similarity (all-MiniLM-L6-v2, ChromaDB). The system works without the model.

## Limitations
- Hand-chosen rules and weights; accuracy has not been measured on labelled data.
- Parent and child processes are not chained into one incident.
- Schema checks do not prove AI statements are true; prompt injection remains a risk.
- No authentication or encryption. Run locally only.
- No .evtx input. PDF fonts may not show non-Latin text.
- Developed with synthetic samples.

## Future improvements
Sigma rule support, process tree correlation, evaluation on labelled datasets,
authentication and background processing.

See [architecture](docs/architecture.md) and [example reports](docs/examples/).
