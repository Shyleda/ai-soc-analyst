# AI-Powered SOC Analyst

Explainable detection over Windows Event and Sysmon logs, with local LLM explanations.

**Status:** Stage 3 of 12 (log normalization). Detection is not implemented yet.

## Quick start (Windows PowerShell)
    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    Copy-Item .env.example .env
    python -m soc_analyst
    python -m pytest -v

See [docs/architecture.md](docs/architecture.md).
